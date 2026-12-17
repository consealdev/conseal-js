// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import {
    authorizeJoin,
    createJoinRequest,
    deriveVerificationCode,
    digest,
    fromBase64,
    generateMnemonic,
    generateSecretKey,
    importAesKey,
    initCircle,
    recoverWithMnemonic,
    toBase64,
    unwrapKey,
    wrapKey,
    type SealedAEK,
    type WrappedAEK,
} from '../core/index.js';
import { IndexedDbCircleStore, type CircleStore } from './circle-store.js';
import type { CircleTransport, DeviceInfo, DeviceMeta, PendingJoinRequest } from './circle-transport.js';
import { checkDeviceMeta, openDeviceMeta, sealDeviceMeta } from './device-meta.js';
import {
    decodeWrappedAek,
    encodeSealed,
    encodeWrappedAek,
    type EncodedSealedHistory,
    type EncodedWrappedAek,
} from './encoding.js';
import {
    CommitmentMismatchError,
    DeviceNotRegisteredError,
    JoinExpiredError,
    KeyHistoryError,
    LockedError,
    SyncTransportError,
    WrongPassphraseError,
} from './errors.js';
import { JoinSession } from './join-session.js';
import { openHistory, sealHistory, type HistoryEntry } from './key-history.js';
import { sealPassphraseCheck } from './passphrase-check.js';
import { PendingRotation } from './rotation.js';
import { rotationProof, rotationVerifier } from './rotation-proof.js';

/** How long a join request can wait for approval, by the server's clock. conseal's `authorizeJoin` enforces the same. */
const JOIN_TTL_MS = 5 * 60 * 1000;

export interface CircleClientOptions
{
    transport: CircleTransport;
    /** Where this device keeps its keys. Defaults to IndexedDB, which needs a browser; pass a store in Node. */
    store?: CircleStore | undefined;
    /**
     * Holds the unlocked AEK in memory only, never in the store, which keeps the Secret Key and the wrapped AEK as
     * always. Each new client starts locked, as on a reload, and stays unlocked until `lock`, so the app decides how
     * long an unlock lasts. While it is unlocked, `deriveKey` needs no passphrase for a key whose bytes can't be read.
     */
    aekInMemory?: boolean | undefined;
}

export interface DeriveKeyOptions
{
    /**
     * Opens the AEK for the derivation. Without it, the key comes from the AEK the client holds unlocked, which only a
     * client with `aekInMemory` can derive from.
     */
    passphrase?: string | undefined;
    /** Lets the key's bytes be read, to seal them under another key. Needs `passphrase`. Off by default. */
    extractable?: boolean | undefined;
}

/** An AEK a client with `aekInMemory` holds while unlocked, and the material its derived keys come from. */
interface HeldAek
{
    aek: CryptoKey;
    material: CryptoKey;
}

/** The circle's earlier AEKs as this device holds them: sealed under the current AEK, as the circle keeps them, and opened. */
interface KeyHistory
{
    /** Undefined for a circle never rotated. */
    sealed?: EncodedSealedHistory | undefined;
    /** Every earlier generation, newest first. */
    entries: HistoryEntry[];
}

const NO_HISTORY: KeyHistory = { entries: [] };

/**
 * Where this device stands with the circle:
 *
 * - `unlocked`: it holds the AEK
 * - `locked`: it holds its keys and needs the passphrase
 * - `unregistered`: it holds no keys, so it has to join or recover
 */
export type DeviceStatus = 'unlocked' | 'locked' | 'unregistered';

export interface SetupResult
{
    /** The 24-word recovery phrase. Show it to the user once; never store or send it. */
    mnemonic: string;
    deviceId: string;
    aekCommitment: string;
}

export interface RecoverOptions
{
    /** What this device calls itself in the device list, sealed under the AEK. */
    deviceMeta?: DeviceMeta | undefined;
    /** Revoke every other device once this one is recovered, for when the others may be lost or compromised. */
    revokeOtherDevices?: boolean | undefined;
}

/** A join request waiting for this device's approval, with the code the user must compare. */
export interface PendingJoin extends PendingJoinRequest
{
    verificationCode: string;
}

export interface CircleDevice extends DeviceInfo
{
    /** Whether this is the device the client runs on. */
    current: boolean;
}

/**
 * The circle ceremony without a UI: creating the circle, unlocking, joining a device, approving one, recovering
 * from the mnemonic, and managing devices. It holds the state machine and every cryptographic step; the app
 * supplies HTTP through a `CircleTransport` and renders what the client reports.
 */
export class CircleClient
{
    private readonly _transport: CircleTransport;
    private readonly _store: CircleStore;
    private readonly _aekInMemory: boolean;
    /** The current AEK first, then the earlier ones, newest first. */
    private _held: HeldAek[] | undefined;
    /** The id a recovery registered this device under while it holds no keys yet, for a recovery called again. */
    private _registeredByRecovery: string | undefined;

    constructor(options: CircleClientOptions)
    {
        this._transport = options.transport;
        this._store = options.store ?? new IndexedDbCircleStore();
        this._aekInMemory = options.aekInMemory ?? false;
    }

    /** Whether this client holds the unlocked AEK in memory only (the `aekInMemory` option), as `SyncEngine`'s `sealAtRest` needs. */
    public get aekInMemory(): boolean
    {
        return this._aekInMemory;
    }

    /** This device's id, once it has created, joined or recovered the circle. */
    public deviceId(): Promise<string | undefined>
    {
        return this._store.get<string>('deviceId');
    }

    /**
     * How many times the circle's AEK was replaced, as of the AEK this device holds: 0 for a circle never rotated. A
     * device that holds an older AEK than the circle's was revoked by the rotation, and joins again.
     */
    public async generation(): Promise<number>
    {
        return await this._store.get<number>('generation') ?? 0;
    }

    /** Where this device stands, from what it holds locally. `isRegistered` asks the server. */
    public async status(): Promise<DeviceStatus>
    {
        // A device unlocked before it kept its commitment reads as locked, so its next unlock works the commitment out.
        if (await this._unlockedAek() && await this._store.get<string>('aekCommitment')) return 'unlocked';
        const deviceId = await this._store.get<string>('deviceId');
        const secretKey = await this._store.get<Uint8Array>('secretKey');
        return deviceId && secretKey ? 'locked' : 'unregistered';
    }

    /** Whether the server still knows this device: false when it never registered or was revoked. */
    public async isRegistered(): Promise<boolean>
    {
        const deviceId = await this.deviceId();
        return deviceId !== undefined && await this._transport.getWrappedAek(deviceId) !== undefined;
    }

    /**
     * Creates the circle with this as its first device, and unlocks it. The returned mnemonic is the circle's
     * root of trust: show it to the user once, and never store it. `deviceMeta` is what this device calls itself in the
     * device list, sealed under the AEK; a name over 256 characters or a platform over 64 throws `TypeError`.
     */
    public async setup(passphrase: string, deviceMeta: DeviceMeta = {}): Promise<SetupResult>
    {
        checkDeviceMeta(deviceMeta);
        const mnemonic = generateMnemonic();
        const secretKey = generateSecretKey();
        const { wrappedAEK, aekCommitment, deviceId } = await initCircle(mnemonic, passphrase, secretKey);
        const commitment = toBase64(aekCommitment);
        const aek = await unwrapAek(passphrase, wrappedAEK, secretKey);

        await this._transport.createCircle({
            deviceId,
            aekCommitment: commitment,
            wrappedAek: encodeWrappedAek(wrappedAEK),
            rotationVerifier: await rotationVerifier(await rotationProof(aek)),
            sealedMeta: await sealDeviceMeta(aek, deviceId, deviceMeta),
        });
        await this._keep(deviceId, secretKey, wrappedAEK, aek, commitment, NO_HISTORY);
        return { mnemonic, deviceId, aekCommitment: commitment };
    }

    /**
     * Unlocks this device with its passphrase. Throws `WrongPassphraseError` when it doesn't open the key, and
     * `DeviceNotRegisteredError` when the device has to join or recover instead.
     */
    public async unlock(passphrase: string): Promise<void>
    {
        const { secretKey, wrapped } = await this._ownKeys();
        const aek = await unwrapAek(passphrase, wrapped, secretKey);
        if (await this._store.get<string>('aekCommitment') === undefined)
        {
            // A device from before it kept its commitment works it out once, from the AEK it holds.
            await this._store.put('aekCommitment', await commitmentOf(aek));
        }
        await this._hold(aek, await this._storedHistory(aek));
    }

    /**
     * Unlocks this device with an AEK the app held, such as one it sealed under a passkey's PRF output
     * (`extractableAek`) and opened again: no passphrase is asked. The key must be extractable, since it is checked
     * against the commitment this device took with the circle's AEK. Throws `CommitmentMismatchError` when it is another
     * key, `DeviceNotRegisteredError` when the device has to join or recover instead, and `TypeError` when the key isn't
     * extractable.
     */
    public async unlockWithAek(aek: CryptoKey): Promise<void>
    {
        if (!aek.extractable)
        {
            throw new TypeError('unlockWithAek: the AEK must be extractable, so it can be checked against the commitment.');
        }
        if (!await this._store.get<string>('deviceId') || !await this._store.get<Uint8Array>('secretKey'))
        {
            throw new DeviceNotRegisteredError('This device holds no keys for the circle. Join or recover.');
        }
        if (await commitmentOf(aek) !== await this._store.get<string>('aekCommitment'))
        {
            throw new CommitmentMismatchError('This key isn\'t the circle\'s AEK.');
        }
        await this._hold(aek, await this._storedHistory(aek));
    }

    /**
     * The AEK, opened with the passphrase, as a key whose bytes can be read: for sealing them under another key, such as
     * one from a passkey's PRF output, so that `unlockWithAek` unlocks the device with them later. Nothing is kept, and
     * the device stays locked or unlocked as it was. Keep the sealed bytes on this device only, and let go of the key
     * once they are sealed.
     *
     * Throws `WrongPassphraseError` when the passphrase doesn't open the key, and `DeviceNotRegisteredError` when the
     * device has to join or recover instead.
     */
    public async extractableAek(passphrase: string): Promise<CryptoKey>
    {
        const { secretKey, wrapped } = await this._ownKeys();
        return unwrapAek(passphrase, wrapped, secretKey);
    }

    /**
     * A key for sealing data of the app's own, derived from the AEK: every device of the circle derives the same one,
     * and a different `purpose` gives an unrelated key.
     *
     * With `passphrase`, the AEK is opened with it, locked or not, and nothing is kept: a client that keeps the AEK in
     * the store needs it, since a script that uses the AEK there can't read its bytes. Without it, the key comes from
     * the AEK the client holds unlocked, which only a client with `aekInMemory` can derive from: it keeps the material
     * for it beside the AEK, as non-extractable, and lets go of both on `lock`. The two ways give the same key.
     *
     * The key is non-extractable unless `extractable` is true, which needs the passphrase: without it, a script running
     * in the page could read the bytes of a key that still works after `lock`. Ask for an extractable one only to seal its
     * bytes under another key, and use a non-extractable copy of it (`importAesKey`).
     *
     * Throws `WrongPassphraseError` when the passphrase doesn't open the key, `DeviceNotRegisteredError` when the device
     * has to join or recover instead, `LockedError` when there is no passphrase and the device is locked, and `TypeError`
     * when there is no passphrase and either `extractable` is true or the client keeps the AEK in its store.
     */
    public async deriveKey(purpose: string, options: DeriveKeyOptions = {}): Promise<CryptoKey>
    {
        if (purpose === '') throw new TypeError('deriveKey: a purpose is required, so keys for different uses stay apart.');
        if (options.extractable === true && options.passphrase === undefined)
        {
            throw new TypeError('deriveKey: an extractable key needs the passphrase, so its bytes never come out without it.');
        }
        const material = options.passphrase === undefined
            ? this._heldMaterials()[0]
            : await derivationMaterial(await this.extractableAek(options.passphrase));
        if (material === undefined) throw new LockedError('The circle is locked on this device. Unlock it first.');
        return deriveFrom(material, purpose, options.extractable ?? false);
    }

    /**
     * The keys `deriveKey` gives for `purpose`, one for each AEK the circle has held: the current AEK's first, then
     * each earlier one's, newest first. After a rotation, what an app sealed under a derived key opens with the key of
     * the AEK that was current then, so open with these in turn and seal with the first. The keys are non-extractable.
     *
     * The options and the errors are `deriveKey`'s, with `passphrase` opening the AEK and the earlier ones from it.
     */
    public async deriveKeys(purpose: string, options: { passphrase?: string | undefined } = {}): Promise<CryptoKey[]>
    {
        if (purpose === '') throw new TypeError('deriveKeys: a purpose is required, so keys for different uses stay apart.');
        if (options.passphrase === undefined)
        {
            const materials = this._heldMaterials();
            if (materials.length === 0) throw new LockedError('The circle is locked on this device. Unlock it first.');
            return Promise.all(materials.map(material => deriveFrom(material, purpose, false)));
        }
        const aek = await this.extractableAek(options.passphrase);
        const { entries } = await this._storedHistory(aek);
        const materials = [await derivationMaterial(aek), ...await Promise.all(entries.map(entry => rawMaterial(entry.aek)))];
        return Promise.all(materials.map(material => deriveFrom(material, purpose, false)));
    }

    /** Forgets the unlocked AEK. The device keeps its keys and unlocks again with its passphrase. */
    public async lock(): Promise<void>
    {
        if (this._aekInMemory)
        {
            this._held = undefined;
            return;
        }
        await this._store.delete('aek');
        await this._store.delete('pastAeks');
    }

    /** The AEK, for sealing the user's data. Throws `LockedError` until the device is unlocked. */
    public async aek(): Promise<CryptoKey>
    {
        const aek = await this._unlockedAek();
        if (!aek) throw new LockedError('The circle is locked on this device. Unlock it first.');
        return aek;
    }

    /**
     * The AEKs the circle held before its current one, newest first, as non-extractable keys: empty for a circle never
     * rotated. Open what was sealed before a rotation with these after `aek()`, and seal only with `aek()`. Throws
     * `LockedError` until the device is unlocked.
     */
    public async pastAeks(): Promise<CryptoKey[]>
    {
        await this.aek();
        if (this._aekInMemory) return (this._held ?? []).slice(1).map(held => held.aek);
        return await this._store.get<CryptoKey[]>('pastAeks') ?? [];
    }

    /**
     * Recovers the circle on this device from the mnemonic, under a new passphrase. The recovered key is checked
     * against the account's commitment before anything is registered, so a mistyped phrase that still passes the
     * BIP-39 checksum is refused with `CommitmentMismatchError` rather than replacing the circle's key. A name over
     * 256 characters or a platform over 64 throws `TypeError`.
     */
    public async recover(mnemonic: string, newPassphrase: string, options: RecoverOptions = {}): Promise<{ deviceId: string; aekCommitment: string }>
    {
        const deviceMeta = options.deviceMeta ?? {};
        checkDeviceMeta(deviceMeta);
        const aek = await recoverWithMnemonic(mnemonic, true);
        const commitment = toBase64(await digest(await crypto.subtle.exportKey('raw', aek)));
        const published = await this._transport.getCommitment();
        if (published === undefined)
        {
            throw new CommitmentMismatchError('The account has no circle to recover.');
        }
        if (commitment !== published)
        {
            throw new CommitmentMismatchError('This recovery phrase belongs to a different circle.');
        }

        // Keep this device's id while the server still knows it, so a recovery doesn't leave a stale entry.
        const existing = await this.deviceId() ?? this._registeredByRecovery;
        const deviceId = existing !== undefined && await this._transport.getWrappedAek(existing) !== undefined
            ? existing
            : crypto.randomUUID();
        const secretKey = generateSecretKey();
        const wrapped = await wrapKey(newPassphrase, aek, secretKey);

        await this._transport.saveWrappedAek(deviceId, encodeWrappedAek(wrapped), await sealDeviceMeta(aek, deviceId, deviceMeta));
        // Registered, but holding nothing until the key history is read: a call again after that fails reuses the id.
        this._registeredByRecovery = deviceId;
        await this._keep(deviceId, secretKey, wrapped, aek, commitment, await this._circleHistory(deviceId, aek));
        this._registeredByRecovery = undefined;

        if (options.revokeOtherDevices)
        {
            for (const device of await this._transport.listDevices(deviceId))
            {
                if (device.deviceId !== deviceId) await this._transport.revokeDevice(device.deviceId, deviceId);
            }
        }
        return { deviceId, aekCommitment: commitment };
    }

    /**
     * Starts joining an existing circle from this device: posts a join request and returns the session that
     * carries it through. Show its `verificationCode` while the user approves on a trusted device.
     *
     * The code covers the account's commitment, which the device reads before its key pair exists, so whoever
     * supplies it can't choose it after seeing the key. The session checks the AEK against that same commitment.
     *
     * `deviceMeta` is what this device calls itself in the device list. The request doesn't carry it: the device seals
     * it under the AEK once it holds it, as it finishes. A name over 256 characters or a platform over 64 throws
     * `TypeError`.
     */
    public async startJoin(deviceMeta: DeviceMeta = {}): Promise<JoinSession>
    {
        checkDeviceMeta(deviceMeta);
        const aekCommitment = await this._transport.getCommitment();
        if (aekCommitment === undefined)
        {
            throw new CommitmentMismatchError('The account has no circle to join.');
        }
        const { request, ephemeralPrivateKey, verificationCode } = await createJoinRequest(fromBase64(aekCommitment));
        const { challengeId } = await this._transport.createJoin(request);
        let saved: { wrapped: WrappedAEK; secretKey: Uint8Array } | undefined;

        return new JoinSession({
            transport: this._transport,
            challengeId,
            deviceId: request.deviceId,
            verificationCode,
            aekCommitment,
            ephemeralPrivateKey,
            complete: async (wrapped, secretKey, passphrase) => {
                // The save consumes the join request, so a finish that failed after it (on the key history) goes on from
                // there with what the circle holds for this device.
                const kept = saved ?? { wrapped, secretKey };
                const aek = await unwrapAek(passphrase, kept.wrapped, kept.secretKey);
                if (saved === undefined)
                {
                    const sealedMeta = await sealDeviceMeta(aek, request.deviceId, deviceMeta);
                    await this._transport.saveWrappedAek(request.deviceId, encodeWrappedAek(wrapped), sealedMeta, challengeId);
                    saved = kept;
                }
                await this._keep(request.deviceId, kept.secretKey, kept.wrapped, aek, aekCommitment, await this._circleHistory(request.deviceId, aek));
            },
        });
    }

    /**
     * The join requests waiting for approval, each with the code to compare with the joining device. The codes cover
     * this device's own commitment, never one the server supplies, so a joining device given another key's commitment
     * shows a code that differs. Throws `LockedError` on a device that hasn't unlocked since it began keeping its
     * commitment, and as the other calls only a member makes, `DeviceNotRegisteredError` on a device with no id. A
     * server answers a device its circle no longer has with `403 device_revoked` or `403 unknown_device`.
     */
    public async pendingJoins(): Promise<PendingJoin[]>
    {
        const commitment = await this._store.get<string>('aekCommitment');
        if (commitment === undefined)
        {
            throw new LockedError('Unlock the circle on this device to see its join requests.');
        }
        const aekCommitment = fromBase64(commitment);
        const pending = await this._transport.listPendingJoins(await this._callerId());
        return Promise.all(pending.map(async join => ({
            ...join,
            verificationCode: await deriveVerificationCode(join.request.ephemeralPublicKey, aekCommitment),
        })));
    }

    /**
     * Approves a join request with this device's passphrase. It seals the AEK, and a check of the passphrase that
     * vouches for that sealed AEK, for the joining device's ephemeral key only.
     *
     * Call it only after the user has confirmed that `join.verificationCode` matches the code on the joining
     * device, and pass `codeConfirmed: true` to say so. That comparison is the ceremony's defence against a
     * substituted key: approving without it hands the AEK to whoever posted the request.
     *
     * Names this device to the server, as `pendingJoins` does.
     */
    public async approveJoin(join: PendingJoin, passphrase: string, codeConfirmed: true): Promise<void>
    {
        if (codeConfirmed !== true)
        {
            throw new TypeError('approveJoin needs the user to have confirmed the verification code.');
        }
        if (Date.now() - join.receivedAt > JOIN_TTL_MS)
        {
            throw new JoinExpiredError('This join request has expired. Ask the other device to try again.');
        }

        const { secretKey, wrapped } = await this._ownKeys();
        let sealedAek: SealedAEK;
        try
        {
            sealedAek = await authorizeJoin(join.request, wrapped, passphrase, secretKey, join.receivedAt);
        }
        catch (error)
        {
            throw asWrongPassphrase(error);
        }
        const encoded = encodeSealed(sealedAek);
        const passphraseCheck = await sealPassphraseCheck(passphrase, encoded, join.request.ephemeralPublicKey);
        await this._transport.authorizeJoin(join.challengeId, encoded, passphraseCheck, await this._callerId());
    }

    /** Denies a join request. Names this device to the server, as `pendingJoins` does. */
    public async denyJoin(challengeId: string): Promise<void>
    {
        return this._transport.denyJoin(challengeId, await this._callerId());
    }

    /**
     * The circle's devices, this one marked `current`, each with its name and platform opened with the AEK. A device
     * whose name doesn't open, as one written without the AEK, has neither. Throws `LockedError` until the device is
     * unlocked. Names this device to the server, as `pendingJoins` does.
     */
    public async devices(): Promise<CircleDevice[]>
    {
        const aek = await this.aek();
        const keys = [aek, ...await this.pastAeks()];
        const current = await this._callerId();
        const devices = await this._transport.listDevices(current);
        return Promise.all(devices.map(async ({ deviceId, sealedMeta, registeredAt }) => ({
            deviceId,
            ...await openDeviceMeta(keys, deviceId, sealedMeta),
            registeredAt,
            current: deviceId === current,
        })));
    }

    /**
     * Revokes a device: a server refuses it from then on, so a device that follows the contract stops syncing. It keeps
     * the AEK it already holds, so revoking isn't the same as taking the key back: `startRotation` does that, for what
     * is written after it. Names this device to the server, as `pendingJoins` does.
     */
    public async revokeDevice(deviceId: string): Promise<void>
    {
        return this._transport.revokeDevice(deviceId, await this._callerId());
    }

    /**
     * Starts replacing the circle's AEK, with or without revoking a device: a new AEK from new words, which seals what
     * is written from then on. Nothing is sent yet. Show `mnemonic` of the result once, have the user write the words
     * down, and call `confirm` on it. The passphrase is this device's, and a wrong one throws `WrongPassphraseError`.
     *
     * Confirming revokes every other device, which joins again through the ceremony: it shows a code that covers the
     * new commitment, and the user approves it here by comparing codes. The earlier AEKs are kept, sealed under the new
     * one, so every device that holds the new AEK still opens what was sealed under them. A device revoked before the
     * rotation holds none of the new AEK, and opens nothing written after it. What it already holds stays open to it.
     *
     * Throws `DeviceNotRegisteredError` on a device that isn't in the circle.
     */
    public async startRotation(passphrase: string): Promise<PendingRotation>
    {
        const deviceId = await this._callerId();
        const { secretKey, wrapped } = await this._ownKeys();
        const current = await unwrapAek(passphrase, wrapped, secretKey);
        const history = await this._storedHistory(current);
        const generation = history.entries.length;

        const own = (await this._transport.listDevices(deviceId)).find(device => device.deviceId === deviceId);
        const meta = await openDeviceMeta(current, deviceId, own?.sealedMeta);

        const mnemonic = generateMnemonic();
        const { wrappedAEK, aekCommitment } = await initCircle(mnemonic, passphrase, secretKey);
        const next = await unwrapAek(passphrase, wrappedAEK, secretKey);
        const commitment = toBase64(aekCommitment);
        const earlier: HistoryEntry[] = [
            { generation, aek: new Uint8Array(await crypto.subtle.exportKey('raw', current)) },
            ...history.entries,
        ];

        return new PendingRotation(mnemonic, async () => {
            const sealedHistory = await sealHistory(next, earlier);
            try
            {
                await this._transport.rotateCircle({
                    generation: generation + 1,
                    aekCommitment: commitment,
                    wrappedAek: encodeWrappedAek(wrappedAEK),
                    rotationProof: await rotationProof(current),
                    rotationVerifier: await rotationVerifier(await rotationProof(next)),
                    sealedMeta: await sealDeviceMeta(next, deviceId, meta),
                    sealedHistory,
                }, deviceId);
            }
            catch (error)
            {
                // A rotation the circle took whose answer was lost is refused as stale when it is sent again. It is
                // this one when the circle's commitment is this rotation's, which no other rotation has.
                if (!isStaleRotation(error) || await this._transport.getCommitment() !== commitment) throw error;
            }
            await this._keep(deviceId, secretKey, wrappedAEK, next, commitment, { sealed: sealedHistory, entries: earlier });
            return { generation: generation + 1, aekCommitment: commitment };
        });
    }

    /** This device's id, which the routes only a member calls are sent with. */
    private async _callerId(): Promise<string>
    {
        const deviceId = await this.deviceId();
        if (deviceId === undefined)
        {
            throw new DeviceNotRegisteredError('This device isn\'t in the circle yet. Join or recover first.');
        }
        return deviceId;
    }

    /** This device's Secret Key and wrapped AEK, fetching the wrapped AEK from the server when it isn't local. */
    private async _ownKeys(): Promise<{ secretKey: Uint8Array; wrapped: WrappedAEK }>
    {
        const deviceId = await this._store.get<string>('deviceId');
        const secretKey = await this._store.get<Uint8Array>('secretKey');
        if (!deviceId || !secretKey)
        {
            throw new DeviceNotRegisteredError('This device holds no keys for the circle. Join or recover.');
        }

        let encoded = await this._store.get<EncodedWrappedAek>('wrappedAek');
        if (!encoded)
        {
            encoded = await this._transport.getWrappedAek(deviceId);
            if (!encoded)
            {
                throw new DeviceNotRegisteredError('The server no longer knows this device. Join or recover.');
            }
            await this._store.put('wrappedAek', encoded);
        }
        return { secretKey, wrapped: decodeWrappedAek(encoded) };
    }

    /**
     * The circle's key history as the circle keeps it, read once this device is in the circle: the AEKs before the
     * current one, which only the current AEK opens. A circle never rotated has none.
     *
     * @throws KeyHistoryError when it doesn't open under this AEK, or isn't the circle's: it must match the generation.
     */
    private async _circleHistory(deviceId: string, aek: CryptoKey): Promise<KeyHistory>
    {
        const { generation, sealedHistory } = await this._transport.getHistory(deviceId);
        if (generation === 0) return NO_HISTORY;
        if (sealedHistory === undefined)
        {
            throw new KeyHistoryError(`The circle is at generation ${generation} and holds no key history.`);
        }
        const entries = await openHistory(aek, sealedHistory);
        if (entries.length !== generation)
        {
            throw new KeyHistoryError(`The circle is at generation ${generation}, but its key history holds ${entries.length} earlier keys.`);
        }
        return { sealed: sealedHistory, entries };
    }

    /** The key history this device kept, opened with the AEK given extractable. */
    private async _storedHistory(aek: CryptoKey): Promise<KeyHistory>
    {
        const sealed = await this._store.get<EncodedSealedHistory>('sealedHistory');
        return sealed === undefined ? NO_HISTORY : { sealed, entries: await openHistory(aek, sealed) };
    }

    /**
     * Keeps a device's keys, the commitment it took the AEK with and the key history, and unlocks it with the AEK, given
     * extractable.
     */
    private async _keep(
        deviceId: string,
        secretKey: Uint8Array,
        wrapped: WrappedAEK,
        aek: CryptoKey,
        aekCommitment: string,
        history: KeyHistory,
    ): Promise<void>
    {
        await this._store.put('deviceId', deviceId);
        await this._store.put('secretKey', secretKey);
        await this._store.put('wrappedAek', encodeWrappedAek(wrapped));
        await this._store.put('aekCommitment', aekCommitment);
        await this._store.put('generation', history.entries.length);
        if (history.sealed === undefined) await this._store.delete('sealedHistory');
        else await this._store.put('sealedHistory', history.sealed);
        await this._hold(aek, history);
    }

    /**
     * Unlocks the device with the AEK, given extractable, and the earlier ones from the history: it keeps copies whose
     * bytes can't be read, in memory with the material their derived keys come from, or in the store.
     */
    private async _hold(aek: CryptoKey, history: KeyHistory): Promise<void>
    {
        const raw = await crypto.subtle.exportKey('raw', aek);
        const rawEarlier = history.entries.map(entry => entry.aek);
        if (this._aekInMemory)
        {
            this._held = await Promise.all([raw, ...rawEarlier].map(async bytes => ({
                aek: await importAesKey(bytes),
                material: await rawMaterial(bytes),
            })));
            return;
        }
        await this._store.put('aek', await importAesKey(raw));
        await this._store.put('pastAeks', await Promise.all(rawEarlier.map(bytes => importAesKey(bytes))));
    }

    /** The unlocked AEK, wherever the client keeps it, or undefined while the device is locked. */
    private async _unlockedAek(): Promise<CryptoKey | undefined>
    {
        return this._aekInMemory ? this._held?.[0]?.aek : this._store.get<CryptoKey>('aek');
    }

    /**
     * What `deriveKey` derives from without a passphrase: the material held beside each AEK, the current one's first.
     * Empty while the device is locked.
     */
    private _heldMaterials(): CryptoKey[]
    {
        if (!this._aekInMemory)
        {
            throw new TypeError('deriveKey: pass the passphrase, or make the client with aekInMemory to derive from the unlocked AEK.');
        }
        return (this._held ?? []).map(held => held.material);
    }
}

/** The commitment of an AEK given extractable: SHA-256 of its bytes, base64, as the circle publishes it. */
async function commitmentOf(aek: CryptoKey): Promise<string>
{
    return toBase64(await digest(await crypto.subtle.exportKey('raw', aek)));
}

/** HKDF material from an AEK given extractable, which `deriveKey` derives its keys from. Its bytes can't be read. */
async function derivationMaterial(aek: CryptoKey): Promise<CryptoKey>
{
    return rawMaterial(new Uint8Array(await crypto.subtle.exportKey('raw', aek)));
}

/** HKDF material from an AEK's raw bytes. */
function rawMaterial(raw: ArrayBuffer | Uint8Array): Promise<CryptoKey>
{
    return crypto.subtle.importKey('raw', raw as BufferSource, 'HKDF', false, ['deriveKey']);
}

/** A key for `purpose` from an AEK's material. The AEK is uniformly random, so an empty salt will do; the label gives the domain separation. */
function deriveFrom(material: CryptoKey, purpose: string, extractable: boolean): Promise<CryptoKey>
{
    return crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode(`conseal-derived-key-v1:${purpose}`) },
        material,
        { name: 'AES-GCM', length: 256 },
        extractable,
        ['encrypt', 'decrypt'],
    );
}

/**
 * Unwraps the AEK as a key whose bytes can be read: the client needs them to keep a copy that can't be read (`_hold`),
 * to work out a commitment or to derive a key, and `extractableAek` hands them to the app to seal.
 */
async function unwrapAek(passphrase: string, wrapped: WrappedAEK, secretKey: Uint8Array): Promise<CryptoKey>
{
    try
    {
        return await unwrapKey(passphrase, wrapped.wrappedKey, wrapped.salt, secretKey, true);
    }
    catch (error)
    {
        throw asWrongPassphrase(error);
    }
}

// SubtleCrypto reports a failed AES-GCM unwrap, which is what a wrong passphrase causes, as an OperationError.
function asWrongPassphrase(error: unknown): unknown
{
    if (error instanceof Error && error.name === 'OperationError')
    {
        return new WrongPassphraseError('The passphrase doesn\'t open this device\'s key.');
    }
    return error;
}

/** Whether the circle refused a rotation as out of turn: its generation isn't the one before the rotation's. */
function isStaleRotation(error: unknown): boolean
{
    return error instanceof SyncTransportError && error.status === 409 && error.code === 'stale_rotation';
}
