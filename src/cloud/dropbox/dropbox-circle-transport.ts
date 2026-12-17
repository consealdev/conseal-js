// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { JoinRequest } from '../../core/index.js';
import type {
    CircleHistory,
    CircleTransport,
    JoinStatus,
    NewCircle,
    NewRotation,
    PendingJoinRequest,
    StoredDevice,
} from '../../sync/circle-transport.js';
import { historyFileStem, isRecord, jsonBytes, parseJsonBytes } from '../../sync/cloud-files.js';
import type { EncodedSealed, EncodedSealedHistory, EncodedSealedMeta, EncodedWrappedAek } from '../../sync/encoding.js';
import { SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import {
    checkedFolder,
    DropboxClient,
    isConflict,
    isNotFound,
    type DropboxFile,
    type UploadMode,
} from './dropbox-client.js';
import type { DropboxTransportOptions } from './dropbox-sync-transport.js';

/** How long a join request waits for its answer: the ceremony's limit, as core's `authorizeJoin` keeps it. */
const JOIN_TTL_MS = 5 * 60 * 1000;

/** How long a join request's file stays after its last write, answered or not, before a device listing joins deletes it. */
const STALE_JOIN_MS = 2 * JOIN_TTL_MS;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const CHALLENGE_ID = /^[0-9a-f]{32}$/;
const LIST_PAGE_ITEMS = 100;

/** A device's file: its wrapped AEK, its name and platform sealed under the AEK, and when it joined. */
interface DeviceFile
{
    wrappedAek: EncodedWrappedAek;
    sealedMeta?: EncodedSealedMeta | undefined;
    registeredAt?: string | undefined;
}

/** The commitment file: the circle's AEK commitment, and how many times a rotation has replaced the AEK. */
interface CommitmentFile
{
    aekCommitment: string;
    generation: number;
}

/** A history file: the sealed earlier AEKs, and the generation of the circle they were written for. */
interface HistoryFile
{
    generation: number;
    sealedHistory: EncodedSealedHistory;
}

/** A join request's file: the request, then its answer. */
type JoinFile =
    | { status: 'pending' | 'denied'; request: JoinRequest }
    | { status: 'authorized'; request: JoinRequest; sealedAek: EncodedSealed; passphraseCheck: EncodedSealed };

/**
 * A `CircleTransport` on the user's own Dropbox, with no server: the circle is files in `circle/` in the app's folder,
 * which the devices read and write with the user's own access token.
 *
 * - `circle/commitment.json`: the AEK commitment and the circle's generation, written as a new file that Dropbox
 *   refuses to write over. Only a rotation writes it again, over the version it read, so two rotations of one
 *   generation can't both take.
 * - `circle/history/<commitment>.json`: the AEKs the circle held before the AEK with that commitment, sealed under it,
 *   with the generation it was written for. Each rotation attempt has a file of its own, named from its commitment, so
 *   an attempt that doesn't take can't write over the history of the one that did. A device that joins or recovers
 *   reads the one the commitment file names, and a rotation that took deletes the others.
 * - `circle/devices/<deviceId>.json`: a device's wrapped AEK, its name and platform sealed under the AEK, and when it
 *   joined. Revoking deletes it, and so does a rotation, for every device but the one that rotates.
 * - `circle/joins/<challengeId>.json`: a join request, then its answer, written over the request's version so only
 *   one device answers it. Its time is Dropbox's clock, the `serverReceivedAt` the ceremony takes, and it expires 5
 *   minutes after it; an approval starts a fresh 5 minutes for the joining device to finish. The joining device
 *   deletes it once it has saved its key; a device listing joins deletes the files left over.
 *
 * A device or join file that doesn't parse, such as one edited by hand, is left out of the listings, as the sync
 * transport passes over a record file that isn't a record's.
 *
 * A server keeps the circle's rules even against someone who has the user's sign-in; here the devices keep them, and
 * anyone with the Dropbox login can rewrite the files. The verification codes cover the commitment, so a rewritten
 * commitment or join makes the join fail and hands out no key. Nothing refuses a revoked device: it keeps the access
 * its sign-ins on Dropbox give it, and the AEK it holds, until the user cuts every one of them in Dropbox: Dropbox's
 * own apps on the device, its dropbox.com sessions, and the app's tokens.
 *
 * Every method throws `SyncTransportError` for an answer that isn't a success, and for a request the circle's rules
 * refuse, with the contract's status and code: `409 circle_exists`, `404 no_circle`, `404 unknown_join`,
 * `409 join_not_pending`, `410 join_expired`, `409 join_not_authorized`, `403 join_mismatch`, `409 last_device`,
 * `403 unknown_device` for a device whose file isn't there when it rotates or reads the history, and
 * `409 stale_rotation`.
 * Revoking a device that is gone already succeeds, so a retry is safe. A `401` means the user has to sign in to
 * Dropbox again. A call Dropbox doesn't answer in time throws a `DOMException` named `TimeoutError`: a minute, plus a
 * second for each 10 kB it moves.
 */
export class DropboxCircleTransport implements CircleTransport
{
    private readonly _client: DropboxClient;
    private readonly _folder: string;

    /** @throws TypeError when the folder isn't one Dropbox takes. */
    constructor(options: DropboxTransportOptions)
    {
        this._client = new DropboxClient(options.accessToken, options.fetch);
        this._folder = `${checkedFolder(options.folder)}/circle`;
    }

    public async createCircle(circle: NewCircle): Promise<void>
    {
        const devicePath = this._devicePath(circle.deviceId);
        await this._client.upload(devicePath, 'overwrite', jsonBytes(deviceFile(circle.wrappedAek, circle.sealedMeta, undefined)));
        try
        {
            await this._client.upload(this._commitmentPath(), 'add', jsonBytes({ aekCommitment: circle.aekCommitment, generation: 0 }));
        }
        catch (error)
        {
            if (!isConflict(error)) throw error;
            await this._client.delete(devicePath);
            throw new SyncTransportError(409, { code: 'circle_exists', message: 'The account has a circle already.' });
        }
    }

    public async getCommitment(): Promise<string | undefined>
    {
        return (await this._readCommitment())?.commitment.aekCommitment;
    }

    public async getWrappedAek(deviceId: string): Promise<EncodedWrappedAek | undefined>
    {
        return (await this._readDevice(this._devicePath(deviceId), deviceId))?.wrappedAek;
    }

    public async saveWrappedAek(
        deviceId: string,
        wrappedAek: EncodedWrappedAek,
        sealedMeta: EncodedSealedMeta | undefined,
        challengeId?: string,
    ): Promise<void>
    {
        if (challengeId !== undefined)
        {
            const read = await this._readJoin(this._joinPath(challengeId));
            if (read === undefined) throw new SyncTransportError(404, { code: 'unknown_join', message: 'There is no such join request.' });
            const { join, file } = read;
            if (join.status !== 'authorized') throw new SyncTransportError(409, { code: 'join_not_authorized', message: 'The join request isn\'t approved.' });
            if (join.request.deviceId !== deviceId) throw new SyncTransportError(403, { code: 'join_mismatch', message: 'The join request is another device\'s.' });
            if (isExpired(file)) throw joinExpired();
        }

        const existing = await this._readDevice(this._devicePath(deviceId), deviceId);
        const file = deviceFile(wrappedAek, sealedMeta ?? existing?.sealedMeta, existing?.registeredAt);
        await this._client.upload(this._devicePath(deviceId), 'overwrite', jsonBytes(file));
        if (challengeId !== undefined) await this._client.delete(this._joinPath(challengeId));
    }

    public async createJoin(request: JoinRequest): Promise<{ challengeId: string; aekCommitment: string }>
    {
        const aekCommitment = await this.getCommitment();
        if (aekCommitment === undefined) throw new SyncTransportError(404, { code: 'no_circle', message: 'The account has no circle.' });

        const challengeId = newChallengeId();
        const join: JoinFile = { status: 'pending', request };
        await this._client.upload(this._joinPath(challengeId), 'add', jsonBytes(join));
        return { challengeId, aekCommitment };
    }

    /** A request whose file is gone, deleted as left over or by someone else, reads as expired: there is nothing to answer. */
    public async getJoinStatus(challengeId: string): Promise<JoinStatus>
    {
        const read = await this._readJoin(this._joinPath(challengeId));
        if (read === undefined) return { status: 'expired' };
        const { join, file } = read;
        switch (join.status)
        {
            case 'authorized':
                // The approval wrote the file, so its time is the approval's: the fresh 5 minutes to finish.
                if (isExpired(file)) return { status: 'expired' };
                return { status: 'authorized', sealedAek: join.sealedAek, passphraseCheck: join.passphraseCheck };
            case 'denied':
                return { status: 'denied' };
            default:
                return isExpired(file) ? { status: 'expired' } : { status: 'pending' };
        }
    }

    public async listPendingJoins(): Promise<PendingJoinRequest[]>
    {
        const pending: PendingJoinRequest[] = [];
        for (const file of await this._listFiles(`${this._folder}/joins`))
        {
            const challengeId = idOf(file.name, CHALLENGE_ID);
            if (challengeId === undefined) continue;
            if (ageOf(file) > STALE_JOIN_MS)
            {
                await this._client.delete(this._joinPath(challengeId));
                continue;
            }

            const read = await passOver(this._readJoin(`rev:${file.rev}`));
            if (read?.join.status === 'pending' && !isExpired(file))
            {
                pending.push({ challengeId, request: read.join.request, receivedAt: Date.parse(file.serverModified) });
            }
        }
        return pending.sort((a, b) => a.receivedAt - b.receivedAt);
    }

    public async authorizeJoin(challengeId: string, sealedAek: EncodedSealed, passphraseCheck: EncodedSealed): Promise<void>
    {
        await this._answer(challengeId, request => ({ status: 'authorized', request, sealedAek, passphraseCheck }));
    }

    /** Denying a request that is answered already, or gone, changes nothing. */
    public async denyJoin(challengeId: string): Promise<void>
    {
        try
        {
            await this._answer(challengeId, request => ({ status: 'denied', request }));
        }
        catch (error)
        {
            if (!(error instanceof SyncTransportError) || !['unknown_join', 'join_not_pending', 'join_expired'].includes(error.code ?? '')) throw error;
        }
    }

    public async listDevices(): Promise<StoredDevice[]>
    {
        const devices: StoredDevice[] = [];
        for (const file of await this._listFiles(`${this._folder}/devices`))
        {
            const deviceId = idOf(file.name, UUID);
            if (deviceId === undefined) continue;
            const device = await passOver(this._readDevice(`rev:${file.rev}`, deviceId));
            if (device !== undefined) devices.push({ deviceId, sealedMeta: device.sealedMeta, registeredAt: device.registeredAt });
        }
        return devices;
    }

    /** Revoking a device that is gone already succeeds: with no server, a revoked device and one never seen look alike. */
    public async revokeDevice(deviceId: string): Promise<void>
    {
        const devices = await this.listDevices();
        if (devices.length === 1 && devices[0]?.deviceId === deviceId)
        {
            throw new SyncTransportError(409, { code: 'last_device', message: 'The circle\'s last device can\'t be revoked.' });
        }
        await this._client.delete(this._devicePath(deviceId));
    }

    /**
     * Replaces the circle's AEK. The files go in an order that a rotation cut short leaves safe to run again: the
     * history, then the commitment, which is the step that counts, then the caller's own device file, then the other
     * devices' files and the waiting joins, which go last, so no device is revoked by a rotation that didn't take. The
     * history has a file of its own for each attempt, so one that stops there writes over nothing. The commitment is
     * written over the version read: another rotation that got there first leaves this one a `409 stale_rotation`. A
     * rotation sent again after it took, with the same commitment and generation, goes on from the commitment.
     */
    public async rotateCircle(rotation: NewRotation, callerId: string): Promise<void>
    {
        const devicePath = this._devicePath(callerId);
        const own = await this._readDevice(devicePath, callerId);
        if (own === undefined) throw unknownDevice();

        const read = await this._readCommitment();
        if (read === undefined) throw new SyncTransportError(404, { code: 'no_circle', message: 'The account has no circle.' });
        const { commitment, file } = read;

        const done = commitment.generation === rotation.generation && commitment.aekCommitment === rotation.aekCommitment;
        if (!done && commitment.generation + 1 !== rotation.generation) throw staleRotation();

        const history: HistoryFile = { generation: rotation.generation, sealedHistory: rotation.sealedHistory };
        const historyPath = this._historyPath(rotation.aekCommitment);
        await this._client.upload(historyPath, 'overwrite', jsonBytes(history));
        if (!done)
        {
            const mode: UploadMode = { '.tag': 'update', update: file.rev };
            const next: CommitmentFile = { aekCommitment: rotation.aekCommitment, generation: rotation.generation };
            try
            {
                await this._client.upload(this._commitmentPath(), mode, jsonBytes(next));
            }
            catch (error)
            {
                if (isConflict(error)) throw staleRotation();
                throw error;
            }
        }
        await this._client.upload(devicePath, 'overwrite', jsonBytes(deviceFile(rotation.wrappedAek, rotation.sealedMeta ?? own.sealedMeta, own.registeredAt)));

        for (const device of await this._listFiles(`${this._folder}/devices`))
        {
            const deviceId = idOf(device.name, UUID);
            if (deviceId !== undefined && deviceId !== callerId) await this._client.delete(this._devicePath(deviceId));
        }
        for (const join of await this._listFiles(`${this._folder}/joins`))
        {
            const challengeId = idOf(join.name, CHALLENGE_ID);
            if (challengeId !== undefined) await this._client.delete(this._joinPath(challengeId));
        }
        for (const earlier of await this._listFiles(`${this._folder}/history`))
        {
            if (`${this._folder}/history/${earlier.name}` !== historyPath) await this._client.delete(`${this._folder}/history/${earlier.name}`);
        }
    }

    /**
     * The circle's generation, from the commitment file, and the history written for its commitment. Undefined when
     * there is none, as for a circle that was never rotated.
     */
    public async getHistory(callerId: string): Promise<CircleHistory>
    {
        if (await this._readDevice(this._devicePath(callerId), callerId) === undefined) throw unknownDevice();
        const read = await this._readCommitment();
        if (read === undefined) throw new SyncTransportError(404, { code: 'no_circle', message: 'The account has no circle.' });
        const { generation, aekCommitment } = read.commitment;

        const file = await this._readJson(this._historyPath(aekCommitment));
        if (file === undefined) return { generation, sealedHistory: undefined };
        const history = historyOf(file.value);
        if (history === undefined) throw new SyncProtocolError('The circle\'s history file holds no history.');
        return { generation, sealedHistory: history.generation === generation ? history.sealedHistory : undefined };
    }

    /** Answers a pending request, writing over the version read, so a request another device answered meanwhile isn't answered twice. */
    private async _answer(challengeId: string, answer: (request: JoinRequest) => JoinFile): Promise<void>
    {
        const read = await this._readJoin(this._joinPath(challengeId));
        if (read === undefined) throw new SyncTransportError(404, { code: 'unknown_join', message: 'There is no such join request.' });
        if (read.join.status !== 'pending') throw notPending();
        if (isExpired(read.file)) throw joinExpired();

        const mode: UploadMode = { '.tag': 'update', update: read.file.rev };
        try
        {
            await this._client.upload(this._joinPath(challengeId), mode, jsonBytes(answer(read.join.request)));
        }
        catch (error)
        {
            if (isConflict(error)) throw notPending();
            throw error;
        }
    }

    /** A join request's file, at its path or as `rev:<rev>`, or undefined when there is no such file. */
    private async _readJoin(path: string): Promise<{ join: JoinFile; file: DropboxFile } | undefined>
    {
        const read = await this._readJson(path);
        if (read === undefined) return undefined;
        const join = joinOf(read.value);
        if (join === undefined) throw new SyncProtocolError('A join request\'s file holds no request.');
        return { join, file: read.file };
    }

    /** A device's file, at its path or as `rev:<rev>`, or undefined when there is no such file. */
    private async _readDevice(path: string, deviceId: string): Promise<DeviceFile | undefined>
    {
        const read = await this._readJson(path);
        if (read === undefined) return undefined;
        const device = deviceOf(read.value);
        if (device === undefined) throw new SyncProtocolError(`Device ${deviceId}'s file holds no wrapped AEK.`);
        return device;
    }

    /** The commitment file, with the version it was read at, or undefined when the circle has none. */
    private async _readCommitment(): Promise<{ commitment: CommitmentFile; file: DropboxFile } | undefined>
    {
        const read = await this._readJson(this._commitmentPath());
        if (read === undefined) return undefined;
        const commitment = commitmentOf(read.value);
        if (commitment === undefined) throw new SyncProtocolError('The circle\'s commitment file holds no commitment.');
        return { commitment, file: read.file };
    }

    private async _readJson(path: string): Promise<{ value: unknown; file: DropboxFile } | undefined>
    {
        const download = await this._client.download(path);
        return download && { value: parseJsonBytes(download.bytes), file: download.file };
    }

    /** The files in a folder of the circle, none when the folder isn't there. */
    private async _listFiles(folder: string): Promise<DropboxFile[]>
    {
        const files: DropboxFile[] = [];
        let listing;
        try
        {
            listing = await this._client.list(folder, LIST_PAGE_ITEMS);
        }
        catch (error)
        {
            if (isNotFound(error)) return files;
            throw error;
        }
        for (;;)
        {
            for (const entry of listing.entries)
            {
                if (entry.tag === 'file') files.push(entry);
            }
            if (!listing.hasMore) return files;
            listing = await this._client.listMore(listing.cursor);
        }
    }

    private _commitmentPath(): string
    {
        return `${this._folder}/commitment.json`;
    }

    private _historyPath(aekCommitment: string): string
    {
        const stem = historyFileStem(aekCommitment);
        if (stem === undefined) throw new SyncProtocolError('The circle\'s commitment isn\'t the base64 of 32 bytes.');
        return `${this._folder}/history/${stem}.json`;
    }

    private _devicePath(deviceId: string): string
    {
        if (!UUID.test(deviceId)) throw new SyncTransportError(400, { code: 'invalid_request', message: 'A device id is a UUID in lowercase.' });
        return `${this._folder}/devices/${deviceId}.json`;
    }

    private _joinPath(challengeId: string): string
    {
        if (!CHALLENGE_ID.test(challengeId)) throw new SyncTransportError(400, { code: 'invalid_request', message: 'A challenge id is 32 hex digits.' });
        return `${this._folder}/joins/${challengeId}.json`;
    }
}

/** A challenge id as the contract has it: 128 random bits in lowercase hex. */
function newChallengeId(): string
{
    return [...crypto.getRandomValues(new Uint8Array(16))].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

function unknownDevice(): SyncTransportError
{
    return new SyncTransportError(403, { code: 'unknown_device', message: 'The circle has no such device.' });
}

function staleRotation(): SyncTransportError
{
    return new SyncTransportError(409, { code: 'stale_rotation', message: 'The circle was rotated since this device read it.' });
}

function joinExpired(): SyncTransportError
{
    return new SyncTransportError(410, { code: 'join_expired', message: 'The join request has expired.' });
}

/** What a file read gives, or undefined for a file that doesn't parse, so one bad file leaves a listing whole. */
async function passOver<T>(read: Promise<T | undefined>): Promise<T | undefined>
{
    try
    {
        return await read;
    }
    catch (error)
    {
        if (error instanceof SyncProtocolError) return undefined;
        throw error;
    }
}

function notPending(): SyncTransportError
{
    return new SyncTransportError(409, { code: 'join_not_pending', message: 'The join request is answered already.' });
}

/** How long ago Dropbox received the file's last write, by this device's clock. */
function ageOf(file: DropboxFile): number
{
    return Date.now() - Date.parse(file.serverModified);
}

function isExpired(file: DropboxFile): boolean
{
    return ageOf(file) > JOIN_TTL_MS;
}

/** The id a file's name gives, `<id>.json`, or undefined for a file that isn't the circle's. */
function idOf(name: string, pattern: RegExp): string | undefined
{
    const id = name.endsWith('.json') ? name.slice(0, -'.json'.length) : '';
    return pattern.test(id) ? id : undefined;
}

function commitmentOf(value: unknown): CommitmentFile | undefined
{
    if (!isRecord(value)) return undefined;
    const { aekCommitment, generation } = value;
    if (typeof aekCommitment !== 'string' || typeof generation !== 'number' || !Number.isInteger(generation) || generation < 0) return undefined;
    return { aekCommitment, generation };
}

function historyOf(value: unknown): HistoryFile | undefined
{
    if (!isRecord(value) || !isRecord(value['sealedHistory'])) return undefined;
    const { generation } = value;
    const { ciphertext, iv } = value['sealedHistory'];
    if (typeof generation !== 'number' || !Number.isInteger(generation) || typeof ciphertext !== 'string' || typeof iv !== 'string') return undefined;
    return { generation, sealedHistory: { ciphertext, iv } };
}

function deviceFile(wrappedAek: EncodedWrappedAek, sealedMeta: EncodedSealedMeta | undefined, registeredAt: string | undefined): DeviceFile
{
    return { wrappedAek, sealedMeta, registeredAt: registeredAt ?? new Date().toISOString() };
}

function deviceOf(value: unknown): DeviceFile | undefined
{
    if (!isRecord(value) || !isRecord(value['wrappedAek'])) return undefined;
    const { wrappedKey, salt } = value['wrappedAek'];
    if (typeof wrappedKey !== 'string' || typeof salt !== 'string') return undefined;
    const registeredAt = typeof value['registeredAt'] === 'string' ? value['registeredAt'] : undefined;
    return { wrappedAek: { wrappedKey, salt }, sealedMeta: sealedMetaOf(value['sealedMeta']), registeredAt };
}

/** A device file's sealed name and platform, or undefined when it has none, or one that isn't shaped like one. */
function sealedMetaOf(value: unknown): EncodedSealedMeta | undefined
{
    if (!isRecord(value)) return undefined;
    const { ciphertext, iv } = value;
    return typeof ciphertext === 'string' && typeof iv === 'string' ? { ciphertext, iv } : undefined;
}

function joinOf(value: unknown): JoinFile | undefined
{
    if (!isRecord(value) || !isRecord(value['request'])) return undefined;
    const request = value['request'] as unknown as JoinRequest;
    switch (value['status'])
    {
        case 'pending':
        case 'denied':
            return { status: value['status'], request };
        case 'authorized':
            if (!isRecord(value['sealedAek']) || !isRecord(value['passphraseCheck'])) return undefined;
            return {
                status: 'authorized',
                request,
                sealedAek: value['sealedAek'] as unknown as EncodedSealed,
                passphraseCheck: value['passphraseCheck'] as unknown as EncodedSealed,
            };
        default:
            return undefined;
    }
}
