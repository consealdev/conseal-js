import { digest, toBase64 } from '../../src/core/index.js';
import { describe, expect, it } from 'vitest';
import { CircleClient } from '../../src/sync/circle-client.js';
import { MemoryCircleStore, type CircleStore } from '../../src/sync/circle-store.js';
import type { CircleTransport } from '../../src/sync/circle-transport.js';
import {
    CommitmentMismatchError,
    KeyHistoryError,
    RotationStateError,
    SyncTransportError,
    WrongPassphraseError,
} from '../../src/sync/errors.js';
import { openRecord, sealRecord } from '../../src/sync/record-envelope.js';
import { FakeCircleServer } from '../support/fake-circle-server.js';

const PASSPHRASE = 'correct horse battery staple';
const COLLECTION = '7f3a9c21';
const RECORD = '3b2f6c1e-8d4a-4f0b-9c7e-5a1d2e3f4b6c';

function device(server: FakeCircleServer, store: CircleStore = new MemoryCircleStore(), transport?: CircleTransport): CircleClient
{
    return new CircleClient({ transport: transport ?? server.transport(), store });
}

/** The server's transport with some answers rewritten, as a dishonest or failing one gives them. */
function rewritten(server: FakeCircleServer, answers: Partial<CircleTransport>): CircleTransport
{
    const honest = server.transport();
    return {
        createCircle: circle => honest.createCircle(circle),
        getCommitment: () => honest.getCommitment(),
        getWrappedAek: deviceId => honest.getWrappedAek(deviceId),
        saveWrappedAek: (deviceId, wrappedAek, sealedMeta, challengeId) =>
            honest.saveWrappedAek(deviceId, wrappedAek, sealedMeta, challengeId),
        createJoin: request => honest.createJoin(request),
        getJoinStatus: challengeId => honest.getJoinStatus(challengeId),
        listPendingJoins: callerId => honest.listPendingJoins(callerId),
        authorizeJoin: (challengeId, sealedAek, passphraseCheck, callerId) =>
            honest.authorizeJoin(challengeId, sealedAek, passphraseCheck, callerId),
        denyJoin: (challengeId, callerId) => honest.denyJoin(challengeId, callerId),
        listDevices: callerId => honest.listDevices(callerId),
        revokeDevice: (deviceId, callerId) => honest.revokeDevice(deviceId, callerId),
        rotateCircle: (rotation, callerId) => honest.rotateCircle(rotation, callerId),
        getHistory: callerId => honest.getHistory(callerId),
        ...answers,
    };
}

/** A circle of two devices, the phone and the laptop, and the records the phone sealed under the circle's first AEK. */
async function circleOfTwo()
{
    const server = new FakeCircleServer();
    const phone = device(server);
    const laptop = device(server);
    const { mnemonic } = await phone.setup(PASSPHRASE, { name: 'phone' });
    await join(server, phone, laptop, 'laptop');
    const before = await sealRecord(await phone.aek(), COLLECTION, RECORD, { title: 'written before' });
    return { server, phone, laptop, mnemonic, before: before.sealed };
}

/** Joins `joining` through the ceremony, approved by `approver`, as a device that compares the codes does. */
async function join(server: FakeCircleServer, approver: CircleClient, joining: CircleClient, name: string): Promise<void>
{
    const session = await joining.startJoin({ name });
    const [pending] = await approver.pendingJoins();
    if (!pending) throw new Error('No pending join.');
    expect(pending.verificationCode).toBe(session.verificationCode);
    await approver.approveJoin(pending, PASSPHRASE, true);
    await session.check();
    await session.finish(PASSPHRASE);
    expect(server.challenges.size).toBe(0);
}

async function rawAek(client: CircleClient): Promise<Uint8Array>
{
    return new Uint8Array(await crypto.subtle.exportKey('raw', await client.extractableAek(PASSPHRASE)));
}

describe('CircleClient rotation', () => {
    it('starts with 24 new words and sends nothing until they are confirmed', async () => {
        const { server, phone, mnemonic } = await circleOfTwo();
        const commitment = server.commitment;

        const pending = await phone.startRotation(PASSPHRASE);

        expect(pending.mnemonic.split(' ')).toHaveLength(24);
        expect(pending.mnemonic).not.toBe(mnemonic);
        expect(server.commitment).toBe(commitment);
        expect(server.generation).toBe(0);
        expect(await phone.generation()).toBe(0);
        expect([...server.devices.values()].filter(stored => stored.revoked)).toHaveLength(0);
    });

    it('changes nothing for a rotation that is cancelled, and refuses to confirm it', async () => {
        const { server, phone } = await circleOfTwo();
        const pending = await phone.startRotation(PASSPHRASE);

        pending.cancel();

        await expect(pending.confirm()).rejects.toBeInstanceOf(RotationStateError);
        expect(server.generation).toBe(0);
        expect(await phone.generation()).toBe(0);
    });

    it('refuses a wrong passphrase before it does anything', async () => {
        const { server, phone } = await circleOfTwo();

        await expect(phone.startRotation('not the passphrase')).rejects.toBeInstanceOf(WrongPassphraseError);
        expect(server.generation).toBe(0);
    });

    it('replaces the commitment with the new AEK\'s and the generation with the next, and revokes every other device', async () => {
        const { server, phone, laptop } = await circleOfTwo();
        const oldAek = await rawAek(phone);
        const pending = await phone.startRotation(PASSPHRASE);

        const result = await pending.confirm();

        const newAek = await rawAek(phone);
        expect(toBase64(newAek)).not.toBe(toBase64(oldAek));
        expect(result).toEqual({ generation: 1, aekCommitment: toBase64(await digest(newAek)) });
        expect(server.commitment).toBe(result.aekCommitment);
        expect(server.generation).toBe(1);
        expect(await phone.generation()).toBe(1);
        expect(await phone.status()).toBe('unlocked');
        expect([...server.devices.values()].filter(stored => !stored.revoked).map(stored => stored.deviceId)).toEqual([await phone.deviceId()]);
        // The laptop still holds the old AEK, and the server no longer takes it.
        await expect(laptop.devices()).rejects.toMatchObject({ status: 403, code: 'device_revoked' });
        expect(await server.transport().getWrappedAek((await laptop.deviceId())!)).toBeUndefined();
    });

    it('confirms once: a second confirm after it took is refused, and a second at the same time shares the first', async () => {
        const { server, phone } = await circleOfTwo();
        let sent = 0;
        const honest = server.transport();
        const transport = rewritten(server, {
            rotateCircle: (rotation, callerId) => {
                sent++;
                return honest.rotateCircle(rotation, callerId);
            },
        });
        const rotating = device(server, new MemoryCircleStore(), transport);
        await join(server, phone, rotating, 'tablet');
        const pending = await rotating.startRotation(PASSPHRASE);

        const [first, second] = await Promise.all([pending.confirm(), pending.confirm()]);

        expect(second).toEqual(first);
        expect(sent).toBe(1);
        await expect(pending.confirm()).rejects.toBeInstanceOf(RotationStateError);
    });

    it('can be confirmed again after a failure on the network, with the same words', async () => {
        const { server, phone } = await circleOfTwo();
        let failures = 1;
        const honest = server.transport();
        const transport = rewritten(server, {
            rotateCircle: (rotation, callerId) => {
                if (failures-- > 0) return Promise.reject(new TypeError('Failed to fetch'));
                return honest.rotateCircle(rotation, callerId);
            },
        });
        const rotating = device(server, new MemoryCircleStore(), transport);
        await join(server, phone, rotating, 'tablet');
        const pending = await rotating.startRotation(PASSPHRASE);
        const words = pending.mnemonic;

        await expect(pending.confirm()).rejects.toBeInstanceOf(TypeError);
        expect(await rotating.generation()).toBe(0);
        const result = await pending.confirm();

        expect(result.generation).toBe(1);
        expect(pending.mnemonic).toBe(words);
        expect(server.generation).toBe(1);
    });

    it('takes a rotation the circle took whose answer was lost, when it is made again with the same words', async () => {
        const { server, phone } = await circleOfTwo();
        const honest = server.transport();
        let lost = true;
        const transport = rewritten(server, {
            rotateCircle: async (rotation, callerId) => {
                await honest.rotateCircle(rotation, callerId);
                if (!lost) return;
                lost = false;
                throw new TypeError('Failed to fetch');
            },
        });
        const rotating = device(server, new MemoryCircleStore(), transport);
        await join(server, phone, rotating, 'tablet');
        const pending = await rotating.startRotation(PASSPHRASE);

        await expect(pending.confirm()).rejects.toBeInstanceOf(TypeError);
        expect(server.generation).toBe(1);
        expect(await rotating.generation()).toBe(0);
        // The circle refuses the second as stale, and the commitment it holds is this rotation's own.
        const result = await pending.confirm();

        expect(result).toEqual({ generation: 1, aekCommitment: server.commitment });
        expect(await rotating.generation()).toBe(1);
        expect(await rotating.status()).toBe('unlocked');
        expect(toBase64(await digest(await rawAek(rotating)))).toBe(server.commitment);
    });

    it('refuses a rotation from a member that doesn\'t hold the current key, as one that registered with the sign-in alone', async () => {
        const { server, phone } = await circleOfTwo();
        const commitment = server.commitment;
        const attackerStore = new MemoryCircleStore();
        const attacker = device(new FakeCircleServer(), attackerStore);
        await attacker.setup(PASSPHRASE, { name: 'attacker' });
        // A save with no join: the server can't tell a device that holds the key from one that doesn't.
        await server.transport().saveWrappedAek((await attacker.deviceId())!, (await attackerStore.get('wrappedAek'))!, undefined);
        const member = new CircleClient({ transport: server.transport(), store: attackerStore });

        await expect((await member.startRotation(PASSPHRASE)).confirm()).rejects.toMatchObject({ status: 403, code: 'invalid_rotation_proof' });

        expect(server.commitment).toBe(commitment);
        expect(server.generation).toBe(0);
        expect(await (await phone.startRotation(PASSPHRASE)).confirm()).toMatchObject({ generation: 1 });
    });

    it('lets a join go on from where it stopped when the key history doesn\'t arrive after the device is registered', async () => {
        const { server, phone } = await circleOfTwo();
        await (await phone.startRotation(PASSPHRASE)).confirm();
        const honest = server.transport();
        let failures = 1;
        const transport = rewritten(server, {
            getHistory: callerId => (failures-- > 0 ? Promise.reject(new TypeError('Failed to fetch')) : honest.getHistory(callerId)),
        });
        const joining = device(server, new MemoryCircleStore(), transport);
        const session = await joining.startJoin({ name: 'tablet' });
        const [pending] = await phone.pendingJoins();
        await phone.approveJoin(pending!, PASSPHRASE, true);
        await session.check();

        await expect(session.finish(PASSPHRASE)).rejects.toBeInstanceOf(TypeError);
        expect(await joining.status()).toBe('unregistered');
        await session.finish(PASSPHRASE);

        expect(await joining.status()).toBe('unlocked');
        expect(await joining.generation()).toBe(1);
        expect(await joining.pastAeks()).toHaveLength(1);
        expect((await phone.devices()).map(listed => listed.name).sort()).toEqual(['phone', 'tablet']);
    });

    it('lets a recovery be made again, under the id it registered, when the key history doesn\'t arrive', async () => {
        const { server, phone } = await circleOfTwo();
        const pending = await phone.startRotation(PASSPHRASE);
        await pending.confirm();
        const honest = server.transport();
        let failures = 1;
        const transport = rewritten(server, {
            getHistory: callerId => (failures-- > 0 ? Promise.reject(new TypeError('Failed to fetch')) : honest.getHistory(callerId)),
        });
        const tablet = device(server, new MemoryCircleStore(), transport);

        await expect(tablet.recover(pending.mnemonic, 'a new passphrase')).rejects.toBeInstanceOf(TypeError);
        await tablet.recover(pending.mnemonic, 'a new passphrase');

        expect(await tablet.status()).toBe('unlocked');
        expect([...server.devices.values()].filter(stored => !stored.revoked)).toHaveLength(2);
    });

    it('leaves this device as it was when another rotation took first', async () => {
        const { server, phone } = await circleOfTwo();
        const transport = rewritten(server, {
            rotateCircle: () => Promise.reject(new SyncTransportError(409, { code: 'stale_rotation' })),
        });
        const rotating = device(server, new MemoryCircleStore(), transport);
        await join(server, phone, rotating, 'tablet');
        const pending = await rotating.startRotation(PASSPHRASE);

        await expect(pending.confirm()).rejects.toMatchObject({ status: 409, code: 'stale_rotation' });

        expect(await rotating.generation()).toBe(0);
        expect(await rotating.status()).toBe('unlocked');
        expect(server.generation).toBe(0);
    });

    it('seals what is written after it so that a revoked device can\'t open it, and opens what came before with the earlier keys', async () => {
        const { phone, laptop, before } = await circleOfTwo();
        const revokedAek = await laptop.aek();
        await (await phone.startRotation(PASSPHRASE)).confirm();

        const after = await sealRecord(await phone.aek(), COLLECTION, RECORD, { title: 'written after' });

        await expect(openRecord(revokedAek, COLLECTION, RECORD, after.sealed)).rejects.toThrow();
        // The phone opens both, trying the current AEK and then the ones before it.
        const keys = [await phone.aek(), ...await phone.pastAeks()];
        expect(await openRecord(keys, COLLECTION, RECORD, after.sealed)).toEqual({ title: 'written after' });
        expect(await openRecord(keys, COLLECTION, RECORD, before)).toEqual({ title: 'written before' });
        // And what was written before still opens for the revoked device, which holds the key it was sealed under.
        expect(await openRecord(revokedAek, COLLECTION, RECORD, before)).toEqual({ title: 'written before' });
    });

    it('keeps the earlier keys through a lock and an unlock, under the new AEK', async () => {
        const { phone, before } = await circleOfTwo();
        await (await phone.startRotation(PASSPHRASE)).confirm();

        await phone.lock();
        await phone.unlock(PASSPHRASE);

        expect(await phone.generation()).toBe(1);
        expect(await phone.pastAeks()).toHaveLength(1);
        expect(await openRecord([await phone.aek(), ...await phone.pastAeks()], COLLECTION, RECORD, before)).toEqual({ title: 'written before' });
    });

    it('keeps the earlier keys out of the store when the AEK is held in memory only', async () => {
        const server = new FakeCircleServer();
        const store = new MemoryCircleStore();
        const phone = new CircleClient({ transport: server.transport(), store, aekInMemory: true });
        await phone.setup(PASSPHRASE, { name: 'phone' });
        const before = await sealRecord(await phone.aek(), COLLECTION, RECORD, { title: 'written before' });
        await (await phone.startRotation(PASSPHRASE)).confirm();

        expect(await phone.pastAeks()).toHaveLength(1);
        expect(await store.get('pastAeks')).toBeUndefined();
        expect(await store.get('aek')).toBeUndefined();
        await phone.lock();
        await expect(phone.pastAeks()).rejects.toThrow();
        await phone.unlock(PASSPHRASE);
        expect(await openRecord([await phone.aek(), ...await phone.pastAeks()], COLLECTION, RECORD, before.sealed)).toEqual({ title: 'written before' });
    });

    it('takes a revoked device back only through the ceremony, whose code covers the new commitment', async () => {
        const { server, phone, laptop, before } = await circleOfTwo();
        const oldCommitment = server.commitment;
        await (await phone.startRotation(PASSPHRASE)).confirm();

        // The laptop joins again, as the same device with the same store, and the codes match.
        await join(server, phone, laptop, 'laptop');

        expect(server.commitment).not.toBe(oldCommitment);
        expect(await laptop.generation()).toBe(1);
        expect(await laptop.status()).toBe('unlocked');
        expect(await openRecord([await laptop.aek(), ...await laptop.pastAeks()], COLLECTION, RECORD, before)).toEqual({ title: 'written before' });
        expect((await phone.devices()).map(listed => listed.name).sort()).toEqual(['laptop', 'phone']);
    });

    it('doesn\'t give a device that joins the earlier keys unless it holds the new one: the history is sealed under it', async () => {
        const { server, phone } = await circleOfTwo();
        await (await phone.startRotation(PASSPHRASE)).confirm();
        const joining = device(server);

        await join(server, phone, joining, 'new device');

        expect(await joining.pastAeks()).toHaveLength(1);
        expect(server.sealedHistory?.ciphertext).toBeTypeOf('string');
    });

    it('recovers with the newest words, which open every record, and refuses the old words', async () => {
        const { server, phone, mnemonic, before } = await circleOfTwo();
        const pending = await phone.startRotation(PASSPHRASE);
        await pending.confirm();
        const after = await sealRecord(await phone.aek(), COLLECTION, RECORD, { title: 'written after' });

        const recovered = device(server);
        await recovered.recover(pending.mnemonic, 'a new passphrase');

        expect(await recovered.generation()).toBe(1);
        const keys = [await recovered.aek(), ...await recovered.pastAeks()];
        expect(await openRecord(keys, COLLECTION, RECORD, before)).toEqual({ title: 'written before' });
        expect(await openRecord(keys, COLLECTION, RECORD, after.sealed)).toEqual({ title: 'written after' });
        await expect(device(server).recover(mnemonic, 'a new passphrase')).rejects.toBeInstanceOf(CommitmentMismatchError);
    });

    it('rotates again: each rotation adds a generation, and the newest words open all of them', async () => {
        const { server, phone, before } = await circleOfTwo();
        const firstWords = await phone.startRotation(PASSPHRASE);
        await firstWords.confirm();
        const middle = await sealRecord(await phone.aek(), COLLECTION, RECORD, { title: 'written in between' });
        const secondWords = await phone.startRotation(PASSPHRASE);
        await secondWords.confirm();

        expect(server.generation).toBe(2);
        expect(await phone.pastAeks()).toHaveLength(2);

        const recovered = device(server);
        await recovered.recover(secondWords.mnemonic, 'a new passphrase');
        const keys = [await recovered.aek(), ...await recovered.pastAeks()];
        expect(await recovered.generation()).toBe(2);
        expect(await openRecord(keys, COLLECTION, RECORD, before)).toEqual({ title: 'written before' });
        expect(await openRecord(keys, COLLECTION, RECORD, middle.sealed)).toEqual({ title: 'written in between' });
        await expect(device(server).recover(firstWords.mnemonic, 'a new passphrase')).rejects.toBeInstanceOf(CommitmentMismatchError);
    });

    it('opens the device names after a rotation, under the new AEK', async () => {
        const { phone } = await circleOfTwo();
        await (await phone.startRotation(PASSPHRASE)).confirm();

        expect((await phone.devices()).map(listed => listed.name)).toEqual(['phone']);
    });

    it('derives one key for each AEK the circle has held, the current one first', async () => {
        const server = new FakeCircleServer();
        const phone = new CircleClient({ transport: server.transport(), store: new MemoryCircleStore(), aekInMemory: true });
        await phone.setup(PASSPHRASE, { name: 'phone' });
        const [firstKey] = await phone.deriveKeys('app-purpose');
        await (await phone.startRotation(PASSPHRASE)).confirm();

        const keys = await phone.deriveKeys('app-purpose');

        expect(keys).toHaveLength(2);
        // What was sealed under the key derived before the rotation opens with the second, and the first seals from now on.
        const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, firstKey!, new Uint8Array([1, 2, 3]));
        expect(new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, keys[1]!, sealed))).toEqual(new Uint8Array([1, 2, 3]));
        await expect(crypto.subtle.decrypt({ name: 'AES-GCM', iv: new Uint8Array(12) }, keys[0]!, sealed)).rejects.toThrow();
        expect(await phone.deriveKeys('app-purpose', { passphrase: PASSPHRASE })).toHaveLength(2);
    });

    it('refuses a history the server holds back, or alters, when a device joins or recovers', async () => {
        const { server, phone } = await circleOfTwo();
        const pending = await phone.startRotation(PASSPHRASE);
        await pending.confirm();
        const honest = server.transport();

        for (const history of [
            { generation: 1, sealedHistory: undefined },
            { generation: 2, sealedHistory: server.sealedHistory },
            { generation: 1, sealedHistory: { ciphertext: server.sealedHistory!.ciphertext, iv: toBase64(new Uint8Array(12)) } },
        ])
        {
            const transport = rewritten(server, { getHistory: callerId => honest.getHistory(callerId).then(() => history) });
            await expect(device(server, new MemoryCircleStore(), transport).recover(pending.mnemonic, 'a new passphrase'))
                .rejects.toBeInstanceOf(KeyHistoryError);
        }
    });
});
