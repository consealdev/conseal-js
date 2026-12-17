import {
    digest,
    generateAesKey,
    generateMnemonic,
    importAesKey,
    importPublicKeyFromJwk,
    seal,
    sealMessage,
    toBase64,
    unseal,
} from '../../src/core/index.js';
import { describe, expect, it } from 'vitest';
import { CircleClient, type PendingJoin } from '../../src/sync/circle-client.js';
import { MemoryCircleStore, type CircleStore } from '../../src/sync/circle-store.js';
import type { CircleTransport, JoinStatus } from '../../src/sync/circle-transport.js';
import { encodeSealed, type EncodedSealed } from '../../src/sync/encoding.js';
import {
    CommitmentMismatchError,
    DeviceNotRegisteredError,
    JoinExpiredError,
    JoinStateError,
    LockedError,
    UnverifiedKeyError,
    WrongPassphraseError,
} from '../../src/sync/errors.js';
import { sealPassphraseCheck } from '../../src/sync/passphrase-check.js';
import { FakeCircleServer } from '../support/fake-circle-server.js';

const PASSPHRASE = 'correct horse battery staple';

function device(server: FakeCircleServer, store: CircleStore = new MemoryCircleStore()): CircleClient
{
    return new CircleClient({ transport: server.transport(), store });
}

/** A device whose client holds the unlocked AEK in memory only. */
function inMemory(server: FakeCircleServer, store: CircleStore = new MemoryCircleStore()): CircleClient
{
    return new CircleClient({ transport: server.transport(), store, aekInMemory: true });
}

/** The AEK's bytes, opened with the passphrase, and given back as a key whose bytes can be read, as an app would. */
async function sealableAek(client: CircleClient): Promise<CryptoKey>
{
    const raw = await crypto.subtle.exportKey('raw', await client.extractableAek(PASSPHRASE));
    return importAesKey(raw, true);
}

async function onlyPendingJoin(approver: CircleClient): Promise<PendingJoin>
{
    const pending = await approver.pendingJoins();
    expect(pending).toHaveLength(1);
    const [join] = pending;
    if (!join) throw new Error('No pending join.');
    return join;
}

/** The fake server's transport with some answers rewritten, the way a dishonest server could answer them. */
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

/**
 * A server that keeps a key of its own for joining devices: it tells them that key's commitment, and seals the key
 * to each request's ephemeral public key, which it relays and so knows.
 */
async function serverKey()
{
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const requests = new Map<string, JsonWebKey>();
    return {
        raw,
        commitment: toBase64(await digest(raw)),
        requests,
        sealFor: async (challengeId: string): Promise<EncodedSealed> =>
        {
            const recipient = await importPublicKeyFromJwk(requests.get(challengeId)!, 'ECDH');
            return encodeSealed(await sealMessage(recipient, raw.buffer as ArrayBuffer));
        },
    };
}

/** Whether two AES keys are the same key: what one seals, the other opens. */
async function sameKey(a: CryptoKey, b: CryptoKey): Promise<boolean>
{
    const message = new TextEncoder().encode('the same circle');
    const { ciphertext, iv } = await seal(a, message.buffer as ArrayBuffer);
    const opened = await unseal(b, ciphertext, iv).catch(() => undefined);
    return opened !== undefined && new TextDecoder().decode(opened) === 'the same circle';
}

describe('CircleClient', () => {
    it('joins a second device, which ends up holding the same AEK', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        const laptop = device(server);
        await phone.setup(PASSPHRASE, { name: 'phone' });

        const session = await laptop.startJoin({ name: 'laptop' });
        const scenes: string[] = [];
        session.subscribe(state => scenes.push(state.scene));

        const join = await onlyPendingJoin(phone);
        expect(join.verificationCode).toBe(session.verificationCode);
        await phone.approveJoin(join, PASSPHRASE, true);

        expect((await session.check()).scene).toBe('authorized');
        await session.finish(PASSPHRASE);

        expect(session.state).toEqual({ scene: 'done', deviceId: session.deviceId });
        expect(scenes).toEqual(['waiting', 'authorized', 'finalizing', 'done']);
        expect(await laptop.status()).toBe('unlocked');
        expect(await sameKey(await phone.aek(), await laptop.aek())).toBe(true);
        expect((await phone.devices()).map(listed => listed.name).sort()).toEqual(['laptop', 'phone']);
        expect(server.challenges.size).toBe(0);
    });

    it('seals each device\'s name and platform: neither the join request nor the server holds them in plain text', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        const laptop = device(server);
        await phone.setup(PASSPHRASE, { name: 'My phone', platform: 'Phone OS' });
        const session = await laptop.startJoin({ name: 'My laptop', platform: 'Laptop OS' });
        const join = await onlyPendingJoin(phone);
        const request = JSON.stringify(join.request);
        await phone.approveJoin(join, PASSPHRASE, true);
        await session.check();
        await session.finish(PASSPHRASE);

        const held = JSON.stringify([...server.devices.values()]);
        for (const text of [request, held]) expect(text).not.toMatch(/My phone|My laptop|Phone OS|Laptop OS/);
        expect(await laptop.devices()).toEqual(expect.arrayContaining([
            expect.objectContaining({ deviceId: await phone.deviceId(), name: 'My phone', platform: 'Phone OS', current: false }),
            expect.objectContaining({ deviceId: session.deviceId, name: 'My laptop', platform: 'Laptop OS', current: true }),
        ]));
    });

    it('lists the devices only while unlocked, since their names open with the AEK', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        const tablet = inMemory(server);
        const { mnemonic } = await phone.setup(PASSPHRASE, { name: 'phone' });
        await tablet.recover(mnemonic, PASSPHRASE, { deviceMeta: { name: 'tablet' } });

        await phone.lock();
        await tablet.lock();

        await expect(phone.devices()).rejects.toThrow(LockedError);
        await expect(tablet.devices()).rejects.toThrow(LockedError);
        await tablet.unlock(PASSPHRASE);
        expect((await tablet.devices()).map(listed => listed.name).sort()).toEqual(['phone', 'tablet']);
    });

    it('lists a device whose sealed name doesn\'t open with no name: one moved from another device, or written without the AEK', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        const { mnemonic } = await phone.setup(PASSPHRASE, { name: 'phone', platform: 'iOS' });
        const tablet = device(server);
        const { deviceId: tabletId } = await tablet.recover(mnemonic, PASSPHRASE, { deviceMeta: { name: 'tablet' } });
        const phoneId = await phone.deviceId() as string;
        const stranger = crypto.randomUUID();

        server.devices.get(tabletId)!.sealedMeta = server.devices.get(phoneId)!.sealedMeta;
        await server.transport().saveWrappedAek(stranger, { wrappedKey: 'AA==', salt: 'AA==' }, { ciphertext: 'AAAA', iv: toBase64(new Uint8Array(12)) });

        const listed = await phone.devices();
        expect(listed.find(listedDevice => listedDevice.deviceId === phoneId)).toMatchObject({ name: 'phone', platform: 'iOS' });
        for (const id of [tabletId, stranger])
        {
            const other = listed.find(listedDevice => listedDevice.deviceId === id);
            expect(other).toBeDefined();
            expect(other?.name).toBeUndefined();
            expect(other?.platform).toBeUndefined();
        }
    });

    it('keeps the stored name when a device saves its key again without one', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        const { mnemonic } = await phone.setup(PASSPHRASE, { name: 'phone', platform: 'iOS' });

        await phone.recover(mnemonic, 'a new passphrase');

        expect(await phone.devices()).toEqual([expect.objectContaining({ name: 'phone', platform: 'iOS', current: true })]);
    });

    it.each<[string, { name?: string; platform?: string }]>([
        ['a name over 256 characters', { name: 'n'.repeat(257) }],
        ['a platform over 64 characters', { platform: 'p'.repeat(65) }],
    ])('refuses %s before anything is sent', async (_, deviceMeta) => {
        const server = new FakeCircleServer();

        await expect(device(server).setup(PASSPHRASE, deviceMeta)).rejects.toThrow(TypeError);
        expect(server.commitment).toBeUndefined();

        const phone = device(server);
        const { mnemonic } = await phone.setup(PASSPHRASE, { name: 'n'.repeat(256), platform: 'p'.repeat(64) });
        await expect(device(server).startJoin(deviceMeta)).rejects.toThrow(TypeError);
        await expect(device(server).recover(mnemonic, PASSPHRASE, { deviceMeta })).rejects.toThrow(TypeError);
        expect(server.challenges.size).toBe(0);
        expect(server.devices.size).toBe(1);
        expect(await phone.devices()).toEqual([expect.objectContaining({ name: 'n'.repeat(256), platform: 'p'.repeat(64) })]);
    });

    it('relays the passphrase check only as ciphertext sealed to the joining device', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        const session = await device(server).startJoin();
        await phone.approveJoin(await onlyPendingJoin(phone), PASSPHRASE, true);

        const held = server.challenges.get(session.challengeId)?.passphraseCheck;
        expect(held && Object.keys(held).sort()).toEqual(['ciphertext', 'ephemeralPublicKey', 'iv']);
        expect(JSON.stringify(held)).not.toContain('hash');
    });

    it('asks the joining device for the approving device\'s passphrase, and lets the user try again', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        const session = await device(server).startJoin();
        await phone.approveJoin(await onlyPendingJoin(phone), PASSPHRASE, true);
        await session.check();

        await expect(session.finish('a different passphrase')).rejects.toBeInstanceOf(WrongPassphraseError);
        expect(session.state.scene).toBe('authorized');

        await session.finish(PASSPHRASE);
        expect(session.state.scene).toBe('done');
    });

    it('fails the join when the key doesn\'t match the account\'s commitment', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        server.commitment = toBase64(crypto.getRandomValues(new Uint8Array(32)));

        const laptop = device(server);
        const session = await laptop.startJoin();
        await phone.approveJoin(await onlyPendingJoin(phone), PASSPHRASE, true);
        await session.check();

        await expect(session.finish(PASSPHRASE)).rejects.toBeInstanceOf(CommitmentMismatchError);
        expect(session.state.scene).toBe('failed');
        expect(await laptop.status()).toBe('unregistered');
        await expect(session.finish(PASSPHRASE)).rejects.toBeInstanceOf(JoinStateError);
    });

    it('shows the approving device a code from its own commitment, not the server\'s', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        server.commitment = toBase64(crypto.getRandomValues(new Uint8Array(32)));

        const session = await device(server).startJoin();
        expect((await onlyPendingJoin(phone)).verificationCode).not.toBe(session.verificationCode);
    });

    it('works out the commitment of a device that didn\'t keep one, at its next unlock', async () => {
        const server = new FakeCircleServer();
        const store = new MemoryCircleStore();
        const phone = device(server, store);
        await phone.setup(PASSPHRASE);
        await store.delete('aekCommitment');

        expect(await phone.status()).toBe('locked');
        await expect(phone.pendingJoins()).rejects.toBeInstanceOf(LockedError);

        await phone.unlock(PASSPHRASE);
        expect(await phone.status()).toBe('unlocked');
        const session = await device(server).startJoin();
        expect((await onlyPendingJoin(phone)).verificationCode).toBe(session.verificationCode);
    });

    it('refuses to start a join on an account with no circle', async () => {
        const server = new FakeCircleServer();
        await expect(device(server).startJoin()).rejects.toBeInstanceOf(CommitmentMismatchError);
        expect(server.challenges.size).toBe(0);
    });

    it('reports a denied join, which can\'t be finished', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        const session = await device(server).startJoin();

        await phone.denyJoin((await onlyPendingJoin(phone)).challengeId);

        expect((await session.check()).scene).toBe('denied');
        await expect(session.finish(PASSPHRASE)).rejects.toBeInstanceOf(JoinStateError);
    });

    it('refuses to approve a request older than the ceremony allows, by the server\'s clock', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        server.now = () => Date.now() - 6 * 60 * 1000;
        await device(server).startJoin();

        const join = await onlyPendingJoin(phone);
        await expect(phone.approveJoin(join, PASSPHRASE, true)).rejects.toBeInstanceOf(JoinExpiredError);
    });

    it('refuses to approve with the wrong passphrase', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        await device(server).startJoin();

        const join = await onlyPendingJoin(phone);
        await expect(phone.approveJoin(join, 'not the passphrase', true)).rejects.toBeInstanceOf(WrongPassphraseError);
    });

    it('locks and unlocks with the passphrase', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);

        await phone.lock();
        expect(await phone.status()).toBe('locked');
        await expect(phone.aek()).rejects.toBeInstanceOf(LockedError);
        await expect(phone.unlock('not the passphrase')).rejects.toBeInstanceOf(WrongPassphraseError);

        await phone.unlock(PASSPHRASE);
        expect(await phone.status()).toBe('unlocked');
    });

    it('derives a key for the app\'s own use that only the passphrase gives, and every device of the circle gets the same', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        const laptop = device(server);
        await phone.setup(PASSPHRASE, { name: 'phone' });
        const session = await laptop.startJoin({ name: 'laptop' });
        await phone.approveJoin(await onlyPendingJoin(phone), PASSPHRASE, true);
        await session.check();
        await session.finish(PASSPHRASE);

        const onPhone = await phone.deriveKey('secrets', { passphrase: PASSPHRASE });
        const onLaptop = await laptop.deriveKey('secrets', { passphrase: PASSPHRASE });
        expect(onPhone.extractable).toBe(false);
        expect(await sameKey(onPhone, onLaptop)).toBe(true);
        expect(await sameKey(onPhone, await phone.deriveKey('secrets', { passphrase: PASSPHRASE }))).toBe(true);

        // Another purpose is another key, and the AEK is not the derived key.
        expect(await sameKey(onPhone, await phone.deriveKey('notes', { passphrase: PASSPHRASE }))).toBe(false);
        expect(await sameKey(onPhone, await phone.aek())).toBe(false);
    });

    it('derives its key only for the passphrase, locked or not', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);

        await expect(phone.deriveKey('secrets', { passphrase: 'not the passphrase' })).rejects.toBeInstanceOf(WrongPassphraseError);
        await expect(phone.deriveKey('', { passphrase: PASSPHRASE })).rejects.toBeInstanceOf(TypeError);

        await phone.lock();
        const key = await phone.deriveKey('secrets', { passphrase: PASSPHRASE });
        expect(key.algorithm.name).toBe('AES-GCM');
        expect(await phone.status()).toBe('locked');
    });

    it('derives the same key as one whose bytes can be read, when asked, for sealing under another key', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);

        const extractable = await phone.deriveKey('secrets', { passphrase: PASSPHRASE, extractable: true });
        expect(extractable.extractable).toBe(true);
        const copy = await importAesKey(new Uint8Array(await crypto.subtle.exportKey('raw', extractable)));
        expect(await sameKey(copy, await phone.deriveKey('secrets', { passphrase: PASSPHRASE }))).toBe(true);
    });

    it('sends a device with no keys to join or recover when it is asked for a derived key', async () => {
        await expect(device(new FakeCircleServer()).deriveKey('secrets', { passphrase: PASSPHRASE })).rejects.toBeInstanceOf(DeviceNotRegisteredError);
    });

    it('fetches its wrapped AEK from the server when it lost the local copy', async () => {
        const server = new FakeCircleServer();
        const store = new MemoryCircleStore();
        const phone = device(server, store);
        await phone.setup(PASSPHRASE);
        await phone.lock();
        await store.delete('wrappedAek');

        await phone.unlock(PASSPHRASE);
        expect(await phone.status()).toBe('unlocked');
    });

    it('sends a device with no keys to join or recover', async () => {
        const server = new FakeCircleServer();
        await device(server).setup(PASSPHRASE);
        const tablet = device(server);

        expect(await tablet.status()).toBe('unregistered');
        expect(await tablet.isRegistered()).toBe(false);
        await expect(tablet.unlock(PASSPHRASE)).rejects.toBeInstanceOf(DeviceNotRegisteredError);
    });

    it('recovers the circle\'s own key from the mnemonic, and can revoke the other devices', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        const { mnemonic } = await phone.setup(PASSPHRASE);
        const tablet = device(server);

        const { deviceId } = await tablet.recover(mnemonic, 'a new passphrase for the tablet', { revokeOtherDevices: true });

        expect(await sameKey(await phone.aek(), await tablet.aek())).toBe(true);
        expect((await tablet.devices()).map(listed => listed.deviceId)).toEqual([deviceId]);
        expect(await phone.isRegistered()).toBe(false);
    });

    it('refuses a recovery phrase from another circle, before registering anything', async () => {
        const server = new FakeCircleServer();
        await device(server).setup(PASSPHRASE);
        const tablet = device(server);

        await expect(tablet.recover(generateMnemonic(), 'a new passphrase')).rejects.toBeInstanceOf(CommitmentMismatchError);
        expect(server.devices.size).toBe(1);
        expect(await tablet.status()).toBe('unregistered');
    });

    it('gives the AEK as a key whose bytes can be read, for the passphrase only, and leaves the device as it was', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        await phone.lock();

        const aek = await phone.extractableAek(PASSPHRASE);
        expect(aek.extractable).toBe(true);
        expect(await phone.status()).toBe('locked');
        await phone.unlock(PASSPHRASE);
        expect(await sameKey(aek, await phone.aek())).toBe(true);
        await expect(phone.extractableAek('not the passphrase')).rejects.toBeInstanceOf(WrongPassphraseError);
    });

    it('unlocks with an AEK the app held, with no passphrase', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        const held = await sealableAek(phone);
        await phone.lock();

        await phone.unlockWithAek(held);
        expect(await phone.status()).toBe('unlocked');
        expect((await phone.aek()).extractable).toBe(false);
        expect(await sameKey(held, await phone.aek())).toBe(true);
    });

    it('refuses an AEK that isn\'t the circle\'s, by the commitment, and stays locked', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        await phone.lock();

        await expect(phone.unlockWithAek(await generateAesKey(true))).rejects.toBeInstanceOf(CommitmentMismatchError);
        expect(await phone.status()).toBe('locked');
    });

    it('refuses an AEK whose bytes can\'t be read, which can\'t be checked against the commitment', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);

        await expect(phone.unlockWithAek(await phone.aek())).rejects.toBeInstanceOf(TypeError);
    });

    it('sends a device with no keys to join or recover when it is given an AEK', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);

        await expect(device(server).unlockWithAek(await sealableAek(phone))).rejects.toBeInstanceOf(DeviceNotRegisteredError);
    });

    it('needs the passphrase to derive a key when it keeps the AEK in its store', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);

        await expect(phone.deriveKey('secrets')).rejects.toBeInstanceOf(TypeError);
    });
});

describe('A client that holds the AEK in memory', () => {
    it('says so, as a client that keeps the AEK in its store does not', () => {
        const server = new FakeCircleServer();

        expect(inMemory(server).aekInMemory).toBe(true);
        expect(device(server).aekInMemory).toBe(false);
    });

    it('never puts the AEK in its store, after a setup, an unlock or an unlock from a held AEK', async () => {
        const server = new FakeCircleServer();
        const store = new MemoryCircleStore();
        const phone = inMemory(server, store);
        await phone.setup(PASSPHRASE);
        expect(await store.get('aek')).toBeUndefined();

        await phone.lock();
        await phone.unlock(PASSPHRASE);
        expect(await store.get('aek')).toBeUndefined();

        const held = await sealableAek(phone);
        await phone.lock();
        await phone.unlockWithAek(held);
        expect(await store.get('aek')).toBeUndefined();
        expect(await phone.status()).toBe('unlocked');
        expect(await store.get('secretKey')).toBeInstanceOf(Uint8Array);
        expect(await store.get('wrappedAek')).toBeDefined();
    });

    it('starts locked as a new client on the same store, as after a reload, and unlocks with the passphrase', async () => {
        const server = new FakeCircleServer();
        const store = new MemoryCircleStore();
        const before = inMemory(server, store);
        await before.setup(PASSPHRASE);

        const after = inMemory(server, store);
        expect(await after.status()).toBe('locked');
        await expect(after.aek()).rejects.toBeInstanceOf(LockedError);

        await after.unlock(PASSPHRASE);
        expect(await after.status()).toBe('unlocked');
        expect(await sameKey(await before.aek(), await after.aek())).toBe(true);
    });

    it('lets go of the AEK and of what derives keys on lock', async () => {
        const server = new FakeCircleServer();
        const phone = inMemory(server);
        await phone.setup(PASSPHRASE);

        await phone.lock();
        expect(await phone.status()).toBe('locked');
        await expect(phone.aek()).rejects.toBeInstanceOf(LockedError);
        await expect(phone.deriveKey('secrets')).rejects.toBeInstanceOf(LockedError);
    });

    it('derives from memory the key the passphrase gives, after every way in', async () => {
        const server = new FakeCircleServer();
        const phone = inMemory(server);
        const { mnemonic } = await phone.setup(PASSPHRASE);
        const fromPassphrase = await phone.deriveKey('secrets', { passphrase: PASSPHRASE });
        const fromMemory = async (client: CircleClient) => sameKey(fromPassphrase, await client.deriveKey('secrets'));

        expect(await fromMemory(phone)).toBe(true);

        await phone.lock();
        await phone.unlock(PASSPHRASE);
        expect(await fromMemory(phone)).toBe(true);

        const held = await sealableAek(phone);
        await phone.lock();
        await phone.unlockWithAek(held);
        expect(await fromMemory(phone)).toBe(true);

        const laptop = inMemory(server);
        const session = await laptop.startJoin();
        await phone.approveJoin(await onlyPendingJoin(phone), PASSPHRASE, true);
        await session.check();
        await session.finish(PASSPHRASE);
        expect(await fromMemory(laptop)).toBe(true);

        const tablet = inMemory(server);
        await tablet.recover(mnemonic, 'a new passphrase for the tablet');
        expect(await fromMemory(tablet)).toBe(true);
    });

    it('derives a key from memory that can\'t be read, and another purpose gives another key', async () => {
        const server = new FakeCircleServer();
        const phone = inMemory(server);
        await phone.setup(PASSPHRASE);

        const key = await phone.deriveKey('secrets');
        expect(key.extractable).toBe(false);
        expect(await sameKey(key, await phone.deriveKey('notes'))).toBe(false);
        expect(await sameKey(key, await phone.aek())).toBe(false);
    });

    it('gives a key whose bytes can be read only with the passphrase', async () => {
        const server = new FakeCircleServer();
        const phone = inMemory(server);
        await phone.setup(PASSPHRASE);

        await expect(phone.deriveKey('secrets', { extractable: true })).rejects.toBeInstanceOf(TypeError);
        const readable = await phone.deriveKey('secrets', { passphrase: PASSPHRASE, extractable: true });
        expect(readable.extractable).toBe(true);
        expect(await sameKey(readable, await phone.deriveKey('secrets'))).toBe(true);
    });

    it('holds the AEK as a key whose bytes can\'t be read', async () => {
        const server = new FakeCircleServer();
        const phone = inMemory(server);
        await phone.setup(PASSPHRASE);

        expect((await phone.aek()).extractable).toBe(false);
    });
});

describe('A join the server answers itself', () => {
    /** A circle on the phone, and a laptop joining it through a server that rewrites `answers`. */
    async function joinThrough(server: FakeCircleServer, answers: Partial<CircleTransport>)
    {
        const phone = device(server);
        await phone.setup(PASSPHRASE, { name: 'phone' });
        const laptop = new CircleClient({ transport: rewritten(server, answers), store: new MemoryCircleStore() });
        const session = await laptop.startJoin({ name: 'laptop' });
        return { phone, laptop, session };
    }

    it('shows codes that differ when it gives the joining device the commitment of a key of its own', async () => {
        const server = new FakeCircleServer();
        const own = await serverKey();
        const { phone, session } = await joinThrough(server, { getCommitment: async () => own.commitment });

        expect((await onlyPendingJoin(phone)).verificationCode).not.toBe(session.verificationCode);
    });

    it('refuses a key the server sealed itself, with no passphrase check', async () => {
        const server = new FakeCircleServer();
        const own = await serverKey();
        const { laptop, session } = await joinThrough(server, {
            getCommitment: async () => own.commitment,
            createJoin: async request =>
            {
                const answer = await server.transport().createJoin(request);
                own.requests.set(answer.challengeId, request.ephemeralPublicKey);
                return answer;
            },
            getJoinStatus: async challengeId => ({ status: 'authorized', sealedAek: await own.sealFor(challengeId) }) as unknown as JoinStatus,
        });

        expect((await session.check()).scene).toBe('authorized');
        await expect(session.finish('any passphrase at all')).rejects.toBeInstanceOf(UnverifiedKeyError);

        expect(session.state.scene).toBe('failed');
        expect(await laptop.status()).toBe('unregistered');
        expect(server.devices.size).toBe(1);
    });

    it('refuses a passphrase check the server made, which only its own guess passes', async () => {
        const server = new FakeCircleServer();
        const own = await serverKey();
        const { laptop, session } = await joinThrough(server, {
            getCommitment: async () => own.commitment,
            createJoin: async request =>
            {
                const answer = await server.transport().createJoin(request);
                own.requests.set(answer.challengeId, request.ephemeralPublicKey);
                return answer;
            },
            getJoinStatus: async challengeId =>
            {
                const sealedAek = await own.sealFor(challengeId);
                const passphraseCheck = await sealPassphraseCheck('the server\'s guess', sealedAek, own.requests.get(challengeId)!);
                return { status: 'authorized', sealedAek, passphraseCheck };
            },
        });

        await session.check();
        await expect(session.finish(PASSPHRASE)).rejects.toBeInstanceOf(WrongPassphraseError);

        expect(session.state.scene).toBe('authorized');
        expect(await laptop.status()).toBe('unregistered');
        expect(server.devices.size).toBe(1);
    });

    it('refuses a real approval\'s check on a key the server swapped in', async () => {
        const server = new FakeCircleServer();
        const own = await serverKey();
        const { phone, laptop, session } = await joinThrough(server, {
            createJoin: async request =>
            {
                const answer = await server.transport().createJoin(request);
                own.requests.set(answer.challengeId, request.ephemeralPublicKey);
                return answer;
            },
            getJoinStatus: async challengeId =>
            {
                const real = await server.transport().getJoinStatus(challengeId);
                if (real.status !== 'authorized') return real;
                return { ...real, sealedAek: await own.sealFor(challengeId) };
            },
        });

        // The user compares the codes and approves on the phone, as they should.
        const join = await onlyPendingJoin(phone);
        expect(join.verificationCode).toBe(session.verificationCode);
        await phone.approveJoin(join, PASSPHRASE, true);

        await session.check();
        await expect(session.finish(PASSPHRASE)).rejects.toBeInstanceOf(UnverifiedKeyError);

        expect(session.state.scene).toBe('failed');
        expect(await laptop.status()).toBe('unregistered');
        expect(server.devices.size).toBe(1);
    });

    it('refuses a passphrase check that doesn\'t open with the joining device\'s key', async () => {
        const server = new FakeCircleServer();
        const phone = device(server);
        await phone.setup(PASSPHRASE);
        const other = await device(server).startJoin();
        await phone.approveJoin(await onlyPendingJoin(phone), PASSPHRASE, true);
        const otherCheck = server.challenges.get(other.challengeId)!.passphraseCheck!;

        const laptop = new CircleClient({
            transport: rewritten(server, {
                getJoinStatus: async challengeId =>
                {
                    const real = await server.transport().getJoinStatus(challengeId);
                    return real.status === 'authorized' ? { ...real, passphraseCheck: otherCheck } : real;
                },
            }),
            store: new MemoryCircleStore(),
        });
        const session = await laptop.startJoin();
        const pending = (await phone.pendingJoins()).find(join => join.challengeId === session.challengeId)!;
        await phone.approveJoin(pending, PASSPHRASE, true);

        await session.check();
        await expect(session.finish(PASSPHRASE)).rejects.toBeInstanceOf(UnverifiedKeyError);
        expect(session.state.scene).toBe('failed');
    });
});
