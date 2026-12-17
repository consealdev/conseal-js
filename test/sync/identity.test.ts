import { generateAesKey, sealMessage, sign, unsealMessage, verify } from '../../src/core/index.js';
import { describe, expect, it } from 'vitest';
import { CircleClient } from '../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../src/sync/circle-store.js';
import { defineCollections, newRecordId } from '../../src/sync/collections.js';
import { KeyringError, SyncTransportError } from '../../src/sync/errors.js';
import { KEYRING_COLLECTION, KEYRING_RECORD_ID, keyringRecordId, newKeyring, type Identity } from '../../src/sync/identity.js';
import { sealRecord } from '../../src/sync/record-envelope.js';
import { MemoryRecordStore } from '../../src/sync/record-store.js';
import { SyncEngine, type Keyring, type SyncEvent } from '../../src/sync/sync-engine.js';
import type { SyncTransport } from '../../src/sync/sync-transport.js';
import { FakeCircleServer } from '../support/fake-circle-server.js';
import { FakeSyncServer } from '../support/fake-sync-server.js';

type Collections = { notes: { title: string } };

const NOTES = '7f3a9c21';
const PASSPHRASE = 'correct horse battery staple';
const MESSAGE = 'a share sent while the user was away';

const collections = defineCollections<Collections>({ notes: { id: NOTES, schemaVersion: 1 } });

function syncServer(): FakeSyncServer
{
    return new FakeSyncServer({ collections: [{ id: NOTES }] });
}

function engine(server: FakeSyncServer, keyring: Keyring, transport: SyncTransport = server.transport()): SyncEngine<Collections>
{
    return new SyncEngine<Collections>({ collections, transport, store: new MemoryRecordStore(), keyring });
}

/** The keyring of a device that holds `aek`, without the circle ceremony around it. */
async function holding(aek?: CryptoKey): Promise<Keyring>
{
    const key = aek ?? await generateAesKey(false);
    return { aek: async () => key };
}

function circleDevice(server: FakeCircleServer): CircleClient
{
    return new CircleClient({ transport: server.transport(), store: new MemoryCircleStore() });
}

/** The public point of a key pair, to tell identities apart. */
async function publicPoint(pair: CryptoKeyPair): Promise<string>
{
    const { x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
    return `${x}.${y}`;
}

function sealTo(identity: Identity, text: string): ReturnType<typeof sealMessage>
{
    return sealMessage(identity.ecdh.publicKey, new TextEncoder().encode(text).buffer as ArrayBuffer);
}

async function open(identity: Identity, sealed: Awaited<ReturnType<typeof sealMessage>>): Promise<string>
{
    const plaintext = await unsealMessage(identity.ecdh.privateKey, sealed.ciphertext, sealed.iv, sealed.ephemeralPublicKey);
    return new TextDecoder().decode(plaintext);
}

function keyringRecords(server: FakeSyncServer): number
{
    return server.records.get(KEYRING_COLLECTION)?.size ?? 0;
}

describe('SyncEngine.identity', () => {
    it('reaches a device that joins the circle, which opens a message sealed to the user before it joined', async () => {
        const circle = new FakeCircleServer();
        const sync = syncServer();
        const phone = circleDevice(circle);
        await phone.setup(PASSPHRASE, { name: 'phone' });
        const phoneSync = engine(sync, phone);
        await phoneSync.sync();
        const sealed = await sealTo(await phoneSync.identity(), MESSAGE);

        const laptop = circleDevice(circle);
        const session = await laptop.startJoin({ name: 'laptop' });
        const [join] = await phone.pendingJoins();
        if (!join) throw new Error('No pending join.');
        await phone.approveJoin(join, PASSPHRASE, true);
        await session.check();
        await session.finish(PASSPHRASE);

        expect(await open(await engine(sync, laptop).identity(), sealed)).toBe(MESSAGE);
    });

    it('comes back with a recovery from the mnemonic, and signs as the user there', async () => {
        const circle = new FakeCircleServer();
        const sync = syncServer();
        const phone = circleDevice(circle);
        const { mnemonic } = await phone.setup(PASSPHRASE);
        const phoneSync = engine(sync, phone);
        await phoneSync.sync();
        const phoneIdentity = await phoneSync.identity();
        const sealed = await sealTo(phoneIdentity, MESSAGE);

        const tablet = circleDevice(circle);
        await tablet.recover(mnemonic, 'a new passphrase for the tablet');
        const tabletIdentity = await engine(sync, tablet).identity();
        const data = new TextEncoder().encode('signed on the tablet').buffer as ArrayBuffer;

        expect(await open(tabletIdentity, sealed)).toBe(MESSAGE);
        expect(await verify(phoneIdentity.ecdsa.publicKey, await sign(tabletIdentity.ecdsa.privateKey, data), data)).toBe(true);
    });

    it('is made once, by the first device to sync, and is the same on every device', async () => {
        const sync = syncServer();
        const keyring = await holding();
        const phone = engine(sync, keyring);
        const laptop = engine(sync, keyring);

        await phone.sync();
        await laptop.sync();
        const [mine, theirs] = [await phone.identity(), await laptop.identity()];

        expect(keyringRecords(sync)).toBe(1);
        expect(await publicPoint(theirs.ecdh)).toBe(await publicPoint(mine.ecdh));
        expect(await publicPoint(theirs.ecdsa)).toBe(await publicPoint(mine.ecdsa));
        expect([mine.ecdh.privateKey.extractable, mine.ecdsa.privateKey.extractable]).toEqual([false, false]);
    });

    it('settles on one identity when two devices make one at once', async () => {
        const sync = syncServer();
        const keyring = await holding();
        const honest = sync.transport();
        let raced = false;
        const phone = engine(sync, keyring);
        const laptop = engine(sync, keyring, {
            ...honest,
            pull: async (collectionId, cursor, limit) => {
                // The laptop's first pull of the keyring comes just before the phone's push lands.
                if (collectionId !== KEYRING_COLLECTION || raced) return honest.pull(collectionId, cursor, limit);
                raced = true;
                return { items: [], cursor: `${KEYRING_COLLECTION}:0`, hasMore: false };
            },
        });

        await phone.sync();
        const written = sync.records.get(KEYRING_COLLECTION)?.get(KEYRING_RECORD_ID)?.version;
        await laptop.sync();

        expect(sync.pushes.filter(push => push.collectionId === KEYRING_COLLECTION)).toHaveLength(2);
        expect(sync.records.get(KEYRING_COLLECTION)?.get(KEYRING_RECORD_ID)?.version).toBe(written);
        expect(await publicPoint((await laptop.identity()).ecdh)).toBe(await publicPoint((await phone.identity()).ecdh));
    });

    it('is written back by a device that holds it once the server has lost it, and stays the same', async () => {
        const sync = syncServer();
        const keyring = await holding();
        const phone = engine(sync, keyring);
        await phone.sync();
        const before = await publicPoint((await phone.identity()).ecdh);

        sync.records.get(KEYRING_COLLECTION)?.delete(KEYRING_RECORD_ID);
        await phone.sync();
        const pushes = sync.pushes.length;
        await phone.sync();

        expect(keyringRecords(sync)).toBe(1);
        expect(sync.pushes).toHaveLength(pushes);
        expect(await publicPoint((await phone.identity()).ecdh)).toBe(before);
        expect(await publicPoint((await engine(sync, keyring).identity()).ecdh)).toBe(before);
    });

    it('takes the keyring another device made meanwhile in place of the one it writes back', async () => {
        const sync = syncServer();
        const keyring = await holding();
        const honest = sync.transport();
        let hidden = false;
        const phone = engine(sync, keyring, {
            ...honest,
            pull: async (collectionId, cursor, limit) => {
                // The phone's pull of the keyring comes just before the laptop's new one lands.
                if (collectionId !== KEYRING_COLLECTION || !hidden) return honest.pull(collectionId, cursor, limit);
                hidden = false;
                return { items: [], cursor: `${KEYRING_COLLECTION}:0`, hasMore: false };
            },
        });
        await phone.sync();
        sync.records.get(KEYRING_COLLECTION)?.delete(KEYRING_RECORD_ID);
        const laptop = engine(sync, keyring);
        await laptop.sync();
        const written = sync.records.get(KEYRING_COLLECTION)?.get(KEYRING_RECORD_ID)?.version;

        hidden = true;
        await phone.sync();

        expect(sync.pushes.filter(push => push.collectionId === KEYRING_COLLECTION)).toHaveLength(3);
        expect(sync.records.get(KEYRING_COLLECTION)?.get(KEYRING_RECORD_ID)?.version).toBe(written);
        expect(await publicPoint((await phone.identity()).ecdh)).toBe(await publicPoint((await laptop.identity()).ecdh));
    });

    it('hands out no key pairs the server hasn\'t taken', async () => {
        const sync = syncServer();
        const honest = sync.transport();
        let online = false;
        const phone = engine(sync, await holding(), {
            ...honest,
            push: async (collectionId, items) => {
                if (!online) throw new SyncTransportError(503);
                return honest.push(collectionId, items);
            },
        });

        await expect(phone.identity()).rejects.toThrow(KeyringError);
        expect(keyringRecords(sync)).toBe(0);

        online = true;
        await expect(phone.identity()).resolves.toBeDefined();
        expect(keyringRecords(sync)).toBe(1);
    });

    it('refuses a keyring sealed under another key, and leaves it on the server', async () => {
        const sync = syncServer();
        await engine(sync, await holding()).sync();
        const stored = structuredClone(sync.records.get(KEYRING_COLLECTION)?.get(KEYRING_RECORD_ID));

        const phone = engine(sync, await holding());

        const refusal = phone.identity();

        await expect(refusal).rejects.toThrow(KeyringError);
        await expect(refusal).rejects.toThrow('The server\'s keyring doesn\'t open under this circle\'s AEK.');
        expect(sync.records.get(KEYRING_COLLECTION)?.get(KEYRING_RECORD_ID)).toEqual(stored);
    });

    it('sends its own keyring once the one that didn\'t open is gone from the server', async () => {
        const sync = syncServer();
        await engine(sync, await holding()).sync();
        const keyring = await holding();
        const phone = engine(sync, keyring);
        await expect(phone.identity()).rejects.toThrow(KeyringError);
        const pushes = sync.pushes.length;
        await phone.sync();
        expect(sync.pushes).toHaveLength(pushes);

        sync.records.get(KEYRING_COLLECTION)?.delete(KEYRING_RECORD_ID);
        const identity = await phone.identity();

        expect(keyringRecords(sync)).toBe(1);
        expect(await publicPoint((await engine(sync, keyring).identity()).ecdh)).toBe(await publicPoint(identity.ecdh));
    });

    it('stays out of the app\'s events and the sync report\'s counts', async () => {
        const sync = syncServer();
        const keyring = await holding();
        await engine(sync, keyring).sync();
        const laptop = engine(sync, keyring);
        const events: SyncEvent<Collections>[] = [];
        laptop.subscribe(event => events.push(event));

        expect(await laptop.sync()).toEqual({ pushed: 0, pulled: 0, merged: 0, failed: [] });
        expect(events).toEqual([]);
        await expect(laptop.identity()).resolves.toBeDefined();
    });
});

describe('SyncEngine.identity across a rotation of the circle\'s key', () => {
    /** A circle of a phone and a laptop that has synced once, with a message sealed to the identity it had. */
    async function circleOfTwo()
    {
        const circle = new FakeCircleServer();
        const sync = syncServer();
        const phone = circleDevice(circle);
        await phone.setup(PASSPHRASE, { name: 'phone' });
        const laptop = circleDevice(circle);
        await admit(phone, laptop);
        const phoneSync = engine(sync, phone);
        await phoneSync.sync();
        const first = await phoneSync.identity();
        return { circle, sync, phone, laptop, phoneSync, first, sealed: await sealTo(first, MESSAGE) };
    }

    async function admit(approver: CircleClient, joining: CircleClient): Promise<void>
    {
        const session = await joining.startJoin({ name: 'laptop' });
        const [join] = await approver.pendingJoins();
        if (!join) throw new Error('No pending join.');
        await approver.approveJoin(join, PASSPHRASE, true);
        await session.check();
        await session.finish(PASSPHRASE);
    }

    it('makes a new identity for the new generation, and keeps the old one to open what was sealed to it', async () => {
        const { sync, phone, phoneSync, first, sealed } = await circleOfTwo();

        await (await phone.startRotation(PASSPHRASE)).confirm();
        const second = await phoneSync.identity();

        expect(second.generation).toBe(1);
        expect(await publicPoint(second.ecdh)).not.toBe(await publicPoint(first.ecdh));
        expect(await publicPoint(second.ecdsa)).not.toBe(await publicPoint(first.ecdsa));
        expect(second.past.map(past => past.generation)).toEqual([0]);
        expect(await publicPoint(second.past[0]!.ecdh)).toBe(await publicPoint(first.ecdh));
        expect(keyringRecords(sync)).toBe(2);
        expect([...sync.records.get(KEYRING_COLLECTION)!.keys()].sort()).toEqual([KEYRING_RECORD_ID, keyringRecordId(1)].sort());
        // A message sealed to the identity before the rotation opens with the old pair, which the engine still holds.
        expect(await open({ ...second.past[0]!, generation: 0, past: [] }, sealed)).toBe(MESSAGE);
    });

    it('seals what is sent to the new identity so that the old private keys can\'t open it', async () => {
        const { phone, phoneSync, first } = await circleOfTwo();
        await (await phone.startRotation(PASSPHRASE)).confirm();
        const second = await phoneSync.identity();

        const sealed = await sealTo(second, MESSAGE);

        expect(await open(second, sealed)).toBe(MESSAGE);
        await expect(open(first, sealed)).rejects.toThrow();
    });

    it('gives the identity of every generation to a device that joins again, or recovers, after the rotation', async () => {
        const { circle, sync, phone, laptop, phoneSync, sealed } = await circleOfTwo();
        const pending = await phone.startRotation(PASSPHRASE);
        await pending.confirm();
        const second = await phoneSync.identity();

        await admit(phone, laptop);
        const laptopIdentity = await engine(sync, laptop).identity();
        const tablet = circleDevice(circle);
        await tablet.recover(pending.mnemonic, 'a new passphrase for the tablet');
        const tabletIdentity = await engine(sync, tablet).identity();

        for (const identity of [laptopIdentity, tabletIdentity])
        {
            expect(identity.generation).toBe(1);
            expect(await publicPoint(identity.ecdh)).toBe(await publicPoint(second.ecdh));
            expect(identity.past.map(past => past.generation)).toEqual([0]);
            expect(await open({ ...identity.past[0]!, generation: 0, past: [] }, sealed)).toBe(MESSAGE);
        }
    });

    it('is made once for the new generation by the first device that syncs after the rotation', async () => {
        const { sync, phone, laptop, phoneSync } = await circleOfTwo();
        await (await phone.startRotation(PASSPHRASE)).confirm();
        await admit(phone, laptop);

        await engine(sync, laptop).sync();
        await phoneSync.sync();

        expect(keyringRecords(sync)).toBe(2);
        expect(await publicPoint((await phoneSync.identity()).ecdh)).toBe(await publicPoint((await engine(sync, laptop).identity()).ecdh));
    });

    it('writes back each generation\'s keyring the server lost, and makes no new identity for an earlier one', async () => {
        const { sync, phone, phoneSync, first } = await circleOfTwo();
        await (await phone.startRotation(PASSPHRASE)).confirm();
        const second = await phoneSync.identity();

        sync.records.get(KEYRING_COLLECTION)?.clear();
        await phoneSync.sync();
        const again = await phoneSync.identity();

        expect(keyringRecords(sync)).toBe(2);
        expect(await publicPoint(again.ecdh)).toBe(await publicPoint(second.ecdh));
        expect(await publicPoint(again.past[0]!.ecdh)).toBe(await publicPoint(first.ecdh));
    });

    it('doesn\'t list an earlier identity this device never held', async () => {
        const { sync, phone } = await circleOfTwo();
        await (await phone.startRotation(PASSPHRASE)).confirm();
        sync.records.get(KEYRING_COLLECTION)?.delete(KEYRING_RECORD_ID);
        const fresh = engine(sync, phone);

        const identity = await fresh.identity();

        expect(identity.generation).toBe(1);
        expect(identity.past).toEqual([]);
    });
});

describe('SyncEngine records across a rotation of the circle\'s key', () => {
    async function rotatedCircle()
    {
        const circle = new FakeCircleServer();
        const sync = syncServer();
        const phone = circleDevice(circle);
        await phone.setup(PASSPHRASE, { name: 'phone' });
        const laptop = circleDevice(circle);
        const session = await laptop.startJoin({ name: 'laptop' });
        const [join] = await phone.pendingJoins();
        if (!join) throw new Error('No pending join.');
        await phone.approveJoin(join, PASSPHRASE, true);
        await session.check();
        await session.finish(PASSPHRASE);
        return { circle, sync, phone, laptop, oldAek: await laptop.aek() };
    }

    it('opens a record sealed before the rotation, and seals the next write under the new key', async () => {
        const { sync, phone, oldAek } = await rotatedCircle();
        const phoneSync = engine(sync, phone);
        const id = newRecordId();
        await phoneSync.save('notes', id, { title: 'before' });
        await phoneSync.sync();
        const storedBefore = sync.records.get(NOTES)?.get(id);
        const sealedBefore = storedBefore?.wrappedDek;

        await (await phone.startRotation(PASSPHRASE)).confirm();
        const events: SyncEvent<Collections>[] = [];
        const fresh = engine(sync, phone);
        fresh.subscribe(event => events.push(event));
        const pushesBefore = sync.pushes.length;
        await fresh.sync();

        expect(await fresh.get('notes', id)).toEqual({ title: 'before' });
        expect(events.filter(event => event.type === 'unreadable')).toEqual([]);
        // Nothing is uploaded again: the record stays as the server holds it, and only the new generation's keyring goes up.
        expect(sync.records.get(NOTES)?.get(id)).toEqual(storedBefore);
        expect(sync.pushes.slice(pushesBefore).map(push => push.collectionId)).toEqual([KEYRING_COLLECTION]);

        // Written again, the record moves to the new key: the revoked device's key no longer opens it.
        await fresh.save('notes', id, { title: 'after' });
        await fresh.sync();
        expect(sync.records.get(NOTES)?.get(id)?.wrappedDek).not.toBe(sealedBefore);
        const revoked = engine(sync, await holding(oldAek));
        const revokedEvents: SyncEvent<Collections>[] = [];
        revoked.subscribe(event => revokedEvents.push(event));
        await revoked.sync();
        expect(revokedEvents).toContainEqual({ type: 'unreadable', collection: 'notes', id });
        expect(await revoked.get('notes', id)).toBeUndefined();
    });

    it('lets a revoked device open nothing written after the rotation, and keeps what it pulled before', async () => {
        const { sync, phone, oldAek } = await rotatedCircle();
        const phoneSync = engine(sync, phone);
        const [before, after] = [newRecordId(), newRecordId()];
        await phoneSync.save('notes', before, { title: 'before' });
        await phoneSync.sync();
        const revoked = engine(sync, await holding(oldAek));
        await revoked.sync();

        await (await phone.startRotation(PASSPHRASE)).confirm();
        const fresh = engine(sync, phone);
        await fresh.save('notes', after, { title: 'after' });
        await fresh.sync();
        const events: SyncEvent<Collections>[] = [];
        revoked.subscribe(event => events.push(event));
        await revoked.sync();

        expect(await revoked.get('notes', before)).toEqual({ title: 'before' });
        expect(await revoked.get('notes', after)).toBeUndefined();
        expect(events).toContainEqual({ type: 'unreadable', collection: 'notes', id: after });
    });

    it('refuses a keyring that a revoked device planted at the new generation\'s id, sealed under the AEK it holds', async () => {
        const { sync, phone, oldAek } = await rotatedCircle();
        await (await phone.startRotation(PASSPHRASE)).confirm();
        const id = keyringRecordId(1);
        const { sealed } = await sealRecord(oldAek, KEYRING_COLLECTION, id, { ...await newKeyring(), schemaVersion: 1 });
        await sync.transport().push(KEYRING_COLLECTION, [{ id, baseVersion: null, deleted: false, ...sealed }]);
        const fresh = engine(sync, phone);

        // The earlier AEKs open an earlier generation's keyring only: this one is the new key's, so it isn't the user's.
        await expect(fresh.identity()).rejects.toBeInstanceOf(KeyringError);

        // The planted record stays on the server: no identity was made over it.
        expect(sync.records.get(KEYRING_COLLECTION)?.get(id)?.wrappedDek).toBe(sealed.wrappedDek);
    });

    it('opens every record on a device that recovers with the newest words', async () => {
        const { circle, sync, phone } = await rotatedCircle();
        const phoneSync = engine(sync, phone);
        const [before, after] = [newRecordId(), newRecordId()];
        await phoneSync.save('notes', before, { title: 'before' });
        await phoneSync.sync();
        const pending = await phone.startRotation(PASSPHRASE);
        await pending.confirm();
        await phoneSync.save('notes', after, { title: 'after' });
        await phoneSync.sync();

        const tablet = circleDevice(circle);
        await tablet.recover(pending.mnemonic, 'a new passphrase for the tablet');
        const tabletSync = engine(sync, tablet);
        await tabletSync.sync();

        expect(await tabletSync.get('notes', before)).toEqual({ title: 'before' });
        expect(await tabletSync.get('notes', after)).toEqual({ title: 'after' });
    });
});
