import { importAesKey } from '../../src/core/index.js';
import { describe, expect, it } from 'vitest';
import { CircleClient } from '../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../src/sync/circle-store.js';
import { defineCollections, newRecordId } from '../../src/sync/collections.js';
import { LockedError, SyncConfigError, UnreadableRecordError } from '../../src/sync/errors.js';
import { KEYRING_COLLECTION } from '../../src/sync/identity.js';
import { MemoryRecordStore } from '../../src/sync/record-store.js';
import { SyncEngine, type Keyring } from '../../src/sync/sync-engine.js';
import { FakeCircleServer } from '../support/fake-circle-server.js';
import { FakeSyncServer } from '../support/fake-sync-server.js';

interface Note
{
    title: string;
    /** Whether this device holds the note's attachments: a fact about the device, not the note. */
    cached?: boolean;
}

type Collections = { notes: Note };

const NOTES = '7f3a9c21';

const collections = defineCollections<Collections>({
    notes: { id: NOTES, localOnly: ['cached'], schemaVersion: 1 },
});

const PASSPHRASE = 'correct horse battery staple';

/** A keyring that holds the AEK in memory only, as `CircleClient` with `aekInMemory` does, and can be locked. */
interface HeldKeyring extends Keyring
{
    lock(): void;
    unlock(): void;
}

async function heldKeyring(raw: Uint8Array<ArrayBuffer>): Promise<HeldKeyring>
{
    const aek = await importAesKey(raw);
    const material = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
    let locked = false;
    const check = (): void =>
    {
        if (locked) throw new LockedError('The circle is locked on this device.');
    };
    return {
        aekInMemory: true,
        aek: async () =>
        {
            check();
            return aek;
        },
        deriveKey: async purpose =>
        {
            check();
            return crypto.subtle.deriveKey(
                { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: new TextEncoder().encode(`conseal-derived-key-v1:${purpose}`) },
                material,
                { name: 'AES-GCM', length: 256 },
                false,
                ['encrypt', 'decrypt'],
            );
        },
        lock: () =>
        {
            locked = true;
        },
        unlock: () =>
        {
            locked = false;
        },
    };
}

interface Device
{
    engine: SyncEngine<Collections>;
    /** What the app's store holds: the sealed values. */
    store: MemoryRecordStore;
    keyring: HeldKeyring;
}

/** One user's circle: its sync server and the AEK its devices share. */
async function circle(): Promise<{ server: FakeSyncServer; raw: Uint8Array<ArrayBuffer> }>
{
    return { server: new FakeSyncServer({ collections: [{ id: NOTES }] }), raw: crypto.getRandomValues(new Uint8Array(32)) };
}

async function device({ server, raw }: { server: FakeSyncServer; raw: Uint8Array<ArrayBuffer> }, store = new MemoryRecordStore()): Promise<Device>
{
    const keyring = await heldKeyring(raw);
    const engine = new SyncEngine<Collections>({ collections, transport: server.transport(), store, keyring, sealAtRest: true });
    return { engine, store, keyring };
}

/** Everything a store holds, as one string: what someone who reads the device's storage would see. */
async function storedText(store: MemoryRecordStore): Promise<string>
{
    const rows = [];
    for (const collection of [NOTES, 'notes', KEYRING_COLLECTION])
    {
        rows.push(...await store.list(collection, undefined, 1000));
    }
    return JSON.stringify(rows);
}

describe('SyncEngine with sealAtRest', () => {
    it('keeps a plaintext value out of the store after a local edit and a change made offline', async () => {
        const c = await circle();
        const { engine, store } = await device(c);
        const id = newRecordId();

        await engine.save('notes', id, { title: 'groceries', cached: true });
        await engine.sync();
        const offline = newRecordId();
        await engine.save('notes', offline, { title: 'passport number' });
        const text = await storedText(store);

        expect(text).not.toContain('groceries');
        expect(text).not.toContain('passport');
        expect(text).not.toContain('cached');
        expect(await engine.get('notes', id)).toEqual({ title: 'groceries', cached: true });
        expect(await engine.get('notes', offline)).toEqual({ title: 'passport number' });
    });

    it('keeps a plaintext value, and the identity\'s private keys, out of the store after a pull', async () => {
        const c = await circle();
        const phone = await device(c);
        const laptop = await device(c);
        const id = newRecordId();
        await phone.engine.save('notes', id, { title: 'groceries' });
        await phone.engine.sync();

        await laptop.engine.sync();
        await laptop.engine.identity();
        const text = await storedText(laptop.store);

        expect(text).not.toContain('groceries');
        expect(text).not.toContain('"crv"');
        expect(text).not.toContain('"d"');
        expect(await laptop.engine.get('notes', id)).toEqual({ title: 'groceries' });
        expect(await storedText(phone.store)).not.toContain('"crv"');
    });

    it('leaves what isn\'t a value as the engine wrote it: ids, versions and pending marks', async () => {
        const c = await circle();
        const { engine, store } = await device(c);
        const id = newRecordId();
        await engine.save('notes', id, { title: 'groceries' });

        const pending = await store.get('notes', id);
        expect(pending).toMatchObject({ id, version: undefined, pending: true, rev: 1 });
        await engine.sync();
        const synced = await store.get('notes', id);

        expect(synced).toMatchObject({ id, pending: false });
        expect(synced?.version).toBeDefined();
        expect(synced?.value).toEqual({ sealed: 1, iv: expect.any(String), ciphertext: expect.any(String) });
    });

    it('keeps a collection\'s local-only fields on this device, sealed, through a sync', async () => {
        const c = await circle();
        const phone = await device(c);
        const id = newRecordId();
        await phone.engine.save('notes', id, { title: 'groceries', cached: true });

        await phone.engine.sync();
        const other = await device(c);
        await other.engine.sync();

        expect(await phone.engine.get('notes', id)).toEqual({ title: 'groceries', cached: true });
        expect(await other.engine.get('notes', id)).toEqual({ title: 'groceries' });
    });

    it('opens the records after an unlock, and reads and writes none while locked', async () => {
        const c = await circle();
        const { engine, keyring } = await device(c);
        const id = newRecordId();
        await engine.save('notes', id, { title: 'groceries' });

        keyring.lock();
        await expect(engine.get('notes', id)).rejects.toThrow(LockedError);
        await expect(engine.list('notes')).rejects.toThrow(LockedError);
        await expect(engine.save('notes', id, { title: 'changed' })).rejects.toThrow(LockedError);
        await expect(engine.sync()).rejects.toThrow(LockedError);
        keyring.unlock();

        expect(await engine.get('notes', id)).toEqual({ title: 'groceries' });
    });

    it('opens a record after the keyring unlocks again with the same AEK, on a new engine over the same store', async () => {
        const c = await circle();
        const first = await device(c);
        const id = newRecordId();
        await first.engine.save('notes', id, { title: 'groceries' });

        const again = await device(c, first.store);

        expect(await again.engine.get('notes', id)).toEqual({ title: 'groceries' });
    });

    it('doesn\'t open a record under another AEK', async () => {
        const c = await circle();
        const { engine, store } = await device(c);
        const id = newRecordId();
        await engine.save('notes', id, { title: 'groceries' });

        const other = await device(await circle(), store);

        await expect(other.engine.get('notes', id)).rejects.toThrow(UnreadableRecordError);
    });

    it('doesn\'t open a sealed value moved to another record', async () => {
        const c = await circle();
        const { engine, store } = await device(c);
        const [a, b] = [newRecordId(), newRecordId()];
        await engine.save('notes', a, { title: 'groceries' });
        await engine.save('notes', b, { title: 'errands' });
        const moved = await store.get('notes', a);
        const target = await store.get('notes', b);
        if (!moved || !target) throw new Error('Records missing.');

        await store.put('notes', b, { ...target, value: moved.value, rev: target.rev + 1 }, target.rev);

        await expect(engine.get('notes', b)).rejects.toThrow(UnreadableRecordError);
        expect(await engine.get('notes', a)).toEqual({ title: 'groceries' });
    });

    it('doesn\'t open a value the store holds in plaintext', async () => {
        const c = await circle();
        const { engine, store } = await device(c);
        const id = newRecordId();
        await store.put('notes', id, { id, value: { title: 'groceries' }, version: undefined, schemaVersion: 1, pending: false, rejected: undefined, rev: 1 }, undefined);

        await expect(engine.get('notes', id)).rejects.toThrow(UnreadableRecordError);
    });

    it('lists the records opened, in id order, with where each stands, and leaves out the deleted', async () => {
        const c = await circle();
        const { engine } = await device(c);
        const ids = [newRecordId(), newRecordId(), newRecordId()].sort();
        for (const [index, id] of ids.entries()) await engine.save('notes', id, { title: `note ${index}` });
        await engine.sync();
        await engine.remove('notes', ids[1] as string);
        await engine.save('notes', ids[2] as string, { title: 'changed' });

        const listed = await engine.list('notes');

        expect(listed.map(record => [record.id, record.value.title, record.pending])).toEqual([
            [ids[0], 'note 0', false],
            [ids[2], 'changed', true],
        ]);
        expect(listed[0]?.version).toBeDefined();
    });

    it('lists a collection that is longer than one page of the store', async () => {
        const c = await circle();
        const { engine } = await device(c);
        const ids = Array.from({ length: 450 }, () => newRecordId()).sort();
        for (const id of ids) await engine.save('notes', id, { title: id });

        const listed = await engine.list('notes');

        expect(listed.map(record => record.id)).toEqual(ids);
    });

    it('merges what two devices wrote, as it does without it', async () => {
        const c = await circle();
        const phone = await device(c);
        const laptop = await device(c);
        const id = newRecordId();
        await phone.engine.save('notes', id, { title: 'groceries' });
        await phone.engine.sync();
        await laptop.engine.sync();

        await phone.engine.save('notes', id, { title: 'groceries and milk' });
        await phone.engine.sync();
        await laptop.engine.sync();

        expect(await laptop.engine.get('notes', id)).toEqual({ title: 'groceries and milk' });
    });

    it('merges a conflict from the opened pending record, and keeps a local-only field and the stores sealed', async () => {
        const c = await circle();
        const phone = await device(c);
        const laptop = await device(c);
        const id = newRecordId();
        await phone.engine.save('notes', id, { title: 'groceries' });
        await phone.engine.sync();
        await laptop.engine.sync();

        await phone.engine.save('notes', id, { title: 'groceries for Monday' });
        await laptop.engine.save('notes', id, { title: 'groceries for Tuesday', cached: true });
        await phone.engine.sync();
        const report = await laptop.engine.sync();
        await phone.engine.sync();

        expect(report).toMatchObject({ pushed: 1, merged: 1, failed: [] });
        expect(await laptop.engine.get('notes', id)).toEqual({ title: 'groceries for Tuesday', cached: true });
        expect(await phone.engine.get('notes', id)).toEqual({ title: 'groceries for Tuesday' });
        expect(await laptop.engine.sync()).toMatchObject({ pushed: 0, merged: 0, failed: [] });
        for (const { store } of [phone, laptop])
        {
            const text = await storedText(store);
            expect(text).not.toContain('Monday');
            expect(text).not.toContain('Tuesday');
            expect(text).not.toContain('cached');
        }
    });

    it('exports the records opened', async () => {
        const c = await circle();
        const { engine } = await device(c);
        await engine.save('notes', newRecordId(), { title: 'groceries' });

        const chunks: Uint8Array[] = [];
        for await (const chunk of engine.exportAll()) chunks.push(chunk);
        const file = new Blob(chunks as BlobPart[]);

        const imported = await (await device(await circle())).engine.importAll(file);
        expect(imported.added).toBe(1);
    });

    it('works with a CircleClient that holds the AEK in memory, which lock lets go of', async () => {
        const circleServer = new FakeCircleServer();
        const client = new CircleClient({ transport: circleServer.transport(), store: new MemoryCircleStore(), aekInMemory: true });
        await client.setup(PASSPHRASE);
        const sync = new FakeSyncServer({ collections: [{ id: NOTES }] });
        const store = new MemoryRecordStore();
        const engine = new SyncEngine<Collections>({ collections, transport: sync.transport(), store, keyring: client, sealAtRest: true });
        const id = newRecordId();

        await engine.save('notes', id, { title: 'groceries' });
        await engine.sync();
        await client.lock();

        expect(await storedText(store)).not.toContain('groceries');
        await expect(engine.get('notes', id)).rejects.toThrow(LockedError);

        await client.unlock(PASSPHRASE);
        expect(await engine.get('notes', id)).toEqual({ title: 'groceries' });
    });
});

describe('SyncEngine with sealAtRest across a rotation of the circle\'s key', () => {
    async function rotating()
    {
        const circleServer = new FakeCircleServer();
        const client = new CircleClient({ transport: circleServer.transport(), store: new MemoryCircleStore(), aekInMemory: true });
        const { mnemonic } = await client.setup(PASSPHRASE);
        const sync = new FakeSyncServer({ collections: [{ id: NOTES }] });
        const store = new MemoryRecordStore();
        const engine = new SyncEngine<Collections>({ collections, transport: sync.transport(), store, keyring: client, sealAtRest: true });
        return { circleServer, client, sync, store, engine, mnemonic };
    }

    it('opens what was sealed on the device before it, and seals the next write under the new key', async () => {
        const { client, store, engine } = await rotating();
        const [before, after] = [newRecordId(), newRecordId()];
        await engine.save('notes', before, { title: 'groceries' });
        await engine.sync();
        const sealedBefore = JSON.stringify(await store.get('notes', before));

        await (await client.startRotation(PASSPHRASE)).confirm();

        expect(await engine.get('notes', before)).toEqual({ title: 'groceries' });
        await engine.save('notes', before, { title: 'groceries and fruit' });
        await engine.save('notes', after, { title: 'passport number' });
        const text = await storedText(store);
        expect(text).not.toContain('groceries');
        expect(text).not.toContain('passport');
        expect(JSON.stringify(await store.get('notes', before))).not.toBe(sealedBefore);
        expect((await engine.list('notes')).map(record => record.value.title).sort()).toEqual(['groceries and fruit', 'passport number']);
    });

    it('opens the records after a lock and an unlock, the earlier ones included', async () => {
        const { client, engine } = await rotating();
        const id = newRecordId();
        await engine.save('notes', id, { title: 'groceries' });
        await (await client.startRotation(PASSPHRASE)).confirm();

        await client.lock();
        await expect(engine.get('notes', id)).rejects.toThrow(LockedError);
        await client.unlock(PASSPHRASE);

        expect(await engine.get('notes', id)).toEqual({ title: 'groceries' });
    });

    it('opens the records on a device that joins again, which gets the earlier keys with the history', async () => {
        const { circleServer, client, sync, store } = await rotating();
        const engine = new SyncEngine<Collections>({ collections, transport: sync.transport(), store, keyring: client, sealAtRest: true });
        const id = newRecordId();
        await engine.save('notes', id, { title: 'groceries' });
        await engine.sync();
        await (await client.startRotation(PASSPHRASE)).confirm();

        // The laptop joins after the rotation, and pulls a record that was sealed under the circle's first key.
        const laptop = new CircleClient({ transport: circleServer.transport(), store: new MemoryCircleStore(), aekInMemory: true });
        const session = await laptop.startJoin({ name: 'laptop' });
        const [join] = await client.pendingJoins();
        if (!join) throw new Error('No pending join.');
        await client.approveJoin(join, PASSPHRASE, true);
        await session.check();
        await session.finish(PASSPHRASE);
        const laptopEngine = new SyncEngine<Collections>({ collections, transport: sync.transport(), store: new MemoryRecordStore(), keyring: laptop, sealAtRest: true });
        await laptopEngine.sync();

        expect(await laptopEngine.get('notes', id)).toEqual({ title: 'groceries' });
        expect(await laptop.deriveKeys('app-purpose')).toHaveLength(2);
    });

    it('works as before with a keyring that gives one key, and no earlier ones', async () => {
        const c = await circle();
        const { engine } = await device(c);
        const id = newRecordId();

        await engine.save('notes', id, { title: 'groceries' });

        expect(await engine.get('notes', id)).toEqual({ title: 'groceries' });
    });
});

describe('SyncEngine\'s sealAtRest option', () => {
    it('is refused with a keyring that has no AEK held in memory, and says why', async () => {
        const c = await circle();
        const keyring = await heldKeyring(c.raw);
        const make = (kr: Keyring): SyncEngine<Collections> => new SyncEngine<Collections>({
            collections, transport: c.server.transport(), store: new MemoryRecordStore(), keyring: kr, sealAtRest: true,
        });

        expect(() => make({ aek: keyring.aek })).toThrow(SyncConfigError);
        expect(() => make({ aek: keyring.aek })).toThrow(/AEK in memory only/);
        expect(() => make({ aek: keyring.aek, deriveKey: keyring.deriveKey })).toThrow(SyncConfigError);
        expect(() => make({ aek: keyring.aek, aekInMemory: true })).toThrow(SyncConfigError);
    });

    it('is refused with a CircleClient that keeps the AEK in its store', async () => {
        const client = new CircleClient({ transport: new FakeCircleServer().transport(), store: new MemoryCircleStore() });

        expect(() => new SyncEngine<Collections>({
            collections,
            transport: new FakeSyncServer({ collections: [{ id: NOTES }] }).transport(),
            store: new MemoryRecordStore(),
            keyring: client,
            sealAtRest: true,
        })).toThrow(/AEK in memory only/);
    });

    it('is off unless it is set: the store holds the values as before', async () => {
        const c = await circle();
        const store = new MemoryRecordStore();
        const engine = new SyncEngine<Collections>({ collections, transport: c.server.transport(), store, keyring: await heldKeyring(c.raw) });
        const id = newRecordId();

        await engine.save('notes', id, { title: 'groceries' });

        expect((await store.get('notes', id))?.value).toEqual({ title: 'groceries' });
    });
});
