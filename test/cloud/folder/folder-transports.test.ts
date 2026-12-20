import { afterEach, describe, expect, it } from 'vitest';
import { generateAesKey } from '../../../src/core/index.js';
import { DropboxCircleTransport } from '../../../src/cloud/dropbox/dropbox-circle-transport.js';
import { DropboxSyncTransport } from '../../../src/cloud/dropbox/dropbox-sync-transport.js';
import { FolderCircleTransport } from '../../../src/cloud/folder/folder-circle-transport.js';
import { FolderSyncTransport } from '../../../src/cloud/folder/folder-sync-transport.js';
import { OneDriveCircleTransport } from '../../../src/cloud/onedrive/onedrive-circle-transport.js';
import { OneDriveSyncTransport } from '../../../src/cloud/onedrive/onedrive-sync-transport.js';
import type { BlobRef } from '../../../src/sync/blob-envelope.js';
import type { CircleTransport, NewCircle, NewRotation } from '../../../src/sync/circle-transport.js';
import { CircleClient } from '../../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../../src/sync/circle-store.js';
import { defineCollections, newRecordId } from '../../../src/sync/collections.js';
import { SyncTransportError } from '../../../src/sync/errors.js';
import type { FileSyncTransport } from '../../../src/sync/file-sync-transport.js';
import { KEYRING_COLLECTION } from '../../../src/sync/identity.js';
import type { MergePolicyFactory } from '../../../src/sync/merge-policy.js';
import { MemoryRecordStore } from '../../../src/sync/record-store.js';
import { SyncEngine, type Keyring, type SyncEvent } from '../../../src/sync/sync-engine.js';
import { FakeDropbox } from '../../support/fake-dropbox.js';
import { FakeOneDrive } from '../../support/fake-onedrive.js';

interface Note
{
    title: string;
    attachment?: BlobRef;
}

interface List
{
    items: string[];
}

type Collections = { notes: Note; lists: List };

const NOTES = '7f3a9c21';
const LISTS = '2d81ff04';
const PASSPHRASE = 'correct horse battery staple';

const collections = defineCollections<Collections>({
    notes: { id: NOTES, schemaVersion: 1 },
    lists: { id: LISTS, merge: { fn: 'test.unionItems' }, schemaVersion: 1 },
});

/** Keeps every item either write added. */
const unionItems: MergePolicyFactory = () => ({ local, remote }) => {
    const [mine, theirs] = [local as List | undefined, remote as List | undefined];
    if (mine === undefined || theirs === undefined) return mine ?? theirs;
    return { items: [...new Set([...mine.items, ...theirs.items])].sort() };
};

/** The folders a test made in the browser's private file system, removed after it. */
const made: string[] = [];

async function newFolder(): Promise<FileSystemDirectoryHandle>
{
    const name = crypto.randomUUID();
    made.push(name);
    return (await navigator.storage.getDirectory()).getDirectoryHandle(name, { create: true });
}

async function directoryOf(root: FileSystemDirectoryHandle, folders: string[]): Promise<FileSystemDirectoryHandle>
{
    let directory = root;
    for (const folder of folders)
    {
        directory = await directory.getDirectoryHandle(folder, { create: true });
    }
    return directory;
}

/** Writes a file as the user would, outside the transports. */
async function writeFile(root: FileSystemDirectoryHandle, path: string, bytes: Uint8Array): Promise<void>
{
    const folders = path.split('/');
    const name = folders.pop() as string;
    const writable = await (await (await directoryOf(root, folders)).getFileHandle(name, { create: true })).createWritable();
    await writable.write(bytes as Uint8Array<ArrayBuffer>);
    await writable.close();
}

async function readText(root: FileSystemDirectoryHandle, path: string): Promise<string>
{
    const folders = path.split('/');
    const name = folders.pop() as string;
    const file = await (await (await directoryOf(root, folders)).getFileHandle(name)).getFile();
    return file.text();
}

async function namesIn(root: FileSystemDirectoryHandle, path: string): Promise<string[]>
{
    const names: string[] = [];
    for await (const name of (await directoryOf(root, path.split('/'))).keys()) names.push(name);
    return names.sort();
}

async function deleteFile(root: FileSystemDirectoryHandle, path: string): Promise<void>
{
    const folders = path.split('/');
    const name = folders.pop() as string;
    await (await directoryOf(root, folders)).removeEntry(name);
}

function link(directory: FileSystemDirectoryHandle): FolderSyncTransport
{
    return new FolderSyncTransport({ directory, collections });
}

/** A device's engine, with a store of its own. */
function engine(directory: FileSystemDirectoryHandle, keyring: Keyring): SyncEngine<Collections>
{
    return new SyncEngine<Collections>({
        collections,
        transport: link(directory),
        store: new MemoryRecordStore(),
        keyring,
        mergePolicies: { 'test.unionItems': unionItems },
    });
}

/** A folder and two devices' engines on it, which share an AEK. */
async function twoDevices(): Promise<{ directory: FileSystemDirectoryHandle; one: SyncEngine<Collections>; two: SyncEngine<Collections> }>
{
    const directory = await newFolder();
    const aek = await generateAesKey(false);
    const keyring = { aek: async () => aek };
    return { directory, one: engine(directory, keyring), two: engine(directory, keyring) };
}

function client(directory: FileSystemDirectoryHandle): CircleClient
{
    return new CircleClient({ transport: new FolderCircleTransport({ directory }), store: new MemoryCircleStore() });
}

function recordPath(id: string, version: number): string
{
    return `sync/${NOTES}/${id}/${id}.${version}.json`;
}

/** A rotation a transport can take, with a commitment of its own: a storage can't open what it carries. */
function rotation(generation: number): NewRotation
{
    const random = (length: number) => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(length))));
    return {
        generation,
        aekCommitment: random(32),
        wrappedAek: { wrappedKey: 'd3JhcHBlZA==', salt: 'c2FsdA==' },
        rotationProof: random(32),
        rotationVerifier: random(32),
        sealedHistory: { ciphertext: random(40), iv: random(12) },
    };
}

async function thrownBy(call: Promise<unknown>): Promise<unknown>
{
    return call.then(() => undefined, (error: unknown) => error);
}

async function statusOf(call: Promise<unknown>): Promise<{ status: number; code: string | undefined }>
{
    const error = await thrownBy(call);
    expect(error).toBeInstanceOf(SyncTransportError);
    const { status, code } = error as SyncTransportError;
    return { status, code };
}

afterEach(async () => {
    const root = await navigator.storage.getDirectory();
    for (const name of made.splice(0))
    {
        await root.removeEntry(name, { recursive: true }).catch(() => undefined);
    }
});

describe('FolderSyncTransport', () => {
    it('syncs a record and its blob between two devices, as files that hold only ciphertext', async () => {
        const { directory, one, two } = await twoDevices();
        const id = newRecordId();
        const bytes = new TextEncoder().encode('a photo of the receipt');

        const attachment = await one.attachBlob('notes', id, bytes);
        await one.save('notes', id, { title: 'groceries', attachment });
        await one.sync();
        await two.sync();

        expect(await two.get('notes', id)).toEqual({ title: 'groceries', attachment });
        expect(await two.openBlob('notes', id, attachment)).toEqual(bytes);
        const file = await readText(directory, recordPath(id, 1));
        expect(Object.keys(JSON.parse(file) as object).sort()).toEqual(['ciphertext', 'iv', 'wrappedDek']);
        expect(file).not.toContain('groceries');
        expect(await namesIn(directory, `sync/${NOTES}/${id}`)).toEqual([`${id}.1.json`, attachment.id].sort());
    });

    it('pulls only what changed since its cursor, in pages', async () => {
        const { directory, one } = await twoDevices();
        const ids = [newRecordId(), newRecordId(), newRecordId()];
        for (const id of ids) await one.save('notes', id, { title: id });
        await one.sync();
        const transport = link(directory);

        const first = await transport.pull(NOTES, undefined, 2);
        expect(first.items).toHaveLength(2);
        expect(first.hasMore).toBe(true);
        const second = await transport.pull(NOTES, first.cursor, 2);
        expect(second.items).toHaveLength(1);
        expect(second.hasMore).toBe(false);
        expect([...first.items, ...second.items].map(item => item.id).sort()).toEqual([...ids].sort());
        expect((await transport.pull(NOTES, second.cursor, 2)).items).toEqual([]);

        await one.save('notes', ids[0] as string, { title: 'changed, and longer than it was' });
        await one.sync();

        expect((await transport.pull(NOTES, second.cursor, 2)).items.map(item => item.id)).toEqual([ids[0]]);
    });

    it('refuses a write over a version that changed since, and the engine merges the two', async () => {
        const { directory, one, two } = await twoDevices();
        const id = newRecordId();
        await one.save('lists', id, { items: ['bread'] });
        await one.sync();
        await two.sync();
        const [held] = (await link(directory).pull(LISTS, undefined, 10)).items;

        await one.save('lists', id, { items: ['bread', 'milk'] });
        await one.sync();
        const [stale] = await link(directory).push(LISTS, [{ id, baseVersion: held!.version, deleted: true }]);
        expect(stale).toMatchObject({ id, status: 409 });
        expect(stale!.current!.version).not.toBe(held!.version);

        await two.save('lists', id, { items: ['bread', 'eggs'] });
        expect(await two.sync()).toMatchObject({ merged: 1, failed: [] });
        await one.sync();

        expect(await one.get('lists', id)).toEqual({ items: ['bread', 'eggs', 'milk'] });
    });

    it('writes each version as a new file, and deletes the one it replaced', async () => {
        const { directory, one } = await twoDevices();
        const id = newRecordId();
        for (const title of ['first', 'second', 'third'])
        {
            await one.save('notes', id, { title });
            await one.sync();
        }

        expect(await namesIn(directory, `sync/${NOTES}/${id}`)).toEqual([`${id}.3.json`]);
        // A device that built on the first version writes to a number that is free again, and finds the newer one.
        const [late] = await link(directory).push(NOTES, [{ id, baseVersion: '1', deleted: true }]);
        expect(late).toMatchObject({ id, status: 409, current: { version: '3' } });
        expect(await namesIn(directory, `sync/${NOTES}/${id}`)).toEqual([`${id}.3.json`]);
    });

    it('lists the records it has a file for, the deleted ones too', async () => {
        const { directory, one } = await twoDevices();
        const [kept, deleted] = [newRecordId(), newRecordId()];
        expect(await link(directory).recordIds(NOTES)).toEqual([]);
        await one.save('notes', kept, { title: 'kept' });
        await one.save('notes', deleted, { title: 'deleted' });
        await one.sync();
        await one.remove('notes', deleted);
        await one.sync();

        expect((await link(directory).recordIds(NOTES)).sort()).toEqual([kept, deleted].sort());
    });

    it('lets one of two writes that create a record at once take', async () => {
        const directory = await newFolder();
        const id = newRecordId();
        const item = { id, baseVersion: null, deleted: false as const, ciphertext: 'YQ==', iv: 'YQ==', wrappedDek: 'YQ==' };

        const results = await Promise.all([link(directory).push(NOTES, [item]), link(directory).push(NOTES, [item])]);

        expect(results.map(([result]) => result!.status).sort()).toEqual([200, 409]);
    });

    it('deletes a record\'s blobs with it, leaving a tombstone', async () => {
        const { directory, one, two } = await twoDevices();
        const id = newRecordId();
        const attachment = await one.attachBlob('notes', id, new TextEncoder().encode('a receipt'));
        await one.save('notes', id, { title: 'receipt', attachment });
        await one.sync();
        await two.sync();

        await two.remove('notes', id);
        await two.sync();
        await one.sync();

        expect(await one.get('notes', id)).toBeUndefined();
        expect(await namesIn(directory, `sync/${NOTES}/${id}`)).toEqual([`${id}.2.json`]);
        expect(Object.keys(JSON.parse(await readText(directory, recordPath(id, 2))) as object)).toEqual(['deletedAt']);
    });

    it('deletes one blob and leaves the record\'s others, and takes a delete of a blob already gone', async () => {
        const directory = await newFolder();
        const transport = link(directory);
        const [recordId, kept, dropped] = [newRecordId(), newRecordId(), newRecordId()];
        await transport.putBlob(NOTES, recordId, kept, new Uint8Array([1]));
        await transport.putBlob(NOTES, recordId, dropped, new Uint8Array([2]));

        await transport.deleteBlob(NOTES, recordId, dropped);
        await transport.deleteBlob(NOTES, recordId, dropped);

        expect(await transport.getBlob(NOTES, recordId, dropped)).toBeUndefined();
        expect(await namesIn(directory, `sync/${NOTES}/${recordId}`)).toEqual([kept]);
    });

    it('passes over a record file deleted outside the app, and writes it again on the next change', async () => {
        const { directory, one, two } = await twoDevices();
        const id = newRecordId();
        await one.save('notes', id, { title: 'groceries' });
        await one.sync();
        await two.sync();

        await deleteFile(directory, recordPath(id, 1));
        await two.sync();
        expect(await two.get('notes', id)).toEqual({ title: 'groceries' });

        await two.save('notes', id, { title: 'groceries and bread' });
        expect(await two.sync()).toMatchObject({ pushed: 1, failed: [] });
        await one.sync();

        expect(await one.get('notes', id)).toEqual({ title: 'groceries and bread' });
    });

    it('reports a file edited by hand as unreadable, and syncs the rest', async () => {
        const { directory, one, two } = await twoDevices();
        const [broken, whole] = [newRecordId(), newRecordId()];
        await one.save('notes', whole, { title: 'whole' });
        await one.sync();
        await writeFile(directory, recordPath(broken, 1), new TextEncoder().encode('not JSON'));
        await writeFile(directory, `sync/${NOTES}/notes.txt`, new TextEncoder().encode('not a record'));
        await writeFile(directory, `sync/${NOTES}/${whole}/notes.txt`, new TextEncoder().encode('not a record'));
        const events: SyncEvent<Collections>[] = [];
        two.subscribe(event => events.push(event));

        await two.sync();

        expect(await two.get('notes', whole)).toEqual({ title: 'whole' });
        expect(events).toContainEqual({ type: 'unreadable', collection: 'notes', id: broken });
    });

    it('reads an empty file, as a write cut short leaves, as no file, and writes over it', async () => {
        const { directory, one, two } = await twoDevices();
        const id = newRecordId();
        await writeFile(directory, recordPath(id, 1), new Uint8Array());

        expect((await link(directory).pull(NOTES, undefined, 10)).items).toEqual([]);
        await one.save('notes', id, { title: 'whole' });
        expect(await one.sync()).toMatchObject({ pushed: 1, failed: [] });
        await two.sync();

        expect(await two.get('notes', id)).toEqual({ title: 'whole' });
    });

    it('fails when the folder itself is gone, and never reads it as empty', async () => {
        const directory = await newFolder();
        const transport = link(directory);
        const circle = new FolderCircleTransport({ directory });
        await (await navigator.storage.getDirectory()).removeEntry(directory.name, { recursive: true });

        for (const call of [transport.pull(NOTES, undefined, 10), transport.getBlob(NOTES, newRecordId(), newRecordId()), circle.getCommitment()])
        {
            expect(await thrownBy(call)).toMatchObject({ name: 'NotFoundError' });
        }
    });

    it('starts again from the beginning on a cursor it didn\'t give', async () => {
        const directory = await newFolder();

        expect(await statusOf(link(directory).pull(NOTES, 'AAFz9-dropbox', 10))).toEqual({ status: 400, code: 'invalid_cursor' });
    });

    it('takes a function that returns the directory, called for each of its calls', async () => {
        const directory = await newFolder();
        let calls = 0;
        const source = async (): Promise<FileSystemDirectoryHandle> => {
            calls++;
            return directory;
        };
        const transport = new FolderSyncTransport({ directory: source, collections });
        const [recordId, blobId] = [newRecordId(), newRecordId()];

        await transport.putBlob(NOTES, recordId, blobId, new Uint8Array([1, 2, 3]));

        expect(await transport.getBlob(NOTES, recordId, blobId)).toEqual(new Uint8Array([1, 2, 3]));
        expect(calls).toBeGreaterThanOrEqual(2);
        expect(await new FolderCircleTransport({ directory: source }).getCommitment()).toBeUndefined();
    });

    it('gives the engine every collection, the keyring\'s too', async () => {
        const config = await link(await newFolder()).getConfig();

        expect(config.collections.map(c => c.id)).toEqual([KEYRING_COLLECTION, NOTES, LISTS]);
    });
});

describe('FolderCircleTransport', () => {
    it('sets up a circle as files in the folder, once', async () => {
        const directory = await newFolder();
        const first = client(directory);

        const { aekCommitment, deviceId } = await first.setup(PASSPHRASE, { name: 'this computer' });

        expect(await namesIn(directory, 'circle')).toEqual(['commitment.json', 'devices']);
        expect(await namesIn(directory, 'circle/devices')).toEqual([`${deviceId}.json`]);
        expect(await readText(directory, `circle/devices/${deviceId}.json`)).not.toContain('this computer');
        expect(await new FolderCircleTransport({ directory }).getCommitment()).toBe(aekCommitment);
        expect(await statusOf(client(directory).setup(PASSPHRASE))).toEqual({ status: 409, code: 'circle_exists' });
    });

    it('recovers from the mnemonic in a browser that didn\'t set the folder up, and opens what it holds', async () => {
        const directory = await newFolder();
        const first = client(directory);
        const { mnemonic } = await first.setup(PASSPHRASE);
        const id = newRecordId();
        const written = engine(directory, first);
        await written.save('notes', id, { title: 'from the first computer' });
        await written.sync();

        const second = client(directory);
        await second.recover(mnemonic, 'a new passphrase');
        const read = engine(directory, second);
        await read.sync();

        expect(await read.get('notes', id)).toEqual({ title: 'from the first computer' });
        expect(await second.devices()).toHaveLength(2);
    });

    it('has no join: a request is refused, and none waits', async () => {
        const directory = await newFolder();
        const first = client(directory);
        await first.setup(PASSPHRASE);

        expect(await statusOf(client(directory).startJoin())).toEqual({ status: 403, code: 'join_unsupported' });
        expect(await first.pendingJoins()).toEqual([]);
    });

    it('replaces the circle\'s key, after which only the new words recover', async () => {
        const directory = await newFolder();
        const first = client(directory);
        const { mnemonic, deviceId } = await first.setup(PASSPHRASE);
        const second = client(directory);
        await second.recover(mnemonic, PASSPHRASE);
        const id = newRecordId();
        const written = engine(directory, first);
        await written.save('notes', id, { title: 'written before' });
        await written.sync();

        const rotation = await first.startRotation(PASSPHRASE);
        await rotation.confirm();

        expect(await namesIn(directory, 'circle')).toEqual(['commitment.1.json', 'commitment.json', 'devices', 'history']);
        expect(await namesIn(directory, 'circle/devices')).toEqual([`${deviceId}.json`]);
        expect(await namesIn(directory, 'circle/history')).toHaveLength(1);
        expect(JSON.parse(await readText(directory, 'circle/commitment.1.json'))).toMatchObject({ generation: 1 });
        expect(await second.isRegistered()).toBe(false);
        await expect(client(directory).recover(mnemonic, PASSPHRASE)).rejects.toThrow();
        const recovered = client(directory);
        await recovered.recover(rotation.mnemonic, PASSPHRASE);
        const read = engine(directory, recovered);
        await read.sync();
        expect(await read.get('notes', id)).toEqual({ title: 'written before' });
    });

    it('revokes a device: its file goes, and the circle no longer lists it', async () => {
        const directory = await newFolder();
        const first = client(directory);
        const { mnemonic, deviceId } = await first.setup(PASSPHRASE);
        const second = client(directory);
        const { deviceId: other } = await second.recover(mnemonic, PASSPHRASE);
        const transport = new FolderCircleTransport({ directory });

        await transport.revokeDevice(deviceId);
        await transport.revokeDevice(deviceId);

        expect(await namesIn(directory, 'circle/devices')).toEqual([`${other}.json`]);
        expect((await transport.listDevices()).map(d => d.deviceId)).toEqual([other]);
    });

    it('takes a rotation sent again, clears the join files a copy brought, and refuses a stale one', async () => {
        const directory = await newFolder();
        const { deviceId } = await client(directory).setup(PASSPHRASE);
        const transport = new FolderCircleTransport({ directory });
        const next = rotation(1);
        await transport.rotateCircle(next, deviceId);
        await writeFile(directory, `circle/joins/${'0'.repeat(32)}.json`, new TextEncoder().encode('{}'));
        await writeFile(directory, `circle/joins/${'0'.repeat(32)}.answer.json`, new TextEncoder().encode('{}'));

        await transport.rotateCircle(next, deviceId);

        expect(await namesIn(directory, 'circle/joins')).toEqual([]);
        expect(await statusOf(transport.rotateCircle(rotation(1), deviceId))).toEqual({ status: 409, code: 'stale_rotation' });
        expect(await transport.getCommitment()).toBe(next.aekCommitment);
    });

    it('refuses to revoke the last device', async () => {
        const directory = await newFolder();
        const first = client(directory);
        const { deviceId } = await first.setup(PASSPHRASE);

        expect(await statusOf(new FolderCircleTransport({ directory }).revokeDevice(deviceId))).toEqual({ status: 409, code: 'last_device' });
    });
});

/** A storage as a test uses it: its transports on the folder `account`, and the files they wrote there. */
interface Storage
{
    sync: FileSyncTransport;
    circle: CircleTransport;
    files(): Promise<Map<string, Uint8Array>>;
}

function dropboxStorage(): Storage
{
    const dropbox = new FakeDropbox();
    const options = { accessToken: async () => 'token-1', folder: '/account', fetch: dropbox.fetch };
    return {
        sync: new DropboxSyncTransport({ ...options, collections }),
        circle: new DropboxCircleTransport(options),
        files: async () => new Map(dropbox.files('/account').map(path => [path.slice('/account/'.length), dropbox.read(path) as Uint8Array])),
    };
}

function oneDriveStorage(): Storage
{
    const onedrive = new FakeOneDrive();
    const options = { accessToken: async () => 'token-1', folder: '/account', fetch: onedrive.fetch };
    return {
        sync: new OneDriveSyncTransport({ ...options, collections }),
        circle: new OneDriveCircleTransport(options),
        files: async () => new Map(onedrive.files('account').map(path => [path.slice('account/'.length), onedrive.read(path) as Uint8Array])),
    };
}

async function folderStorage(): Promise<Storage>
{
    const directory = await newFolder();
    const files = new Map<string, Uint8Array>();
    const walk = async (folder: FileSystemDirectoryHandle, prefix: string): Promise<void> => {
        for await (const handle of folder.values())
        {
            if (handle.kind === 'directory') await walk(handle as FileSystemDirectoryHandle, `${prefix}${handle.name}/`);
            else files.set(prefix + handle.name, new Uint8Array(await (await (handle as FileSystemFileHandle).getFile()).arrayBuffer()));
        }
    };
    return {
        sync: link(directory),
        circle: new FolderCircleTransport({ directory }),
        files: async () => {
            files.clear();
            await walk(directory, '');
            return files;
        },
    };
}

describe('the files of the three storages', () => {
    it('are the same after the same writes', async () => {
        const [deviceId, edited, deleted, blobId] = [newRecordId(), newRecordId(), newRecordId(), newRecordId()];
        const circle: NewCircle = {
            deviceId,
            aekCommitment: btoa('c'.repeat(32)),
            wrappedAek: { wrappedKey: 'd3JhcHBlZA==', salt: 'c2FsdA==' },
            rotationVerifier: btoa('v'.repeat(32)),
        };
        const next = rotation(1);
        const sealed = (text: string) => ({ deleted: false as const, ciphertext: btoa(text), iv: 'YQ==', wrappedDek: 'YQ==' });

        const written: Record<string, string>[] = [];
        for (const storage of [dropboxStorage(), oneDriveStorage(), await folderStorage()])
        {
            await storage.circle.createCircle(circle);
            await storage.circle.rotateCircle(next, deviceId);
            await storage.sync.push(NOTES, [{ id: edited, baseVersion: null, ...sealed('one') }, { id: deleted, baseVersion: null, ...sealed('two') }]);
            await storage.sync.putBlob(NOTES, edited, blobId, new Uint8Array([1, 2, 3]));
            await storage.sync.putBlob(NOTES, deleted, blobId, new Uint8Array([4]));
            await storage.sync.push(NOTES, [{ id: edited, baseVersion: '1', ...sealed('three') }, { id: deleted, baseVersion: '1', deleted: true }]);

            expect((await storage.sync.recordIds(NOTES)).sort()).toEqual([edited, deleted].sort());
            // The times each storage's writes were made at are all that may differ.
            written.push(Object.fromEntries([...await storage.files()].sort(([a], [b]) => a.localeCompare(b))
                .map(([path, bytes]) => [path, new TextDecoder().decode(bytes).replace(/\d{4}-\d\d-\d\dT[\d:.]+Z/g, 'a time')])));
        }

        expect(Object.keys(written[0] as object)).toContain(`sync/${NOTES}/${edited}/${edited}.2.json`);
        expect(written[1]).toEqual(written[0]);
        expect(written[2]).toEqual(written[0]);
    });
});

describe.each([['Dropbox', dropboxStorage], ['OneDrive', oneDriveStorage]] as const)('a copy of a %s folder', (_, storage) => {
    it('opens as it is: the words recover it, and its records and blobs read', async () => {
        const source = storage();
        const first = new CircleClient({ transport: source.circle, store: new MemoryCircleStore() });
        const { mnemonic } = await first.setup(PASSPHRASE);
        const written = new SyncEngine<Collections>({
            collections,
            transport: source.sync,
            store: new MemoryRecordStore(),
            keyring: first,
            mergePolicies: { 'test.unionItems': unionItems },
        });
        const id = newRecordId();
        const bytes = new TextEncoder().encode('a scan');
        const attachment = await written.attachBlob('notes', id, bytes);
        await written.save('notes', id, { title: 'kept elsewhere', attachment });
        await written.sync();

        const directory = await newFolder();
        for (const [path, content] of await source.files()) await writeFile(directory, path, content);
        const second = client(directory);
        await second.recover(mnemonic, PASSPHRASE);
        const read = engine(directory, second);
        await read.sync();

        expect(await read.get('notes', id)).toEqual({ title: 'kept elsewhere', attachment });
        expect(await read.openBlob('notes', id, attachment)).toEqual(bytes);
    });
});
