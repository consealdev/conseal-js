import { generateAesKey } from '../../../src/core/index.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { OneDriveSyncTransport, type OneDriveSyncTransportOptions } from '../../../src/cloud/onedrive/onedrive-sync-transport.js';
import { onedriveTokenSource, type OneDriveTokens } from '../../../src/cloud/onedrive/sign-in.js';
import type { BlobRef } from '../../../src/sync/blob-envelope.js';
import { defineCollections, newRecordId } from '../../../src/sync/collections.js';
import { SyncConfigError, SyncTransportError } from '../../../src/sync/errors.js';
import type { FetchFunction } from '../../../src/sync/fetch-client.js';
import { KEYRING_COLLECTION, KEYRING_RECORD_ID } from '../../../src/sync/identity.js';
import type { PushItem } from '../../../src/sync/sync-transport.js';
import type { MergePolicyFactory } from '../../../src/sync/merge-policy.js';
import { MemoryRecordStore } from '../../../src/sync/record-store.js';
import { SyncEngine, type SyncEvent } from '../../../src/sync/sync-engine.js';
import { FakeOneDrive } from '../../support/fake-onedrive.js';
import { silentFetch } from '../../support/silent-fetch.js';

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
const FOLDER = '/conseal';
const ROOT = 'conseal';

const collections = defineCollections<Collections>({
    notes: { id: NOTES, schemaVersion: 1 },
    lists: { id: LISTS, merge: { fn: 'test.unionItems' }, schemaVersion: 1 },
});

/** Keeps every item either device added. */
const unionItems: MergePolicyFactory = () => ({ local, remote }) => {
    const [mine, theirs] = [local as List | undefined, remote as List | undefined];
    if (mine === undefined || theirs === undefined) return mine ?? theirs;
    return { items: [...new Set([...mine.items, ...theirs.items])].sort() };
};

/** One user: their OneDrive and the AEK their devices share. */
interface User
{
    onedrive: FakeOneDrive;
    aek: CryptoKey;
}

async function user(): Promise<User>
{
    return { onedrive: new FakeOneDrive(), aek: await generateAesKey(false) };
}

function transport({ onedrive }: User, options: Partial<OneDriveSyncTransportOptions> = {}): OneDriveSyncTransport
{
    return new OneDriveSyncTransport({ accessToken: async () => 'token-1', folder: FOLDER, collections, fetch: onedrive.fetch, ...options });
}

function device(u: User, link: OneDriveSyncTransport = transport(u)): SyncEngine<Collections>
{
    return new SyncEngine<Collections>({
        collections,
        transport: link,
        store: new MemoryRecordStore(),
        keyring: { aek: async () => u.aek },
        mergePolicies: { 'test.unionItems': unionItems },
    });
}

/** Where a record's file of one version is: in the record's own folder, with its blobs. */
function recordPath(collectionId: string, id: string, version = 1): string
{
    return `${ROOT}/sync/${collectionId}/${id}/${id}.${version}.json`;
}

/** The record files of a collection, by name. */
function recordFiles(u: User, collectionId: string): string[]
{
    return u.onedrive.files(`${ROOT}/sync/${collectionId}`).map(path => path.split('/').pop() ?? '').filter(name => name.endsWith('.json'));
}

/** A key pair's public key, to tell identities apart. */
async function publicKeyJwk(pair: CryptoKeyPair): Promise<JsonWebKey>
{
    return crypto.subtle.exportKey('jwk', pair.publicKey);
}

function text(bytes: Uint8Array | undefined): string
{
    return new TextDecoder().decode(bytes);
}

/** A write of a record's sealed content, over the version `baseVersion`, or creating it. */
function write(id: string, baseVersion: string | null, ciphertext = 'c'): PushItem
{
    return { id, baseVersion, deleted: false, ciphertext, iv: 'i', wrappedDek: 'w' };
}

function bytesOf(value: string): Uint8Array
{
    return new TextEncoder().encode(value);
}

describe('OneDriveSyncTransport', () => {
    afterEach(() => {
        vi.useRealTimers();
    });

    it('syncs a record between two devices as a file in the app folder that holds only ciphertext', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();

        await phone.save('notes', id, { title: 'groceries' });
        expect(await phone.sync()).toEqual({ pushed: 1, pulled: 1, merged: 0, failed: [] });
        await laptop.sync();

        expect(await laptop.get('notes', id)).toEqual({ title: 'groceries' });
        const file = JSON.parse(text(u.onedrive.read(recordPath(NOTES, id))));
        expect(Object.keys(file).sort()).toEqual(['ciphertext', 'iv', 'wrappedDek']);
        expect(JSON.stringify(file)).not.toContain('groceries');
    });

    it('syncs a blob, and deletes it with its record, leaving a tombstone', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        const bytes = bytesOf('a photo of the receipt');

        const attachment = await phone.attachBlob('notes', id, bytes);
        await phone.save('notes', id, { title: 'receipt', attachment });
        await phone.sync();
        await laptop.sync();

        expect(await laptop.openBlob('notes', id, attachment)).toEqual(bytes);
        expect(u.onedrive.files(`${ROOT}/sync/${NOTES}/${id}`)).toEqual([recordPath(NOTES, id), `${ROOT}/sync/${NOTES}/${id}/${attachment.id}`].sort());

        await laptop.remove('notes', id);
        await laptop.sync();
        await phone.sync();

        expect(await phone.get('notes', id)).toBeUndefined();
        expect(u.onedrive.files(`${ROOT}/sync/${NOTES}/${id}`)).toEqual([recordPath(NOTES, id, 2)]);
        expect(Object.keys(JSON.parse(text(u.onedrive.read(recordPath(NOTES, id, 2)))))).toEqual(['deletedAt']);
    });

    it('never writes over a file: each save is the next version of the record, and the one it replaced is deleted', async () => {
        const u = await user();
        const phone = device(u);
        const id = newRecordId();

        await phone.save('notes', id, { title: 'one' });
        await phone.sync();
        expect(recordFiles(u, NOTES)).toEqual([`${id}.1.json`]);

        await phone.save('notes', id, { title: 'two' });
        await phone.sync();
        await phone.save('notes', id, { title: 'three' });
        await phone.sync();

        expect(recordFiles(u, NOTES)).toEqual([`${id}.3.json`]);
        expect(u.onedrive.calls.filter(call => call === 'PUT content')).toHaveLength(4);
        expect(await device(u).sync()).toMatchObject({ pulled: 1 });
    });

    it('creates each version with the create-only flag, so OneDrive refuses a file that is there', async () => {
        const u = await user();
        const urls: string[] = [];
        const fetch: FetchFunction = (url, init) => {
            if (init.method === 'PUT') urls.push(url);
            return u.onedrive.fetch(url, init);
        };
        const link = transport(u, { fetch });
        const id = newRecordId();

        await link.push(NOTES, [write(id, null, 'c')]);

        expect(urls).toHaveLength(1);
        expect(new URL(urls[0] ?? '').searchParams.get('@microsoft.graph.conflictBehavior')).toBe('fail');
    });

    it('answers a write over a version another device replaced with a conflict, and the current version', async () => {
        const u = await user();
        const phone = device(u);
        const id = newRecordId();
        await phone.save('notes', id, { title: 'one' });
        await phone.sync();
        const link = transport(u);

        const [first] = await link.push(NOTES, [write(id, '1', 'c2')]);
        const [second] = await link.push(NOTES, [write(id, '1', 'c2')]);

        expect(first).toEqual({ id, status: 200, version: '2' });
        expect(second).toMatchObject({ id, status: 409, current: { id, version: '2', ciphertext: 'c2', iv: 'i', wrappedDek: 'w', deletedAt: null } });
    });

    it('answers a create of a record that is there with a conflict', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        const item = write(id, null, 'c');
        await link.push(NOTES, [item]);

        const [result] = await link.push(NOTES, [write(id, null, 'other')]);

        expect(result).toMatchObject({ id, status: 409, current: { version: '1', ciphertext: 'c' } });
    });

    it('finds the current version of a conflicted record: the newest of the versions from the one that conflicted', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        u.onedrive.write(recordPath(NOTES, id, 2), bytesOf('{"ciphertext":"two","iv":"i","wrappedDek":"w"}'));
        u.onedrive.write(recordPath(NOTES, id, 3), bytesOf('{"ciphertext":"three","iv":"i","wrappedDek":"w"}'));

        const [result] = await link.push(NOTES, [write(id, '1')]);

        expect(result).toMatchObject({ id, status: 409, current: { version: '3', ciphertext: 'three' } });
    });

    it('finds the current version of a conflicted record once the one that conflicted is replaced and deleted', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        u.onedrive.write(recordPath(NOTES, id, 4), bytesOf('{"ciphertext":"four","iv":"i","wrappedDek":"w"}'));
        u.onedrive.failNext('PUT content', { status: 409, body: { error: { code: 'nameAlreadyExists', message: 'there' } } });

        const [result] = await link.push(NOTES, [write(id, '1')]);

        expect(result).toMatchObject({ id, status: 409, current: { version: '4', ciphertext: 'four' } });
    });

    it('answers a conflict with no current version when the file is gone, so the engine writes the record again', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        const item = write(id, null, 'c');
        u.onedrive.failNext('PUT content', { status: 409, body: { error: { code: 'nameAlreadyExists', message: 'there' } } });

        const [result] = await link.push(NOTES, [item]);

        expect(result).toEqual({ id, status: 409, current: null });
    });

    it('merges a version a write left behind when the delete of the replaced one failed, and the next write deletes it', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        await phone.save('lists', id, { items: ['bread'] });
        await phone.sync();
        await laptop.sync();

        u.onedrive.failNext('DELETE item', { status: 500, body: { error: { code: 'generalException', message: 'x' } } });
        await phone.save('lists', id, { items: ['bread', 'milk'] });
        expect((await phone.sync()).failed).toEqual([]);
        expect(recordFiles(u, LISTS)).toEqual([`${id}.1.json`, `${id}.2.json`]);

        const report = await device(u).sync();
        await laptop.sync();

        expect(report.failed).toEqual([]);
        expect(await laptop.get('lists', id)).toEqual({ items: ['bread', 'milk'] });
        await laptop.save('lists', id, { items: ['bread', 'eggs', 'milk'] });
        await laptop.sync();
        expect(recordFiles(u, LISTS)).toEqual([`${id}.3.json`]);
    });

    it('merges a conflict: a write over a file another device changed since', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        await phone.save('lists', id, { items: ['bread'] });
        await phone.sync();
        await laptop.sync();

        await phone.save('lists', id, { items: ['bread', 'milk'] });
        await laptop.save('lists', id, { items: ['bread', 'eggs'] });
        await phone.sync();
        const report = await laptop.sync();
        await phone.sync();

        expect(report.merged).toBe(1);
        expect(await laptop.get('lists', id)).toEqual({ items: ['bread', 'eggs', 'milk'] });
        expect(await phone.get('lists', id)).toEqual({ items: ['bread', 'eggs', 'milk'] });
        expect(recordFiles(u, LISTS)).toHaveLength(1);
    });

    it('merges two devices that save over the same version at once, which OneDrive\'s own version check would let both write', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        await phone.save('lists', id, { items: ['bread'] });
        await phone.sync();
        await laptop.sync();

        await phone.save('lists', id, { items: ['bread', 'milk'] });
        await laptop.save('lists', id, { items: ['bread', 'eggs'] });
        await Promise.all([phone.sync(), laptop.sync()]);
        await phone.sync();
        await laptop.sync();

        expect(await phone.get('lists', id)).toEqual({ items: ['bread', 'eggs', 'milk'] });
        expect(await laptop.get('lists', id)).toEqual({ items: ['bread', 'eggs', 'milk'] });
    });

    it('answers a write built on an old version with a conflict once newer ones replaced it, though its number is free', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        await link.push(NOTES, [write(id, null, 'one')]);
        await link.push(NOTES, [write(id, '1', 'two')]);
        await link.push(NOTES, [write(id, '2', 'three')]);
        expect(recordFiles(u, NOTES)).toEqual([`${id}.3.json`]);

        const [result] = await link.push(NOTES, [write(id, '1', 'stale')]);

        expect(result).toMatchObject({ id, status: 409, current: { version: '3', ciphertext: 'three' } });
        expect(recordFiles(u, NOTES)).toEqual([`${id}.3.json`]);
    });

    it('merges the edit of a device that was offline while another saved the record twice, leaving both with every item', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        await phone.save('lists', id, { items: ['bread'] });
        await phone.sync();
        await laptop.sync();

        await phone.save('lists', id, { items: ['bread', 'milk'] });
        await phone.sync();
        await phone.save('lists', id, { items: ['bread', 'eggs', 'milk'] });
        await phone.sync();
        await laptop.save('lists', id, { items: ['bread', 'rice'] });
        const report = await laptop.sync();
        await phone.sync();
        await laptop.sync();
        await phone.sync();

        expect(report.merged).toBe(1);
        expect(await phone.get('lists', id)).toEqual({ items: ['bread', 'eggs', 'milk', 'rice'] });
        expect(await laptop.get('lists', id)).toEqual({ items: ['bread', 'eggs', 'milk', 'rice'] });
        expect(recordFiles(u, LISTS)).toHaveLength(1);
    });

    it('leaves both devices with the same record when one that was offline edits a record another saved twice, last write wins', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        await phone.save('notes', id, { title: 'one' });
        await phone.sync();
        await laptop.sync();

        await phone.save('notes', id, { title: 'two' });
        await phone.sync();
        await phone.save('notes', id, { title: 'three' });
        await phone.sync();
        await laptop.save('notes', id, { title: 'laptop-edit' });
        await laptop.sync();
        for (let round = 0; round < 3; round++)
        {
            await phone.sync();
            await laptop.sync();
        }

        expect(await laptop.get('notes', id)).toEqual(await phone.get('notes', id));
        expect(recordFiles(u, NOTES)).toHaveLength(1);
    });

    it('leaves both devices with the same record when one that was offline edits a record another deleted', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        await phone.save('notes', id, { title: 'one' });
        await phone.sync();
        await laptop.sync();

        await phone.save('notes', id, { title: 'two' });
        await phone.sync();
        await phone.remove('notes', id);
        await phone.sync();
        await laptop.save('notes', id, { title: 'laptop-edit' });
        await laptop.sync();
        for (let round = 0; round < 3; round++)
        {
            await phone.sync();
            await laptop.sync();
        }

        expect(await laptop.get('notes', id)).toEqual(await phone.get('notes', id));
        expect(recordFiles(u, NOTES)).toHaveLength(1);
    });

    it('lets one of two devices create the same record, and merges the other into it', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();

        await phone.save('lists', id, { items: ['milk'] });
        await laptop.save('lists', id, { items: ['eggs'] });
        await phone.sync();
        await laptop.sync();
        await phone.sync();

        expect(await phone.get('lists', id)).toEqual({ items: ['eggs', 'milk'] });
        expect(await laptop.get('lists', id)).toEqual({ items: ['eggs', 'milk'] });
    });

    it('pulls from the beginning when OneDrive resets the change list', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const first = newRecordId();
        const second = newRecordId();
        await phone.save('notes', first, { title: 'first' });
        await phone.sync();
        await laptop.sync();

        u.onedrive.resetLinks();
        await phone.save('notes', second, { title: 'second' });
        await phone.sync();
        const report = await laptop.sync();

        expect(report.failed).toEqual([]);
        expect(await laptop.get('notes', first)).toEqual({ title: 'first' });
        expect(await laptop.get('notes', second)).toEqual({ title: 'second' });
    });

    it('pulls in pages, past pages that hold only folders and blobs', async () => {
        const u = await user();
        const phone = device(u);
        const ids = Array.from({ length: 5 }, () => newRecordId());
        for (const id of ids)
        {
            await phone.save('notes', id, { title: id, attachment: await phone.attachBlob('notes', id, new Uint8Array([1, 2, 3])) });
        }
        await phone.sync();

        // One entry a page: each record's blob folder and blob come as pages of their own, with no record in them.
        const link = transport(u);
        const pulled: string[] = [];
        let cursor: string | undefined;
        for (;;)
        {
            const page = await link.pull(NOTES, cursor, 1);
            expect(page.items.length > 0 || !page.hasMore).toBe(true);
            pulled.push(...page.items.map(item => item.id));
            cursor = page.cursor;
            if (!page.hasMore) break;
        }

        expect(pulled.sort()).toEqual([...ids].sort());
    });

    it('pulls a record once the change list holds its older versions too, oldest first', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        u.onedrive.write(recordPath(NOTES, id, 3), bytesOf('{"ciphertext":"three","iv":"i","wrappedDek":"w"}'));
        u.onedrive.write(recordPath(NOTES, id, 2), bytesOf('{"ciphertext":"two","iv":"i","wrappedDek":"w"}'));

        const page = await link.pull(NOTES, undefined, 100);

        expect(page.items.map(item => [item.version, item.ciphertext])).toEqual([['2', 'two'], ['3', 'three']]);
    });

    it('passes over a record file deleted outside the app, and writes it again on the next change', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        await phone.save('notes', id, { title: 'draft' });
        await phone.sync();
        await laptop.sync();

        u.onedrive.remove(recordPath(NOTES, id));
        await laptop.sync();
        expect(await laptop.get('notes', id)).toEqual({ title: 'draft' });

        await phone.save('notes', id, { title: 'final' });
        expect((await phone.sync()).failed).toEqual([]);
        await laptop.sync();

        expect(recordFiles(u, NOTES)).toHaveLength(1);
        expect(await laptop.get('notes', id)).toEqual({ title: 'final' });
    });

    it('makes the app\'s folders again when the user deleted the app\'s own folder while the app was open', async () => {
        const u = await user();
        const phone = device(u);
        await phone.save('notes', newRecordId(), { title: 'before' });
        await phone.sync();

        u.onedrive.replaceAppFolder();
        const after = newRecordId();
        await phone.save('notes', after, { title: 'after' });
        const report = await phone.sync();

        expect(report.failed).toEqual([]);
        expect(recordFiles(u, NOTES)).toContain(`${after}.1.json`);
    });

    it('deletes the blobs of a record again when its delete is sent again after the tombstone was written, and a blob\'s delete failed', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        const blob = newRecordId();
        // What a delete leaves when the tombstone is written and removing the blob then fails.
        u.onedrive.write(recordPath(NOTES, id, 2), bytesOf(JSON.stringify({ deletedAt: '2026-12-17T00:00:00.000Z' })));
        u.onedrive.write(`${ROOT}/sync/${NOTES}/${id}/${blob}`, bytesOf('sealed'));

        const [result] = await link.push(NOTES, [{ id, baseVersion: '1', deleted: true }]);

        expect(result).toMatchObject({ id, status: 409, current: { version: '2' } });
        expect(u.onedrive.files(`${ROOT}/sync/${NOTES}/${id}`)).toEqual([recordPath(NOTES, id, 2)]);
    });

    it('throws when a blob of a conflicted delete can\'t be deleted, and deletes it with the next push of the delete', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        const blob = newRecordId();
        u.onedrive.write(recordPath(NOTES, id, 2), bytesOf(JSON.stringify({ deletedAt: '2026-12-17T00:00:00.000Z' })));
        u.onedrive.write(`${ROOT}/sync/${NOTES}/${id}/${blob}`, bytesOf('sealed'));
        u.onedrive.failNext('DELETE item', { status: 500, body: { error: { code: 'generalException', message: 'x' } } });

        await expect(link.push(NOTES, [{ id, baseVersion: '1', deleted: true }])).rejects.toBeInstanceOf(SyncTransportError);
        expect(u.onedrive.files(`${ROOT}/sync/${NOTES}/${id}`)).toContain(`${ROOT}/sync/${NOTES}/${id}/${blob}`);

        const [result] = await link.push(NOTES, [{ id, baseVersion: '1', deleted: true }]);

        expect(result).toMatchObject({ id, status: 409, current: { version: '2' } });
        expect(u.onedrive.files(`${ROOT}/sync/${NOTES}/${id}`)).toEqual([recordPath(NOTES, id, 2)]);
    });

    it('leaves the blobs of a record that is alive when a delete of it conflicts', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        const blob = newRecordId();
        u.onedrive.write(recordPath(NOTES, id, 2), bytesOf(JSON.stringify({ ciphertext: 'c', iv: 'i', wrappedDek: 'w' })));
        u.onedrive.write(`${ROOT}/sync/${NOTES}/${id}/${blob}`, bytesOf('sealed'));

        const [result] = await link.push(NOTES, [{ id, baseVersion: '1', deleted: true }]);

        expect(result).toMatchObject({ id, status: 409 });
        expect(u.onedrive.files(`${ROOT}/sync/${NOTES}/${id}`)).toContain(`${ROOT}/sync/${NOTES}/${id}/${blob}`);
    });

    it('writes the keyring back on the next sync once its file is deleted outside the app, its folder too', async () => {
        const u = await user();
        const phone = device(u);
        await phone.sync();
        const identity = await phone.identity();
        const keyringFile = recordPath(KEYRING_COLLECTION, KEYRING_RECORD_ID);
        expect(u.onedrive.files(`${ROOT}/sync/_keyring`)).toEqual([keyringFile]);

        u.onedrive.remove(keyringFile);
        expect((await phone.sync()).failed).toEqual([]);
        expect(u.onedrive.read(keyringFile)).toBeDefined();

        u.onedrive.remove(`${ROOT}/sync/_keyring`);
        expect((await phone.sync()).failed).toEqual([]);
        expect(u.onedrive.read(keyringFile)).toBeDefined();

        const laptop = await device(u).identity();
        expect(await publicKeyJwk(laptop.ecdh)).toEqual(await publicKeyJwk(identity.ecdh));
    });

    it('reports a file edited by hand as unreadable, and syncs the rest', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const events: SyncEvent<Collections>[] = [];
        laptop.subscribe(event => events.push(event));
        const [edited, kept] = [newRecordId(), newRecordId()];
        await phone.save('notes', edited, { title: 'edited' });
        await phone.save('notes', kept, { title: 'kept' });
        await phone.sync();

        u.onedrive.write(recordPath(NOTES, edited), bytesOf('{"title": "typed by hand"}'));
        await laptop.sync();

        expect(events).toContainEqual({ type: 'unreadable', collection: 'notes', id: edited });
        expect(await laptop.get('notes', edited)).toBeUndefined();
        expect(await laptop.get('notes', kept)).toEqual({ title: 'kept' });
    });

    it('passes over files in the folder that aren\'t records', async () => {
        const u = await user();
        const phone = device(u);
        await phone.sync();
        u.onedrive.write(`${ROOT}/sync/${NOTES}/notes.txt`, bytesOf('mine'));
        u.onedrive.write(`${ROOT}/sync/${NOTES}/${newRecordId()}.json`, bytesOf('{}'));
        u.onedrive.write(`${ROOT}/sync/${NOTES}/${newRecordId()}.0.json`, bytesOf('{}'));

        const report = await device(u).sync();

        expect(report).toEqual({ pushed: 0, pulled: 0, merged: 0, failed: [] });
    });

    it('refuses a record that isn\'t a UUID, with a 400 for it alone', async () => {
        const u = await user();
        const link = transport(u);
        const ok = newRecordId();

        const results = await link.push(NOTES, [
            write('../../x', null),
            write(ok, null),
        ]);

        expect(results[0]).toMatchObject({ id: '../../x', status: 400, error: { code: 'invalid_record' } });
        expect(results[1]).toEqual({ id: ok, status: 200, version: '1' });
        expect(u.onedrive.files(ROOT).map(path => path.split('/').pop())).toEqual([`${ok}.1.json`]);
    });

    it('treats a version it didn\'t give as none, so the write conflicts and the engine merges the current one', async () => {
        const u = await user();
        const link = transport(u);
        const id = newRecordId();
        await link.push(NOTES, [write(id, null, 'c')]);

        const [result] = await link.push(NOTES, [write(id, 'not-a-version', 'd')]);

        expect(result).toMatchObject({ id, status: 409, current: { version: '1' } });
    });

    it('asks the token source again once when OneDrive refuses the token as expired', async () => {
        const u = await user();
        let kept: OneDriveTokens | undefined = { accessToken: 'token-1', expiresAt: Date.now() + 3600_000, refreshToken: 'refresh-1' };
        const accessToken = onedriveTokenSource({
            clientId: 'client-id',
            load: async () => kept,
            save: async tokens => {
                kept = tokens;
            },
            fetch: u.onedrive.fetch,
        });
        const phone = device(u, transport(u, { accessToken }));
        u.onedrive.expire('token-1');

        await phone.save('notes', newRecordId(), { title: 'groceries' });
        const report = await phone.sync();

        expect(report.failed).toEqual([]);
        expect(kept?.accessToken).not.toBe('token-1');
        expect(u.onedrive.tokenRequests).toHaveLength(1);
    });

    it('throws a 401 from sync when OneDrive refuses the token, so the app signs in again', async () => {
        const u = await user();
        const phone = device(u, transport(u, { accessToken: async () => 'a revoked token' }));
        await phone.save('notes', newRecordId(), { title: 'groceries' });

        const error = await phone.sync().catch((caught: unknown) => caught);

        expect(error).toBeInstanceOf(SyncTransportError);
        expect((error as SyncTransportError).status).toBe(401);
    });

    it('ends a sync once a call OneDrive never answers runs out of time, failing the collections after it untried', async () => {
        const u = await user();
        const silent = silentFetch();
        const phone = device(u, transport(u, { fetch: silent.fetch }));
        vi.useFakeTimers();

        const syncing = phone.sync();
        await silent.sent;
        await vi.advanceTimersByTimeAsync(60_000);
        const report = await syncing;

        expect(report.failed.map(failure => failure.collection)).toEqual([KEYRING_COLLECTION, 'notes', 'lists']);
        expect(report.failed.every(failure => failure.error instanceof DOMException && failure.error.name === 'TimeoutError')).toBe(true);
        expect(silent.urls).toHaveLength(1);
    });

    it('gives a blob back in the bytes it read from OneDrive, not a copy, so a large file is held once', async () => {
        const u = await user();
        let read: ArrayBuffer | undefined;
        const fetch: FetchFunction = async (url, init) => {
            const response = await u.onedrive.fetch(url, init);
            if (url.endsWith('/content') && init.method !== 'PUT')
            {
                const arrayBuffer = response.arrayBuffer.bind(response);
                response.arrayBuffer = async () => (read = await arrayBuffer());
            }
            return response;
        };
        const link = transport(u, { fetch });
        const [recordId, blobId] = [newRecordId(), newRecordId()];
        await link.putBlob(NOTES, recordId, blobId, new Uint8Array([1, 2, 3]));

        const blob = await link.getBlob(NOTES, recordId, blobId);

        expect([...blob!]).toEqual([1, 2, 3]);
        expect(blob!.buffer).toBe(read);
    });

    it('gives a blob that isn\'t there back as undefined, and deletes one that isn\'t there without an error', async () => {
        const link = transport(await user());
        const [recordId, blobId] = [newRecordId(), newRecordId()];

        expect(await link.getBlob(NOTES, recordId, blobId)).toBeUndefined();
        await expect(link.deleteBlob(NOTES, recordId, blobId)).resolves.toBeUndefined();
    });

    it('gives an upload a second more for each 10 kB it sends before it gives up on OneDrive', async () => {
        const silent = silentFetch();
        const link = transport(await user(), { fetch: silent.fetch });
        vi.useFakeTimers();

        let settled = false;
        const uploading = link.putBlob(NOTES, newRecordId(), newRecordId(), new Uint8Array(100_000)).catch((error: unknown) => error).finally(() => {
            settled = true;
        });
        await silent.sent;
        await vi.advanceTimersByTimeAsync(69_999);
        expect(settled).toBe(false);
        await vi.advanceTimersByTimeAsync(1);

        expect(await uploading).toMatchObject({
            name: 'TimeoutError',
            message: 'OneDrive didn\'t answer PUT content within its time limit of 70 seconds.',
        });
    });

    it('waits out a rate limit as long as OneDrive asks, and sends the write again', async () => {
        const u = await user();
        const phone = device(u);
        const id = newRecordId();
        await phone.save('notes', id, { title: 'groceries' });
        await phone.sync();
        await phone.save('notes', id, { title: 'groceries and milk' });
        u.onedrive.failNext('PUT content', {
            status: 429,
            body: { error: { code: 'activityLimitReached', message: 'slow down' } },
            headers: { 'Retry-After': '0' },
        });
        const writes = u.onedrive.calls.filter(call => call === 'PUT content').length;

        const report = await phone.sync();
        const laptop = device(u);
        await laptop.sync();

        expect(report.failed).toEqual([]);
        // The write that was refused, and the same write again.
        expect(u.onedrive.calls.filter(call => call === 'PUT content')).toHaveLength(writes + 2);
        expect(await laptop.get('notes', id)).toEqual({ title: 'groceries and milk' });
    });

    it('throws a rate limit that goes on, with the pause OneDrive asked for', async () => {
        const u = await user();
        const link = transport(u);
        for (let call = 0; call < 4; call++)
        {
            u.onedrive.failNext('PUT content', { status: 429, body: { error: { code: 'activityLimitReached', message: 'slow down' } }, headers: { 'Retry-After': '0' } });
        }

        const error = await link.putBlob(NOTES, newRecordId(), newRecordId(), new Uint8Array([1])).catch((caught: unknown) => caught);

        expect(error).toBeInstanceOf(SyncTransportError);
        expect((error as SyncTransportError).status).toBe(429);
        expect((error as SyncTransportError).retryAfter).toBe(0);
    });

    it('wakes a wait for changes when another device writes', async () => {
        const u = await user();
        const phone = device(u);
        const laptopLink = transport(u);
        const laptop = device(u, laptopLink);
        await phone.sync();
        await laptop.sync();
        vi.useFakeTimers();

        const waiting = laptopLink.waitForChange();
        await vi.advanceTimersByTimeAsync(0);
        const id = newRecordId();
        await phone.save('notes', id, { title: 'groceries' });
        await phone.sync();
        await vi.advanceTimersByTimeAsync(15_000);

        expect(await waiting).toBe(true);
        vi.useRealTimers();
        await laptop.sync();
        expect(await laptop.get('notes', id)).toEqual({ title: 'groceries' });
    });

    it('polls OneDrive once every 15 seconds, and says nothing changed when nothing did', async () => {
        const u = await user();
        const link = transport(u);
        await device(u, link).sync();
        vi.useFakeTimers();
        const deltas = (): number => u.onedrive.calls.filter(call => call === 'GET delta').length;
        const before = deltas();

        const waiting = link.waitForChange();
        await vi.advanceTimersByTimeAsync(14_999);
        // The link to watch from, asked for at once: no change list is read until the 15 seconds pass.
        expect(deltas()).toBe(before + 1);
        await vi.advanceTimersByTimeAsync(1);

        expect(await waiting).toBe(false);
        expect(deltas()).toBe(before + 2);
    });

    it('doesn\'t say a change twice: a wait that saw it is followed by one that sees none', async () => {
        const u = await user();
        const phone = device(u);
        const link = transport(u);
        await phone.sync();
        vi.useFakeTimers();

        const first = link.waitForChange();
        await vi.advanceTimersByTimeAsync(0);
        await phone.save('notes', newRecordId(), { title: 'one' });
        await phone.sync();
        await vi.advanceTimersByTimeAsync(15_000);
        expect(await first).toBe(true);

        const second = link.waitForChange();
        await vi.advanceTimersByTimeAsync(15_000);
        expect(await second).toBe(false);
    });

    it('says something changed when OneDrive resets the change list past a change, and watches again from a new one', async () => {
        const u = await user();
        const link = transport(u);
        vi.useFakeTimers();

        const waiting = link.waitForChange();
        await vi.advanceTimersByTimeAsync(0);
        u.onedrive.resetLinks();
        await vi.advanceTimersByTimeAsync(15_000);
        expect(await waiting).toBe(true);

        const again = link.waitForChange();
        await vi.advanceTimersByTimeAsync(0);
        u.onedrive.write(`${ROOT}/sync/${NOTES}/${newRecordId()}.1.json`, bytesOf('{}'));
        await vi.advanceTimersByTimeAsync(15_000);
        expect(await again).toBe(true);
    });

    it('stops a wait for changes when its signal aborts', async () => {
        const u = await user();
        const link = transport(u);
        const controller = new AbortController();

        const waiting = link.waitForChange(controller.signal);
        controller.abort(new Error('the app went to the background'));

        await expect(waiting).rejects.toThrow('the app went to the background');
    });

    it('gives the engine every collection, the keyring\'s too, with OneDrive\'s limits', async () => {
        const config = await transport(await user()).getConfig();

        expect(config.collections.map(c => c.id)).toEqual(['_keyring', NOTES, LISTS]);
        expect(config.collections.every(c => c.maxBlobBytes === 250_000_000 && c.maxRecordBytes > 100_000_000)).toBe(true);
        expect(config.maxPageItems).toBe(100);
    });

    it('refuses collection ids that differ only in case, which OneDrive\'s paths don\'t tell apart', async () => {
        const u = await user();
        const clashing = { a: { id: 'Notes', schemaVersion: 1 }, b: { id: 'notes', schemaVersion: 1 } };

        expect(() => transport(u, { collections: clashing })).toThrow(SyncConfigError);
    });

    it('refuses a collection id that starts with _, which marks the engine\'s own collections', async () => {
        const u = await user();
        const marked = { notes: { id: '_keyring', schemaVersion: 1 } };

        expect(() => transport(u, { collections: marked })).toThrow(SyncConfigError);
    });

    it('refuses a collection the app didn\'t give with a 404, and sends OneDrive nothing', async () => {
        const u = await user();

        const error = await transport(u).pull('deadbeef', undefined, 10).catch((caught: unknown) => caught);

        expect(error).toBeInstanceOf(SyncTransportError);
        expect((error as SyncTransportError).status).toBe(404);
        expect(u.onedrive.calls).toEqual([]);
    });

    it('refuses a folder that isn\'t \'\' or a path', async () => {
        const u = await user();

        for (const folder of ['conseal', '/conseal/', '/', '//conseal'])
        {
            expect(() => transport(u, { folder })).toThrow(TypeError);
        }
        expect(() => transport(u, { folder: '' })).not.toThrow();
    });

    it('keeps the data in the app folder itself when the folder is \'\'', async () => {
        const u = await user();
        const phone = device(u, transport(u, { folder: '' }));
        const id = newRecordId();

        await phone.save('notes', id, { title: 'groceries' });
        await phone.sync();

        expect(u.onedrive.files('sync').filter(path => path.endsWith('.json')).map(path => path.split('/').pop())).toContain(`${id}.1.json`);
    });

    it('refuses a change list link that names another host, and sends no token there', async () => {
        const u = await user();
        const hosts: string[] = [];
        const fetch: FetchFunction = (url, init) => {
            hosts.push(new URL(url).host);
            return u.onedrive.fetch(url, init);
        };
        const link = transport(u, { fetch });

        for (const cursor of [
            'https://evil.example/v1.0/me/drive/items/x/delta?token=a',
            'http://graph.microsoft.com/v1.0/me/drive/items/x/delta?token=a',
            'https://user:pass@graph.microsoft.com/v1.0/me/drive/items/x/delta?token=a',
            'https://graph.microsoft.com/v1.0/me/other/items/x/delta?token=a',
            'not a url',
        ])
        {
            const error = await link.pull(NOTES, cursor, 10).catch((caught: unknown) => caught);
            expect(error).toBeInstanceOf(SyncTransportError);
            expect((error as SyncTransportError).status).toBe(400);
            expect((error as SyncTransportError).code).toBe('invalid_cursor');
        }

        expect(hosts).toEqual([]);
    });

    it('answers a cursor OneDrive no longer knows with invalid_cursor, so the engine pulls from the beginning', async () => {
        const u = await user();
        const link = transport(u);
        const first = await link.pull(NOTES, undefined, 10);
        u.onedrive.resetLinks();

        const error = await link.pull(NOTES, first.cursor, 10).catch((caught: unknown) => caught);

        expect(error).toBeInstanceOf(SyncTransportError);
        expect((error as SyncTransportError).code).toBe('invalid_cursor');
    });
});
