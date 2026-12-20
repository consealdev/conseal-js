import { generateAesKey } from '../../../src/core/index.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DropboxSyncTransport, type DropboxSyncTransportOptions } from '../../../src/cloud/dropbox/dropbox-sync-transport.js';
import { dropboxTokenSource, type DropboxTokens } from '../../../src/cloud/dropbox/sign-in.js';
import type { BlobRef } from '../../../src/sync/blob-envelope.js';
import { defineCollections, newRecordId } from '../../../src/sync/collections.js';
import { SyncConfigError, SyncTransportError } from '../../../src/sync/errors.js';
import type { FetchFunction } from '../../../src/sync/fetch-client.js';
import { KEYRING_COLLECTION, KEYRING_RECORD_ID } from '../../../src/sync/identity.js';
import type { MergePolicyFactory } from '../../../src/sync/merge-policy.js';
import { MemoryRecordStore } from '../../../src/sync/record-store.js';
import { SyncEngine, type SyncEvent } from '../../../src/sync/sync-engine.js';
import { FakeDropbox } from '../../support/fake-dropbox.js';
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

/** One user: their Dropbox and the AEK their devices share. */
interface User
{
    dropbox: FakeDropbox;
    aek: CryptoKey;
}

async function user(): Promise<User>
{
    return { dropbox: new FakeDropbox(), aek: await generateAesKey(false) };
}

function transport({ dropbox }: User, options: Partial<DropboxSyncTransportOptions> = {}): DropboxSyncTransport
{
    return new DropboxSyncTransport({ accessToken: async () => 'token-1', folder: FOLDER, collections, fetch: dropbox.fetch, ...options });
}

function device(u: User, link: DropboxSyncTransport = transport(u)): SyncEngine<Collections>
{
    return new SyncEngine<Collections>({
        collections,
        transport: link,
        store: new MemoryRecordStore(),
        keyring: { aek: async () => u.aek },
        mergePolicies: { 'test.unionItems': unionItems },
    });
}

function recordPath(collectionId: string, id: string, version = 1): string
{
    return `${FOLDER}/sync/${collectionId}/${id}/${id}.${version}.json`;
}

/** Waits until `ready` holds, a turn of the event loop at a time. */
async function until(ready: () => boolean): Promise<void>
{
    while (!ready()) await new Promise(resolve => setTimeout(resolve, 0));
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

describe('DropboxSyncTransport', () => {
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
        const file = JSON.parse(text(u.dropbox.read(recordPath(NOTES, id))));
        expect(Object.keys(file).sort()).toEqual(['ciphertext', 'iv', 'wrappedDek']);
        expect(JSON.stringify(file)).not.toContain('groceries');
    });

    it('syncs a blob, and deletes it with its record, leaving a tombstone', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        const bytes = new TextEncoder().encode('a photo of the receipt');

        const attachment = await phone.attachBlob('notes', id, bytes);
        await phone.save('notes', id, { title: 'receipt', attachment });
        await phone.sync();
        await laptop.sync();

        expect(await laptop.openBlob('notes', id, attachment)).toEqual(bytes);
        expect(u.dropbox.files(`${FOLDER}/sync/${NOTES}/${id}`)).toEqual([recordPath(NOTES, id), `${FOLDER}/sync/${NOTES}/${id}/${attachment.id}`].sort());

        await laptop.remove('notes', id);
        await laptop.sync();
        await phone.sync();

        expect(await phone.get('notes', id)).toBeUndefined();
        expect(u.dropbox.files(`${FOLDER}/sync/${NOTES}/${id}`)).toEqual([recordPath(NOTES, id, 2)]);
        expect(Object.keys(JSON.parse(text(u.dropbox.read(recordPath(NOTES, id, 2)))))).toEqual(['deletedAt']);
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
    });

    it('pulls from the beginning when Dropbox resets the cursor', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const first = newRecordId();
        const second = newRecordId();
        await phone.save('notes', first, { title: 'first' });
        await phone.sync();
        await laptop.sync();

        u.dropbox.resetCursors();
        await phone.save('notes', second, { title: 'second' });
        await phone.sync();
        const report = await laptop.sync();

        expect(report.failed).toEqual([]);
        expect(await laptop.get('notes', first)).toEqual({ title: 'first' });
        expect(await laptop.get('notes', second)).toEqual({ title: 'second' });
    });

    it('pulls in pages, past pages that hold only folders', async () => {
        const u = await user();
        const phone = device(u);
        const ids = Array.from({ length: 5 }, () => newRecordId());
        for (const id of ids)
        {
            await phone.save('notes', id, { title: id, attachment: await phone.attachBlob('notes', id, new Uint8Array([1, 2, 3])) });
        }
        await phone.sync();

        // One entry a page: each record's blob folder comes as a page of its own, with no record in it.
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

    it('passes over a record file deleted outside the app, and writes it again on the next change', async () => {
        const u = await user();
        const phone = device(u);
        const laptop = device(u);
        const id = newRecordId();
        await phone.save('notes', id, { title: 'draft' });
        await phone.sync();
        await laptop.sync();

        u.dropbox.remove(recordPath(NOTES, id));
        await laptop.sync();
        expect(await laptop.get('notes', id)).toEqual({ title: 'draft' });

        await phone.save('notes', id, { title: 'final' });
        expect((await phone.sync()).failed).toEqual([]);
        await laptop.sync();

        expect(u.dropbox.files(`${FOLDER}/sync/${NOTES}/${id}`)).toEqual([recordPath(NOTES, id, 2)]);
        expect(await laptop.get('notes', id)).toEqual({ title: 'final' });
    });

    it('writes the keyring back on the next sync once its file is deleted outside the app, its folder too', async () => {
        const u = await user();
        const phone = device(u);
        await phone.sync();
        const identity = await phone.identity();
        const keyringFile = recordPath(KEYRING_COLLECTION, KEYRING_RECORD_ID);
        expect(u.dropbox.files(`${FOLDER}/sync/_keyring`)).toEqual([keyringFile]);

        u.dropbox.remove(keyringFile);
        expect((await phone.sync()).failed).toEqual([]);
        expect(u.dropbox.read(keyringFile)).toBeDefined();

        u.dropbox.remove(`${FOLDER}/sync/_keyring`);
        expect((await phone.sync()).failed).toEqual([]);
        expect(u.dropbox.read(keyringFile)).toBeDefined();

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

        u.dropbox.write(recordPath(NOTES, edited), new TextEncoder().encode('{"title": "typed by hand"}'));
        await laptop.sync();

        expect(events).toContainEqual({ type: 'unreadable', collection: 'notes', id: edited });
        expect(await laptop.get('notes', edited)).toBeUndefined();
        expect(await laptop.get('notes', kept)).toEqual({ title: 'kept' });
    });

    it('passes over files in the folder that aren\'t records', async () => {
        const u = await user();
        const phone = device(u);
        await phone.sync();
        u.dropbox.write(`${FOLDER}/sync/${NOTES}/notes.txt`, new TextEncoder().encode('mine'));

        const report = await device(u).sync();

        expect(report).toEqual({ pushed: 0, pulled: 0, merged: 0, failed: [] });
    });

    it('asks the token source again once when Dropbox refuses the token as expired', async () => {
        const u = await user();
        let kept: DropboxTokens | undefined = { accessToken: 'token-1', expiresAt: Date.now() + 3600_000, refreshToken: 'refresh-1' };
        const accessToken = dropboxTokenSource({
            appKey: 'app-key',
            load: async () => kept,
            save: async tokens => {
                kept = tokens;
            },
            fetch: u.dropbox.fetch,
        });
        const phone = device(u, transport(u, { accessToken }));
        u.dropbox.expire('token-1');

        await phone.save('notes', newRecordId(), { title: 'groceries' });
        const report = await phone.sync();

        expect(report.failed).toEqual([]);
        expect(kept?.accessToken).toMatch(/-refreshed$/);
    });

    it('throws a 401 from sync when Dropbox refuses the token, so the app signs in again', async () => {
        const u = await user();
        const phone = device(u, transport(u, { accessToken: async () => 'a revoked token' }));
        await phone.save('notes', newRecordId(), { title: 'groceries' });

        const error = await phone.sync().catch((caught: unknown) => caught);

        expect(error).toBeInstanceOf(SyncTransportError);
        expect((error as SyncTransportError).status).toBe(401);
        expect((error as SyncTransportError).code).toBe('invalid_access_token');
    });

    it('ends a sync once a call Dropbox never answers runs out of time, failing the collections after it untried', async () => {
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
        expect(silent.urls).toEqual(['https://api.dropboxapi.com/2/files/list_folder']);
    });

    it('gives a blob back in the bytes it read from Dropbox, not a copy, so a large file is held once', async () => {
        const u = await user();
        let read: ArrayBuffer | undefined;
        const fetch: FetchFunction = async (url, init) => {
            const response = await u.dropbox.fetch(url, init);
            if (url.endsWith('files/download'))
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

    it('gives an upload a second more for each 10 kB it sends before it gives up on Dropbox', async () => {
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
            message: 'Dropbox didn\'t answer files/upload within its time limit of 70 seconds.',
        });
    });

    it('gives up on a wait for changes Dropbox never answers once its 90 seconds, Dropbox\'s 90 more and a minute pass', async () => {
        const u = await user();
        const silent = silentFetch();
        const fetch: FetchFunction = (url, init) => (url.endsWith('/longpoll') ? silent.fetch(url, init) : u.dropbox.fetch(url, init));
        const link = transport(u, { fetch });
        vi.useFakeTimers();

        let settled = false;
        const waiting = link.waitForChange().catch((error: unknown) => error).finally(() => {
            settled = true;
        });
        await silent.sent;
        await vi.advanceTimersByTimeAsync(239_999);
        expect(settled).toBe(false);
        await vi.advanceTimersByTimeAsync(1);

        expect(await waiting).toMatchObject({
            name: 'TimeoutError',
            message: 'Dropbox didn\'t answer files/list_folder/longpoll within its time limit of 240 seconds.',
        });
    });

    it('waits out a rate limit and sends the write again', async () => {
        const u = await user();
        const phone = device(u);
        const id = newRecordId();
        await phone.save('notes', id, { title: 'groceries' });
        await phone.sync();
        await phone.save('notes', id, { title: 'groceries and milk' });
        u.dropbox.failNext('files/upload', {
            status: 429,
            body: { error_summary: 'too_many_write_operations/..', error: { reason: { '.tag': 'too_many_write_operations' }, retry_after: 0 } },
        });

        const report = await phone.sync();
        const laptop = device(u);
        await laptop.sync();

        expect(report.failed).toEqual([]);
        expect(await laptop.get('notes', id)).toEqual({ title: 'groceries and milk' });
    });

    it('wakes a wait for changes when another device writes', async () => {
        const u = await user();
        const phone = device(u);
        const laptopLink = transport(u);
        const laptop = device(u, laptopLink);
        await phone.sync();
        await laptop.sync();

        const waiting = laptopLink.waitForChange();
        await until(() => u.dropbox.calls.includes('files/list_folder/longpoll'));
        const id = newRecordId();
        await phone.save('notes', id, { title: 'groceries' });
        await phone.sync();

        expect(await waiting).toBe(true);
        await laptop.sync();
        expect(await laptop.get('notes', id)).toEqual({ title: 'groceries' });
    });

    it('waits out the pause Dropbox asks for before it polls again', async () => {
        const u = await user();
        const phone = device(u);
        const laptopLink = transport(u);
        await phone.sync();
        u.dropbox.longpollBackoff = 1;

        const first = laptopLink.waitForChange();
        await until(() => u.dropbox.calls.includes('files/list_folder/longpoll'));
        await phone.save('notes', newRecordId(), { title: 'first' });
        await phone.sync();
        expect(await first).toBe(true);
        const answered = Date.now();

        await phone.save('notes', newRecordId(), { title: 'second' });
        await phone.sync();
        const polls = u.dropbox.calls.filter(call => call === 'files/list_folder/longpoll').length;
        expect(await laptopLink.waitForChange()).toBe(true);

        expect(Date.now() - answered).toBeGreaterThanOrEqual(900);
        expect(u.dropbox.calls.filter(call => call === 'files/list_folder/longpoll')).toHaveLength(polls + 1);
    });

    it('says something changed when Dropbox resets the cursor past a change, and waits again from a new one', async () => {
        const u = await user();
        const laptopLink = transport(u);
        const waiting = laptopLink.waitForChange();
        await until(() => u.dropbox.calls.includes('files/list_folder/longpoll'));

        u.dropbox.failNext('files/list_folder/continue', { status: 409, body: { error_summary: 'reset/..', error: { '.tag': 'reset' } } });
        u.dropbox.write(recordPath(NOTES, newRecordId()), new TextEncoder().encode('{}'));

        expect(await waiting).toBe(true);
        const again = laptopLink.waitForChange();
        await until(() => u.dropbox.calls.filter(call => call === 'files/list_folder/longpoll').length === 2);
        u.dropbox.write(recordPath(NOTES, newRecordId()), new TextEncoder().encode('{}'));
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

    it('gives the engine every collection, the keyring\'s too, with Dropbox\'s limits', async () => {
        const config = await transport(await user()).getConfig();

        expect(config.collections.map(c => c.id)).toEqual(['_keyring', NOTES, LISTS]);
        expect(config.collections.every(c => c.maxBlobBytes === 150_000_000 && c.maxRecordBytes > 100_000_000)).toBe(true);
    });

    it('refuses collection ids that differ only in case, which Dropbox\'s paths don\'t tell apart', async () => {
        const u = await user();
        const clashing = { a: { id: 'Notes', schemaVersion: 1 }, b: { id: 'notes', schemaVersion: 1 } };

        expect(() => transport(u, { collections: clashing })).toThrow(SyncConfigError);
    });

    it('refuses a collection id that starts with _, which marks the engine\'s own collections', async () => {
        const u = await user();
        const marked = { notes: { id: '_keyring', schemaVersion: 1 } };

        expect(() => transport(u, { collections: marked })).toThrow(SyncConfigError);
    });

    it('refuses a folder that isn\'t \'\' or a path', async () => {
        const u = await user();

        for (const folder of ['conseal', '/conseal/', '/', '//conseal'])
        {
            expect(() => transport(u, { folder })).toThrow(TypeError);
        }
        expect(() => transport(u, { folder: '' })).not.toThrow();
    });
});
