// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { delay, isRecord, jsonBytes, parseJsonBytes } from '../../sync/cloud-files.js';
import { isRecordId, type CollectionDefinition } from '../../sync/collections.js';
import { SyncConfigError, SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import type { FetchFunction } from '../../sync/fetch-client.js';
import { ENGINE_COLLECTION_PREFIX, KEYRING_COLLECTION } from '../../sync/identity.js';
import type { PushItem, PushResult, SyncConfig, SyncPage, SyncRecord, SyncTransport } from '../../sync/sync-transport.js';
import {
    checkedFolder,
    DropboxClient,
    isConflict,
    isNotFound,
    isReset,
    type DropboxListing,
    type DropboxTokenSource,
} from './dropbox-client.js';

/** The largest file one `files/upload` call takes: Dropbox says 150 MB. */
const MAX_UPLOAD_BYTES = 150_000_000;

/** Room in a record's file for everything but its ciphertext: the IV, the wrapped DEK and the JSON around them. */
const RECORD_FILE_OVERHEAD_BYTES = 1024;

/**
 * The largest ciphertext a record may have: what fits in one upload once its file writes it in base64. The contract
 * has the limit come from what the storage holds, as the hosted server's comes from DynamoDB's item size.
 */
const MAX_RECORD_BYTES = Math.floor((MAX_UPLOAD_BYTES - RECORD_FILE_OVERHEAD_BYTES) / 4) * 3;

/** The items of one push. The transport writes them one after another, since Dropbox throttles writes made at once. */
const MAX_BATCH_ITEMS = 100;

/** The records of one pull: each is one download, and the engine keeps its cursor after every page. */
const MAX_PAGE_ITEMS = 100;

/** How long one wait for a change lasts, in seconds, before `waitForChange` returns false. */
const LONGPOLL_TIMEOUT_SECONDS = 90;

const COLLECTION_ID = /^[A-Za-z0-9_-]{1,64}$/;

/** Where the transports keep an app's data, and how they reach Dropbox. */
export interface DropboxTransportOptions
{
    /** The user's access token for each request, such as `dropboxTokenSource` gives. */
    accessToken: DropboxTokenSource;

    /**
     * The folder that holds the app's data, in its space on the user's Dropbox: `''` for the space's root, which an app
     * with App folder access sees as `Apps/<app name>`, or a path such as `/conseal`. Give the sync and the circle
     * transport the same one.
     */
    folder: string;

    /** The app's `fetch`. Defaults to the global one. */
    fetch?: FetchFunction | undefined;
}

export interface DropboxSyncTransportOptions extends DropboxTransportOptions
{
    /** The app's collections: the registry it gives `SyncEngine`. */
    collections: Readonly<Record<string, CollectionDefinition>>;
}

/**
 * A `SyncTransport` on the user's own Dropbox, with no server: the browser reads and writes the sealed records and
 * blobs in the app's folder there, with the user's own access token.
 *
 * A record is a file, `sync/<collectionId>/<recordId>.json`, and its version is the file's `rev`, so a push names the
 * version it replaces and Dropbox refuses it when the file changed since: a conflict, which the transport answers with
 * the current file for the engine to merge. A delete writes a tombstone in the file, and deletes the record's blobs,
 * `sync/<collectionId>/<recordId>/<blobId>`. A pull lists the collection's folder from its cursor, Dropbox's, and
 * downloads each record that changed. A file deleted from Dropbox outside the app is passed over: a device that holds
 * its record writes it again, as `SyncEngine` does for the keyring, `sync/_keyring/`. A file that isn't a record's,
 * such as one edited by hand, comes back as a record that doesn't open, which the engine reports and passes over.
 *
 * Every method throws `SyncTransportError` for an answer that isn't a success, with Dropbox's status: `401` when the
 * user has to sign in to Dropbox again. A network failure comes through as `fetch` threw it, and a call Dropbox doesn't
 * answer in time as a `DOMException` named `TimeoutError`: a minute, plus a second for each 10 kB it moves, and for
 * `waitForChange` 4 minutes.
 */
export class DropboxSyncTransport implements SyncTransport
{
    private readonly _client: DropboxClient;
    private readonly _folder: string;
    private readonly _config: SyncConfig;
    private _watchCursor: string | undefined;
    private _quietUntil = 0;

    /**
     * @throws TypeError when the folder isn't one Dropbox takes.
     * @throws SyncConfigError when a collection id isn't one the contract gives an app, or two differ only in case,
     * which Dropbox's paths don't tell apart.
     */
    constructor(options: DropboxSyncTransportOptions)
    {
        this._client = new DropboxClient(options.accessToken, options.fetch);
        this._folder = checkedFolder(options.folder);
        const ids = Object.values(options.collections).map(c => c.id);
        checkCollectionIds(ids);
        this._config = {
            collections: [KEYRING_COLLECTION, ...ids].map(id => ({ id, maxRecordBytes: MAX_RECORD_BYTES, maxBlobBytes: MAX_UPLOAD_BYTES })),
            maxBatchItems: MAX_BATCH_ITEMS,
            maxPageItems: MAX_PAGE_ITEMS,
        };
    }

    /** The collections given, the keyring's too, and Dropbox's limits. Asks Dropbox nothing. */
    public async getConfig(): Promise<SyncConfig>
    {
        return structuredClone(this._config);
    }

    public async pull(collectionId: string, cursor: string | undefined, limit: number): Promise<SyncPage>
    {
        const folder = this._collectionFolder(collectionId);
        let listing = cursor === undefined ? await this._listCollection(folder, limit) : await this._listMore(cursor);
        const items: SyncRecord[] = [];
        for (;;)
        {
            for (const entry of listing.entries)
            {
                if (entry.tag !== 'file') continue;
                const id = recordIdOf(entry.name);
                if (id === undefined) continue;
                const record = await this._readRecord(`rev:${entry.rev}`, id);
                if (record !== undefined) items.push(record);
            }
            // A page of folders and deletions only: the engine reads an empty page that has more as a broken server.
            if (items.length > 0 || !listing.hasMore) return { items, cursor: listing.cursor, hasMore: listing.hasMore };
            listing = await this._listMore(listing.cursor);
        }
    }

    public async push(collectionId: string, items: PushItem[]): Promise<PushResult[]>
    {
        const folder = this._collectionFolder(collectionId);
        const results: PushResult[] = [];
        for (const item of items)
        {
            results.push(await this._pushItem(folder, item));
        }
        return results;
    }

    public async putBlob(collectionId: string, recordId: string, blobId: string, sealed: Uint8Array): Promise<void>
    {
        // A blob is never changed once written, so writing it again, after an answer that was lost, writes the same bytes.
        await this._client.upload(this._blobPath(collectionId, recordId, blobId), 'overwrite', sealed);
    }

    public async getBlob(collectionId: string, recordId: string, blobId: string): Promise<Uint8Array | undefined>
    {
        return (await this._client.download(this._blobPath(collectionId, recordId, blobId)))?.bytes;
    }

    public async deleteBlob(collectionId: string, recordId: string, blobId: string): Promise<void>
    {
        await this._client.delete(this._blobPath(collectionId, recordId, blobId));
    }

    /**
     * Waits for a change to the app's sync data, by any device: true once there is one, so the app calls `sync`; false
     * when 90 seconds pass with none, or up to 90 more, as Dropbox adds, so the app calls this again. The first call
     * starts watching from that moment, so sync once before it. While the app is open, call it in a loop, and stop it
     * with `signal`, whose abort reason it throws. It waits out the pause Dropbox asks for between two polls. When
     * Dropbox doesn't answer within 4 minutes, as over a connection that died, it throws a `TimeoutError`.
     */
    public async waitForChange(signal?: AbortSignal): Promise<boolean>
    {
        if (this._quietUntil > Date.now()) await delay(this._quietUntil - Date.now(), signal);
        const cursor = this._watchCursor ??= await this._latestCursor();
        signal?.throwIfAborted();

        let result;
        try
        {
            result = await this._client.longpoll(cursor, LONGPOLL_TIMEOUT_SECONDS, signal);
        }
        catch (error)
        {
            if (!isReset(error)) throw error;
            // Dropbox can't follow from this cursor any more: what changed is unknown, so say something did.
            this._watchCursor = undefined;
            return true;
        }
        this._quietUntil = Date.now() + result.backoff * 1000;
        if (!result.changes) return false;

        // Past the changes seen, before the app's sync reads them, so a change after this point wakes the next wait.
        try
        {
            let listing = await this._listMore(cursor);
            while (listing.hasMore) listing = await this._listMore(listing.cursor);
            this._watchCursor = listing.cursor;
        }
        catch (error)
        {
            if (!(error instanceof SyncTransportError) || error.code !== 'invalid_cursor') throw error;
            this._watchCursor = undefined;
        }
        return true;
    }

    private async _pushItem(folder: string, item: PushItem): Promise<PushResult>
    {
        if (!isRecordId(item.id)) return { id: item.id, status: 400, error: { code: 'invalid_record', message: 'The record id isn\'t a UUID.' } };

        const path = `${folder}/${item.id}.json`;
        const content = item.deleted
            ? { deletedAt: new Date().toISOString() }
            : { ciphertext: item.ciphertext, iv: item.iv, wrappedDek: item.wrappedDek };
        let version: string;
        try
        {
            const mode = item.baseVersion === null ? 'add' : { '.tag': 'update' as const, update: item.baseVersion };
            version = (await this._client.upload(path, mode, jsonBytes(content))).rev;
        }
        catch (error)
        {
            if (!isConflict(error)) throw error;
            return { id: item.id, status: 409, current: await this._readRecord(path, item.id) ?? null };
        }
        // The blobs go only once the tombstone is written: a write that conflicted may have been to a record still live.
        if (item.deleted) await this._client.delete(`${folder}/${item.id}`);
        return { id: item.id, status: 200, version };
    }

    /** A record's file as the contract's record, or undefined when there is no such file. */
    private async _readRecord(path: string, id: string): Promise<SyncRecord | undefined>
    {
        const download = await this._client.download(path);
        return download && recordOf(id, download.file.rev, parseJsonBytes(download.bytes));
    }

    /** The first page of a collection's folder, which is made when it isn't there yet. */
    private async _listCollection(folder: string, limit: number): Promise<DropboxListing>
    {
        const pageSize = Math.max(1, Math.min(limit, MAX_PAGE_ITEMS));
        try
        {
            return await this._client.list(folder, pageSize);
        }
        catch (error)
        {
            if (!isNotFound(error)) throw error;
        }
        await this._client.createFolder(folder);
        return this._client.list(folder, pageSize);
    }

    /** The next page of a listing, or the contract's `invalid_cursor` when Dropbox can't resume from the cursor. */
    private async _listMore(cursor: string): Promise<DropboxListing>
    {
        try
        {
            return await this._client.listMore(cursor);
        }
        catch (error)
        {
            if (!isReset(error)) throw error;
            throw new SyncTransportError(400, { code: 'invalid_cursor', message: 'Dropbox can\'t resume the listing from this cursor.' });
        }
    }

    /** A cursor for everything under `sync/`, as it is now. */
    private async _latestCursor(): Promise<string>
    {
        const path = `${this._folder}/sync`;
        const latest = async (): Promise<string> => {
            const body = await this._client.rpc('files/list_folder/get_latest_cursor', { path, recursive: true });
            const cursor = isRecord(body) ? body['cursor'] : undefined;
            if (typeof cursor !== 'string') throw new SyncProtocolError('Dropbox answered get_latest_cursor without a cursor.');
            return cursor;
        };
        try
        {
            return await latest();
        }
        catch (error)
        {
            if (!isNotFound(error)) throw error;
        }
        await this._client.createFolder(path);
        return latest();
    }

    /** The folder of a collection the app gave, or the contract's `404` for any other. */
    private _collectionFolder(collectionId: string): string
    {
        if (!this._config.collections.some(c => c.id === collectionId))
        {
            throw new SyncTransportError(404, { code: 'unknown_collection', message: `Collection ${collectionId} isn't one the app gave.` });
        }
        return `${this._folder}/sync/${collectionId}`;
    }

    private _blobPath(collectionId: string, recordId: string, blobId: string): string
    {
        if (!isRecordId(recordId) || !isRecordId(blobId))
        {
            throw new SyncTransportError(400, { code: 'invalid_request', message: 'A blob\'s record id and blob id are UUIDs.' });
        }
        return `${this._collectionFolder(collectionId)}/${recordId}/${blobId}`;
    }
}

/** Checks the app's collection ids. None can clash with the keyring's: an id that starts with `_` is refused. */
function checkCollectionIds(ids: string[]): void
{
    const seen = new Map<string, string>();
    for (const id of ids)
    {
        if (!COLLECTION_ID.test(id)) throw new SyncConfigError(`Collection id "${id}" isn't 1 to 64 of A-Z, a-z, 0-9, _ and -.`);
        if (id.startsWith(ENGINE_COLLECTION_PREFIX))
        {
            throw new SyncConfigError(`Collection id "${id}" starts with ${ENGINE_COLLECTION_PREFIX}, which marks the engine's own collections.`);
        }
        const other = seen.get(id.toLowerCase());
        if (other !== undefined) throw new SyncConfigError(`Collection ids ${other} and ${id} differ only in case, and Dropbox's paths don't tell them apart.`);
        seen.set(id.toLowerCase(), id);
    }
}

/** The record id a file's name gives, or undefined for a file that isn't a record's. */
function recordIdOf(name: string): string | undefined
{
    const id = name.endsWith('.json') ? name.slice(0, -'.json'.length) : undefined;
    return id !== undefined && isRecordId(id) ? id : undefined;
}

/**
 * A record's file as the contract's record. A file that holds neither a sealed record nor a tombstone comes back live
 * with no ciphertext, which the engine reports as unreadable. `seq` is 0: nothing in `/sync` reads it.
 */
function recordOf(id: string, version: string, content: unknown): SyncRecord
{
    const { ciphertext, iv, wrappedDek, deletedAt } = isRecord(content) ? content : {};
    if (typeof deletedAt === 'string') return { id, ciphertext: null, iv: null, wrappedDek: null, version, seq: 0, deletedAt };
    const sealed = typeof ciphertext === 'string' && typeof iv === 'string' && typeof wrappedDek === 'string';
    return {
        id,
        ciphertext: sealed ? ciphertext : null,
        iv: sealed ? iv : null,
        wrappedDek: sealed ? wrappedDek : null,
        version,
        seq: 0,
        deletedAt: null,
    };
}
