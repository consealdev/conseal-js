// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { delay, isRecord, jsonBytes, parseJsonBytes } from '../../sync/cloud-files.js';
import { isRecordId, type CollectionDefinition } from '../../sync/collections.js';
import { SyncConfigError, SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import type { FetchFunction } from '../../sync/fetch-client.js';
import { ENGINE_COLLECTION_PREFIX, KEYRING_COLLECTION } from '../../sync/identity.js';
import type { PushItem, PushResult, SyncConfig, SyncPage, SyncRecord, SyncTransport } from '../../sync/sync-transport.js';
import {
    checkedFolder,
    isConflict,
    OneDriveClient,
    type DeltaPage,
    type OneDriveFile,
    type OneDriveTokenSource,
} from './onedrive-client.js';

/** The largest file one simple upload takes: Microsoft says 250 MB. */
const MAX_UPLOAD_BYTES = 250_000_000;

/** Room in a record's file for everything but its ciphertext: the IV, the wrapped DEK and the JSON around them. */
const RECORD_FILE_OVERHEAD_BYTES = 1024;

/**
 * The largest ciphertext a record may have: what fits in one upload once its file writes it in base64. The contract
 * has the limit come from what the storage holds, as the hosted server's comes from DynamoDB's item size.
 */
const MAX_RECORD_BYTES = Math.floor((MAX_UPLOAD_BYTES - RECORD_FILE_OVERHEAD_BYTES) / 4) * 3;

/** The items of one push. The transport writes them one after another, since OneDrive throttles writes made at once. */
const MAX_BATCH_ITEMS = 100;

/** The records of one pull: each is one download, and the engine keeps its cursor after every page. */
const MAX_PAGE_ITEMS = 100;

/**
 * How long `waitForChange` waits before it asks OneDrive what changed, in milliseconds: OneDrive's webhooks need a
 * server, so a device polls.
 */
const POLL_INTERVAL_MS = 15_000;

/**
 * How many times the transport looks for a conflicted record's newest version: a version it lists can be replaced and
 * deleted by another device before it reads it, so it lists again. A few misses in a row mean devices write it faster
 * than this reads it.
 */
const MAX_LOOKS = 4;

const COLLECTION_ID = /^[A-Za-z0-9_-]{1,64}$/;
const RECORD_FILE = /^([0-9a-f-]{36})\.([1-9][0-9]{0,8})\.json$/;
const VERSION = /^[1-9][0-9]{0,8}$/;

/** Where the transports keep an app's data, and how they reach OneDrive. */
export interface OneDriveTransportOptions
{
    /** The user's access token for each request, such as `onedriveTokenSource` gives. */
    accessToken: OneDriveTokenSource;

    /**
     * The folder that holds the app's data, in the app's folder on the user's OneDrive, `Apps/<app name>`: `''` for
     * the folder itself, or a path such as `/conseal`. Give the sync and the circle transport the same one.
     */
    folder: string;

    /** The app's `fetch`. Defaults to the global one. */
    fetch?: FetchFunction | undefined;
}

export interface OneDriveSyncTransportOptions extends OneDriveTransportOptions
{
    /** The app's collections: the registry it gives `SyncEngine`. */
    collections: Readonly<Record<string, CollectionDefinition>>;
}

/**
 * A `SyncTransport` on the user's own OneDrive, with no server: the browser reads and writes the sealed records and
 * blobs in the app's folder there, with the user's own access token.
 *
 * A record is a file, `sync/<collectionId>/<recordId>/<recordId>.<n>.json`, and its version is `n`. The transport never
 * writes over a file: a push builds on version `n - 1` by creating version `n`, with the create-only flag, which
 * OneDrive refuses when the file is there already. OneDrive's own check on a file's version, `If-Match`, isn't
 * all-or-nothing: two writes started at almost the same moment can both succeed, so a write over a file can lose an
 * update unseen.
 *
 * A refusal is a conflict, which the transport answers with the record's current version for the engine to merge. So is
 * a write that succeeds with a newer version in the record's folder: a version is deleted once the next is written, so a
 * device that built on an old version writes to a number that is free, and the transport finds out by listing the
 * folder. It deletes its own file then. After a write that stands, it deletes every older version.
 *
 * A pull returns each version it finds of a record, oldest first. A file left behind, such as by a connection that died
 * between a write and a delete, is deleted by the next write, and merged by the engine meanwhile. A delete writes a
 * tombstone as the next version, and deletes the record's blobs, `sync/<collectionId>/<recordId>/<blobId>`. A pull
 * follows the collection folder's change list, OneDrive's `delta`, from its link, and downloads each record that
 * changed. A file deleted from OneDrive outside the app is passed over: a device that holds its record writes it again,
 * as `SyncEngine` does for the keyring, `sync/_keyring/`. A file that isn't a record's, such as one edited by hand,
 * comes back as a record that doesn't open, which the engine reports and passes over.
 *
 * Every method throws `SyncTransportError` for an answer that isn't a success, with Microsoft's status: `401` when the
 * user has to sign in again. A network failure comes through as `fetch` threw it, and a call OneDrive doesn't answer
 * in time as a `DOMException` named `TimeoutError`: a minute, plus a second for each 10 kB it moves.
 */
export class OneDriveSyncTransport implements SyncTransport
{
    private readonly _client: OneDriveClient;
    private readonly _folder: string;
    private readonly _config: SyncConfig;
    private _watchLink: string | undefined;

    /**
     * @throws TypeError when the folder isn't one OneDrive takes.
     * @throws SyncConfigError when a collection id isn't one the contract gives an app, or two differ only in case,
     * which OneDrive's paths don't tell apart.
     */
    constructor(options: OneDriveSyncTransportOptions)
    {
        this._client = new OneDriveClient(options.accessToken, options.fetch);
        this._folder = checkedFolder(options.folder);
        const ids = Object.values(options.collections).map(c => c.id);
        checkCollectionIds(ids);
        this._config = {
            collections: [KEYRING_COLLECTION, ...ids].map(id => ({ id, maxRecordBytes: MAX_RECORD_BYTES, maxBlobBytes: MAX_UPLOAD_BYTES })),
            maxBatchItems: MAX_BATCH_ITEMS,
            maxPageItems: MAX_PAGE_ITEMS,
        };
    }

    /** The collections given, the keyring's too, and OneDrive's limits. Asks OneDrive nothing. */
    public async getConfig(): Promise<SyncConfig>
    {
        return structuredClone(this._config);
    }

    public async pull(collectionId: string, cursor: string | undefined, limit: number): Promise<SyncPage>
    {
        const folder = this._collectionFolder(collectionId);
        let page = cursor === undefined ? await this._firstPage(folder, limit) : await this._nextPage(cursor);
        const items: SyncRecord[] = [];
        for (;;)
        {
            for (const [id, version] of recordVersions(page))
            {
                const record = await this._readRecord(folder, id, version);
                if (record !== undefined) items.push(record);
            }
            // A page of folders, blobs and deletions only: the engine reads an empty page that has more as a broken server.
            if (items.length > 0 || !page.hasMore) return { items, cursor: page.cursor, hasMore: page.hasMore };
            page = await this._nextPage(page.cursor);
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
        await this._client.put(this._blobPath(collectionId, recordId, blobId), sealed, false);
    }

    public async getBlob(collectionId: string, recordId: string, blobId: string): Promise<Uint8Array | undefined>
    {
        return this._client.download(this._blobPath(collectionId, recordId, blobId));
    }

    public async deleteBlob(collectionId: string, recordId: string, blobId: string): Promise<void>
    {
        await this._client.delete(this._blobPath(collectionId, recordId, blobId));
    }

    /**
     * Waits for a change to the app's sync data, by any device: true once there is one, so the app calls `sync`; false
     * when 15 seconds pass with none, so the app calls this again. OneDrive has no way to tell a browser of a change, so
     * this asks it every 15 seconds. The first call starts watching from that moment, so sync once before it. While the
     * app is open, call it in a loop, and stop it with `signal`, whose abort reason it throws.
     */
    public async waitForChange(signal?: AbortSignal): Promise<boolean>
    {
        let next = this._watchLink ??= await this._latestLink();
        await delay(POLL_INTERVAL_MS, signal);

        let changed = false;
        try
        {
            for (;;)
            {
                const page = await this._nextPage(next);
                changed ||= page.entries.length > 0;
                next = page.cursor;
                if (!page.hasMore) break;
            }
        }
        catch (error)
        {
            if (!(error instanceof SyncTransportError) || error.code !== 'invalid_cursor') throw error;
            // OneDrive can't follow from this link any more: what changed is unknown, so say something did.
            this._watchLink = undefined;
            return true;
        }
        // Past the changes seen, before the app's sync reads them, so a change after this point is seen by the next wait.
        this._watchLink = next;
        return changed;
    }

    private async _pushItem(folder: string, item: PushItem): Promise<PushResult>
    {
        if (!isRecordId(item.id)) return { id: item.id, status: 400, error: { code: 'invalid_record', message: 'The record id isn\'t a UUID.' } };

        // A version this transport didn't give reads as none: the write then conflicts, and the engine merges the current one.
        const base = item.baseVersion === null ? 0 : versionNumber(item.baseVersion) ?? 0;
        const version = base + 1;
        const content = item.deleted
            ? { deletedAt: new Date().toISOString() }
            : { ciphertext: item.ciphertext, iv: item.iv, wrappedDek: item.wrappedDek };
        const path = recordPath(folder, item.id, version);
        try
        {
            await this._client.put(path, jsonBytes(content), true);
        }
        catch (error)
        {
            if (!isConflict(error)) throw error;
            return this._conflict(folder, item);
        }

        // OneDrive refuses a file that is there, not a number whose file was deleted when a newer version replaced it: a
        // device that built on an old version writes to a free number. The newest version's file is always there, since
        // a version is deleted only after the next one is written, so a newer version than this one means it is stale.
        const files = await this._client.list(`${folder}/${item.id}`);
        const versions = versionsOf(files, item.id);
        if (versions.some(other => other > version))
        {
            await this._deleteQuietly(path);
            return this._conflict(folder, item);
        }

        for (const older of versions.filter(other => other < version)) await this._deleteQuietly(recordPath(folder, item.id, older));
        // The blobs go only once the tombstone is written and found current: a write that conflicted may be to a live record.
        if (item.deleted) await this._deleteBlobs(folder, item.id, files);
        return { id: item.id, status: 200, version: String(version) };
    }

    /**
     * The answer to a write that lost: the record's current version. A delete that finds a tombstone current is one that
     * was sent again, or another device's: its tombstone may be written with the record's blobs still there, since
     * deleting them is a call after it that can fail, and a delete that conflicts is not sent again, so the blobs are
     * deleted here, and a failure to delete one throws, so the engine tries again with the next sync.
     */
    private async _conflict(folder: string, item: PushItem): Promise<PushResult>
    {
        const current = await this._currentRecord(folder, item.id) ?? null;
        if (item.deleted && current?.deletedAt) await this._deleteBlobs(folder, item.id, await this._client.list(`${folder}/${item.id}`));
        return { id: item.id, status: 409, current };
    }

    /** Deletes a version this transport replaced. A failure leaves a file the next write deletes, so it doesn't fail the push. */
    private async _deleteQuietly(path: string): Promise<void>
    {
        try
        {
            await this._client.delete(path);
        }
        catch
        {
            // The newer version is written: the push succeeded, whatever became of the older file.
        }
    }

    /** Deletes a record's blobs: the files in its folder that aren't versions of the record. */
    private async _deleteBlobs(folder: string, id: string, files: OneDriveFile[]): Promise<void>
    {
        for (const file of files)
        {
            if (!RECORD_FILE.test(file.name)) await this._client.delete(`${folder}/${id}/${file.name}`);
        }
    }

    /**
     * A conflicted record's current version: the newest it finds. A version it lists may be replaced and deleted before
     * it is read, so it lists again, a few times.
     */
    private async _currentRecord(folder: string, id: string): Promise<SyncRecord | undefined>
    {
        for (let look = 0; look < MAX_LOOKS; look++)
        {
            const newest = versionsOf(await this._client.list(`${folder}/${id}`), id).at(-1);
            if (newest === undefined) return undefined;
            const record = await this._readRecord(folder, id, newest);
            if (record !== undefined) return record;
        }
        return undefined;
    }

    /** A record's file as the contract's record, or undefined when there is no such file. */
    private async _readRecord(folder: string, id: string, version: number): Promise<SyncRecord | undefined>
    {
        const bytes = await this._client.download(recordPath(folder, id, version));
        return bytes && recordOf(id, String(version), parseJsonBytes(bytes));
    }

    /** The first page of a collection's change list: its folder, which is made when it isn't there yet. */
    private async _firstPage(folder: string, limit: number): Promise<DeltaPage>
    {
        const folderId = await this._client.folderId(folder, true);
        if (folderId === undefined) throw new SyncProtocolError(`OneDrive has no folder ${folder} after making it.`);
        return this._client.deltaFirst(folderId, Math.max(1, Math.min(limit, MAX_PAGE_ITEMS)));
    }

    /** The page a link gives, or the contract's `invalid_cursor` when OneDrive can't resume from it. */
    private async _nextPage(link: string): Promise<DeltaPage>
    {
        try
        {
            return await this._client.deltaMore(link);
        }
        catch (error)
        {
            // A change list that ended (410), a token it doesn't know (400), or a folder deleted since (404).
            if (!(error instanceof SyncTransportError) || ![400, 404, 410].includes(error.status)) throw error;
            throw new SyncTransportError(400, { code: 'invalid_cursor', message: 'OneDrive can\'t resume the change list from this link.' });
        }
    }

    /** A link for everything under `sync/`, as it is now. */
    private async _latestLink(): Promise<string>
    {
        const folderId = await this._client.folderId(this._path('sync'), true);
        if (folderId === undefined) throw new SyncProtocolError('OneDrive has no sync folder after making it.');
        return this._client.deltaLatest(folderId);
    }

    /** The path of a collection's folder, or the contract's `404` for a collection the app didn't give. */
    private _collectionFolder(collectionId: string): string
    {
        if (!this._config.collections.some(c => c.id === collectionId))
        {
            throw new SyncTransportError(404, { code: 'unknown_collection', message: `Collection ${collectionId} isn't one the app gave.` });
        }
        return this._path('sync', collectionId);
    }

    private _blobPath(collectionId: string, recordId: string, blobId: string): string
    {
        if (!isRecordId(recordId) || !isRecordId(blobId))
        {
            throw new SyncTransportError(400, { code: 'invalid_request', message: 'A blob\'s record id and blob id are UUIDs.' });
        }
        return `${this._collectionFolder(collectionId)}/${recordId}/${blobId}`;
    }

    private _path(...parts: string[]): string
    {
        return [this._folder, ...parts].filter(part => part !== '').join('/');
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
        if (other !== undefined) throw new SyncConfigError(`Collection ids ${other} and ${id} differ only in case, and OneDrive's paths don't tell them apart.`);
        seen.set(id.toLowerCase(), id);
    }
}

/** A record's version file: in the record's own folder, with the blobs, named for the record so the change list names it. */
function recordPath(folder: string, id: string, version: number): string
{
    return `${folder}/${id}/${id}.${version}.json`;
}

/** The versions of a record that a listing of its folder shows, oldest first. */
function versionsOf(files: OneDriveFile[], id: string): number[]
{
    return files
        .map(file => RECORD_FILE.exec(file.name))
        .filter(match => match?.[1] === id)
        .map(match => Number(match?.[2]))
        .sort((a, b) => a - b);
}

/** The version a version string names, or undefined when it isn't one this transport gives. */
function versionNumber(version: string): number | undefined
{
    return VERSION.test(version) ? Number(version) : undefined;
}

/**
 * The record versions a page of the change list names, each record's together, oldest first, so the engine merges them
 * in the order they were numbered. A record has more than one version in a page when an older one was left behind, or
 * when a device that was offline wrote a number a newer version had since replaced: the merge settles them, and none is
 * lost. A file that isn't a record version, such as a blob or a folder, and a deletion, which has no name, are passed over.
 */
function recordVersions(page: DeltaPage): [string, number][]
{
    const versions = new Map<string, Set<number>>();
    for (const entry of page.entries)
    {
        if (entry.kind !== 'file' || entry.name === undefined) continue;
        const match = RECORD_FILE.exec(entry.name);
        const id = match?.[1];
        if (id === undefined || !isRecordId(id)) continue;
        const known = versions.get(id) ?? new Set<number>();
        known.add(Number(match?.[2]));
        versions.set(id, known);
    }
    return [...versions].flatMap(([id, known]) => [...known].sort((a, b) => a - b).map((version): [string, number] => [id, version]));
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
