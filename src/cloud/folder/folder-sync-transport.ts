// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { digest } from '../../core/index.js';
import { checkCollectionIds, isRecord, jsonBytes, parseJsonBytes, recordIdOf, recordOf } from '../../sync/cloud-files.js';
import { isRecordId, type CollectionDefinition } from '../../sync/collections.js';
import { SyncTransportError } from '../../sync/errors.js';
import { KEYRING_COLLECTION } from '../../sync/identity.js';
import type { PushItem, PushResult, SyncConfig, SyncPage, SyncRecord, SyncTransport } from '../../sync/sync-transport.js';
import { FolderFiles, type FolderSource } from './folder-files.js';

/** The largest file the transport writes: the Dropbox transport's limit, so what a folder holds fits there too. */
const MAX_FILE_BYTES = 150_000_000;

/** Room in a record's file for everything but its ciphertext: the IV, the wrapped DEK and the JSON around them. */
const RECORD_FILE_OVERHEAD_BYTES = 1024;

/** The largest ciphertext a record may have: what fits in one file that writes it in base64. */
const MAX_RECORD_BYTES = Math.floor((MAX_FILE_BYTES - RECORD_FILE_OVERHEAD_BYTES) / 4) * 3;

/** The items of one push. */
const MAX_BATCH_ITEMS = 100;

/** The records of one pull. Every pull looks at all the collection's files, so a page is large. */
const MAX_PAGE_ITEMS = 500;

/** Where the transports keep an app's data. */
export interface FolderTransportOptions
{
    /**
     * The directory that holds the app's data, such as one inside what `showDirectoryPicker` gave, with `readwrite`
     * access, or a function that returns it. Give the sync and the circle transport the same one.
     */
    directory: FolderSource;
}

export interface FolderSyncTransportOptions extends FolderTransportOptions
{
    /** The app's collections: the registry it gives `SyncEngine`. */
    collections: Readonly<Record<string, CollectionDefinition>>;
}

/**
 * A `SyncTransport` on a folder of the user's computer, with no server: the browser reads and writes the sealed records
 * and blobs in it through the File System Access API. The files and their layout are `DropboxSyncTransport`'s, so a
 * copy of an app's Dropbox folder opens as it is.
 *
 * A record is a file, `sync/<collectionId>/<recordId>.json`, and its version is the SHA-256 of the file's bytes, so a
 * push names the version it replaces and is refused when the file changed since: a conflict, which the transport
 * answers with the current file for the engine to merge. A delete writes a tombstone in the file, and deletes the
 * record's blobs, `sync/<collectionId>/<recordId>/<blobId>`. A pull gives the files that changed since its cursor,
 * which keeps each file's time and size. A file deleted outside the app is passed over: a device that holds its record
 * writes it again, as `SyncEngine` does for the keyring. A file that isn't a record's, such as one edited by hand, comes
 * back as a record that doesn't open, which the engine reports and passes over.
 *
 * It is for one browser on one computer: its tabs take turns through Web Locks. Another browser, or a service that
 * copies the folder between computers, takes no part in them, and may lose writes.
 *
 * A call that can't reach the files throws the `DOMException` the browser threw: `NotAllowedError` when the page has to
 * be given access again, `NotFoundError` when the directory is gone, `QuotaExceededError` when the disk is full.
 */
export class FolderSyncTransport implements SyncTransport
{
    private readonly _files: FolderFiles;
    private readonly _config: SyncConfig;

    /**
     * @throws SyncConfigError when a collection id isn't one the contract gives an app, or two differ only in case,
     * which a folder's paths may not tell apart.
     */
    constructor(options: FolderSyncTransportOptions)
    {
        this._files = new FolderFiles(options.directory);
        const ids = Object.values(options.collections).map(c => c.id);
        checkCollectionIds(ids, 'a folder\'s');
        this._config = {
            collections: [KEYRING_COLLECTION, ...ids].map(id => ({ id, maxRecordBytes: MAX_RECORD_BYTES, maxBlobBytes: MAX_FILE_BYTES })),
            maxBatchItems: MAX_BATCH_ITEMS,
            maxPageItems: MAX_PAGE_ITEMS,
        };
    }

    /** The collections given, the keyring's too, and the limits. Reads no file. */
    public async getConfig(): Promise<SyncConfig>
    {
        return structuredClone(this._config);
    }

    public async pull(collectionId: string, cursor: string | undefined, limit: number): Promise<SyncPage>
    {
        const folder = this._collectionFolder(collectionId);
        const seen = cursor === undefined ? new Map<string, string>() : stampsOf(cursor);
        const pageSize = Math.max(1, Math.min(limit, MAX_PAGE_ITEMS));
        return this._files.reading(async () => {
            const stamps: Record<string, string> = {};
            const changed: { id: string; file: File; stamp: string }[] = [];
            for (const file of await this._files.list(folder))
            {
                const id = recordIdOf(file.name);
                if (id === undefined) continue;
                const stamp = `${file.lastModified}:${file.size}`;
                if (seen.get(id) === stamp) stamps[id] = stamp;
                else changed.push({ id, file, stamp });
            }

            const items: SyncRecord[] = [];
            for (const { id, file, stamp } of changed.slice(0, pageSize))
            {
                const bytes = new Uint8Array(await file.arrayBuffer());
                items.push(recordOf(id, await versionOf(bytes), parseJsonBytes(bytes)));
                stamps[id] = stamp;
            }
            return { items, cursor: JSON.stringify(stamps), hasMore: changed.length > items.length };
        });
    }

    public async push(collectionId: string, items: PushItem[]): Promise<PushResult[]>
    {
        const folder = this._collectionFolder(collectionId);
        return this._files.writing(async () => {
            const results: PushResult[] = [];
            for (const item of items)
            {
                results.push(await this._pushItem(folder, item));
            }
            return results;
        });
    }

    public async putBlob(collectionId: string, recordId: string, blobId: string, sealed: Uint8Array): Promise<void>
    {
        const path = this._blobPath(collectionId, recordId, blobId);
        await this._files.writing(() => this._files.write(path, sealed));
    }

    public async getBlob(collectionId: string, recordId: string, blobId: string): Promise<Uint8Array | undefined>
    {
        const path = this._blobPath(collectionId, recordId, blobId);
        return this._files.reading(() => this._files.read(path));
    }

    public async deleteBlob(collectionId: string, recordId: string, blobId: string): Promise<void>
    {
        const path = this._blobPath(collectionId, recordId, blobId);
        await this._files.writing(() => this._files.delete(path));
    }

    /** One item of a push, under the writing lock, so the version read is the version written over. */
    private async _pushItem(folder: string, item: PushItem): Promise<PushResult>
    {
        if (!isRecordId(item.id)) return { id: item.id, status: 400, error: { code: 'invalid_record', message: 'The record id isn\'t a UUID.' } };

        const path = `${folder}/${item.id}.json`;
        const held = await this._files.read(path);
        const current = held && recordOf(item.id, await versionOf(held), parseJsonBytes(held));
        if (current?.version !== (item.baseVersion ?? undefined)) return { id: item.id, status: 409, current: current ?? null };

        const bytes = jsonBytes(item.deleted
            ? { deletedAt: new Date().toISOString() }
            : { ciphertext: item.ciphertext, iv: item.iv, wrappedDek: item.wrappedDek });
        await this._files.write(path, bytes);
        // The blobs go only once the tombstone is written: a write that conflicted may have been to a record still live.
        if (item.deleted) await this._files.delete(`${folder}/${item.id}`);
        return { id: item.id, status: 200, version: await versionOf(bytes) };
    }

    /** The folder of a collection the app gave, or the contract's `404` for any other. */
    private _collectionFolder(collectionId: string): string
    {
        if (!this._config.collections.some(c => c.id === collectionId))
        {
            throw new SyncTransportError(404, { code: 'unknown_collection', message: `Collection ${collectionId} isn't one the app gave.` });
        }
        return `sync/${collectionId}`;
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

/** A record file's version: the hex of the SHA-256 of its bytes, which are new with every write. */
async function versionOf(bytes: Uint8Array): Promise<string>
{
    return [...new Uint8Array(await digest(bytes))].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

/** A cursor's record files, each by the time and size it had when a pull gave it. */
function stampsOf(cursor: string): Map<string, string>
{
    let value: unknown;
    try
    {
        value = JSON.parse(cursor);
    }
    catch
    {
        value = undefined;
    }
    if (!isRecord(value)) throw new SyncTransportError(400, { code: 'invalid_cursor', message: 'The cursor isn\'t one a pull from a folder gave.' });
    return new Map(Object.entries(value).map(([id, stamp]) => [id, String(stamp)]));
}
