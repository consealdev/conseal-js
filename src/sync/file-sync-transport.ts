// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { checkCollectionIds, jsonBytes, parseJsonBytes, recordOf } from './cloud-files.js';
import { isRecordId, type CollectionDefinition } from './collections.js';
import { SyncTransportError } from './errors.js';
import type { FileStore, StoredFile } from './file-store.js';
import { KEYRING_COLLECTION } from './identity.js';
import type { PushItem, PushResult, SyncConfig, SyncPage, SyncRecord, SyncTransport } from './sync-transport.js';

/** Room in a record's file for everything but its ciphertext: the IV, the wrapped DEK and the JSON around them. */
const RECORD_FILE_OVERHEAD_BYTES = 1024;

/** The items of one push. They are written one after another, since a storage throttles writes made at once. */
const MAX_BATCH_ITEMS = 100;

/**
 * How many times the transport looks for a conflicted record's newest version: a version it lists can be replaced and
 * deleted by another device before it reads it, so it lists again. A few misses in a row mean devices write it faster
 * than this reads it.
 */
const MAX_LOOKS = 4;

const RECORD_FILE = /^([0-9a-f-]{36})\.([1-9][0-9]{0,8})\.json$/;
const VERSION = /^[1-9][0-9]{0,8}$/;

export interface FileSyncTransportOptions
{
    store: FileStore;
    /** The app's collections: the registry it gives `SyncEngine`. */
    collections: Readonly<Record<string, CollectionDefinition>>;
    /** The largest file the storage takes in one write. */
    maxFileBytes: number;
    /** The records of one pull. */
    maxPageItems: number;
    /** Whose paths the collection ids name, for the error that refuses two ids it can't tell apart. */
    paths: string;
}

/**
 * The part of a `SyncTransport` on the user's own storage that is the same on every storage: the files and how a push
 * writes them.
 *
 * A record is a file, `sync/<collectionId>/<recordId>/<recordId>.<n>.json`, and its version is `n`. A file is never
 * written over: a push builds on version `n - 1` by creating version `n`, which the storage refuses when the file is
 * there already. A refusal is a conflict, which the transport answers with the record's current version for the engine
 * to merge. So is a write that succeeds with a newer version in the record's folder: a version is deleted once the next
 * is written, so a device that built on an old version writes to a number that is free, and the transport finds out by
 * listing the folder. It deletes its own file then. After a write that stands, it deletes every older version.
 *
 * A pull returns each version it finds of a record, oldest first. A file left behind, such as by a connection that died
 * between a write and a delete, is deleted by the next write, and merged by the engine meanwhile. A delete writes a
 * tombstone as the next version, and deletes the record's blobs, `sync/<collectionId>/<recordId>/<blobId>`. A file
 * deleted outside the app is passed over: a device that holds its record writes it again, as `SyncEngine` does for the
 * keyring, `sync/_keyring/`. A file that isn't a record's, such as one edited by hand, comes back as a record that
 * doesn't open, which the engine reports and passes over, on a device that reads it. A device that already holds that
 * version doesn't read it again, and its next save deletes it.
 */
export abstract class FileSyncTransport implements SyncTransport
{
    private readonly _store: FileStore;
    private readonly _config: SyncConfig;

    /**
     * @throws SyncConfigError when a collection id isn't one the contract gives an app, or two differ only in case,
     * which a storage's paths may not tell apart.
     */
    protected constructor(options: FileSyncTransportOptions)
    {
        this._store = options.store;
        const ids = Object.values(options.collections).map(c => c.id);
        checkCollectionIds(ids, options.paths);
        const maxRecordBytes = Math.floor((options.maxFileBytes - RECORD_FILE_OVERHEAD_BYTES) / 4) * 3;
        this._config = {
            collections: [KEYRING_COLLECTION, ...ids].map(id => ({ id, maxRecordBytes, maxBlobBytes: options.maxFileBytes })),
            maxBatchItems: MAX_BATCH_ITEMS,
            maxPageItems: options.maxPageItems,
        };
    }

    /** The collections given, the keyring's too, and the storage's limits. Asks the storage nothing. */
    public async getConfig(): Promise<SyncConfig>
    {
        return structuredClone(this._config);
    }

    public abstract pull(collectionId: string, cursor: string | undefined, limit: number): Promise<SyncPage>;

    public async push(collectionId: string, items: PushItem[]): Promise<PushResult[]>
    {
        const folder = this.collectionFolder(collectionId);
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
        await this._store.put(this._blobPath(collectionId, recordId, blobId), sealed);
    }

    public async getBlob(collectionId: string, recordId: string, blobId: string): Promise<Uint8Array | undefined>
    {
        return this._store.read(this._blobPath(collectionId, recordId, blobId));
    }

    public async deleteBlob(collectionId: string, recordId: string, blobId: string): Promise<void>
    {
        await this._store.delete(this._blobPath(collectionId, recordId, blobId));
    }

    /**
     * The ids of the records a collection has a file for in the storage, deleted records' tombstones too. An app
     * compares them with the records a device holds, to find files deleted outside the app.
     */
    public async recordIds(collectionId: string): Promise<string[]>
    {
        const names = await this.fileNames(this.collectionFolder(collectionId));
        return [...new Set(recordVersions(names).map(([id]) => id))];
    }

    /** The names of every file under a collection's folder, in its records' folders. None when there is no folder. */
    protected abstract fileNames(folder: string): Promise<string[]>;

    /** The path of a collection's folder, or the contract's `404` for a collection the app didn't give. */
    protected collectionFolder(collectionId: string): string
    {
        if (!this._config.collections.some(c => c.id === collectionId))
        {
            throw new SyncTransportError(404, { code: 'unknown_collection', message: `Collection ${collectionId} isn't one the app gave.` });
        }
        return `sync/${collectionId}`;
    }

    /** The records whose version files `names` names, those that are still there. Other names are passed over. */
    protected async readRecords(folder: string, names: string[]): Promise<SyncRecord[]>
    {
        const records: SyncRecord[] = [];
        for (const [id, version] of recordVersions(names))
        {
            const record = await this._readRecord(folder, id, version);
            if (record !== undefined) records.push(record);
        }
        return records;
    }

    private async _pushItem(folder: string, item: PushItem): Promise<PushResult>
    {
        if (!isRecordId(item.id)) return { id: item.id, status: 400, error: { code: 'invalid_record', message: 'The record id isn\'t a UUID.' } };

        // A version no transport gave reads as none: the write then conflicts, and the engine merges the current one.
        const base = item.baseVersion === null ? 0 : versionNumber(item.baseVersion) ?? 0;
        const version = base + 1;
        const content = item.deleted
            ? { deletedAt: new Date().toISOString() }
            : { ciphertext: item.ciphertext, iv: item.iv, wrappedDek: item.wrappedDek };
        const path = recordPath(folder, item.id, version);
        if (!await this._store.create(path, jsonBytes(content))) return this._conflict(folder, item);

        // The storage refuses a file that is there, not a number whose file was deleted when a newer version replaced it:
        // a device that built on an old version writes to a free number. The newest version's file is always there, since
        // a version is deleted only after the next one is written, so a newer version than this one means it is stale.
        const files = await this._store.list(`${folder}/${item.id}`);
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
        if (item.deleted && current?.deletedAt) await this._deleteBlobs(folder, item.id, await this._store.list(`${folder}/${item.id}`));
        return { id: item.id, status: 409, current };
    }

    /** Deletes a version this transport replaced. A failure leaves a file the next write deletes, so it doesn't fail the push. */
    private async _deleteQuietly(path: string): Promise<void>
    {
        try
        {
            await this._store.delete(path);
        }
        catch
        {
            // The newer version is written: the push succeeded, whatever became of the older file.
        }
    }

    /** Deletes a record's blobs: the files in its folder that aren't versions of the record. */
    private async _deleteBlobs(folder: string, id: string, files: StoredFile[]): Promise<void>
    {
        for (const file of files)
        {
            if (!RECORD_FILE.test(file.name)) await this._store.delete(`${folder}/${id}/${file.name}`);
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
            const newest = versionsOf(await this._store.list(`${folder}/${id}`), id).at(-1);
            if (newest === undefined) return undefined;
            const record = await this._readRecord(folder, id, newest);
            if (record !== undefined) return record;
        }
        return undefined;
    }

    /** A record's file as the contract's record, or undefined when there is no such file. */
    private async _readRecord(folder: string, id: string, version: number): Promise<SyncRecord | undefined>
    {
        const bytes = await this._store.read(recordPath(folder, id, version));
        return bytes && recordOf(id, String(version), parseJsonBytes(bytes));
    }

    private _blobPath(collectionId: string, recordId: string, blobId: string): string
    {
        if (!isRecordId(recordId) || !isRecordId(blobId))
        {
            throw new SyncTransportError(400, { code: 'invalid_request', message: 'A blob\'s record id and blob id are UUIDs.' });
        }
        return `${this.collectionFolder(collectionId)}/${recordId}/${blobId}`;
    }
}

/**
 * The record versions among file names, each record's together, oldest first, so the engine merges them in the order
 * they were numbered. A record has more than one version when an older one was left behind, or when a device that was
 * offline wrote a number a newer version had since replaced: the merge settles them, and none is lost. A name that
 * isn't a record version's, such as a blob's or a folder's, is passed over.
 */
export function recordVersions(names: string[]): [string, number][]
{
    const versions = new Map<string, Set<number>>();
    for (const name of names)
    {
        const match = RECORD_FILE.exec(name);
        const id = match?.[1];
        if (id === undefined || !isRecordId(id)) continue;
        const known = versions.get(id) ?? new Set<number>();
        known.add(Number(match?.[2]));
        versions.set(id, known);
    }
    return [...versions].flatMap(([id, known]) => [...known].sort((a, b) => a - b).map((version): [string, number] => [id, version]));
}

/** A record's version file: in the record's own folder, with the blobs, named for the record so a change list names it. */
function recordPath(folder: string, id: string, version: number): string
{
    return `${folder}/${id}/${id}.${version}.json`;
}

/** The versions of a record that a listing of its folder shows, oldest first. */
function versionsOf(files: StoredFile[], id: string): number[]
{
    return recordVersions(files.map(file => file.name)).filter(([other]) => other === id).map(([, version]) => version);
}

/** The version a version string names, or undefined when it isn't one a file transport gives. */
function versionNumber(version: string): number | undefined
{
    return VERSION.test(version) ? Number(version) : undefined;
}
