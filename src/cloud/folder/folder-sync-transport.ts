// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { isRecord } from '../../sync/cloud-files.js';
import { isRecordId, type CollectionDefinition } from '../../sync/collections.js';
import { SyncTransportError } from '../../sync/errors.js';
import { FileSyncTransport, recordVersions } from '../../sync/file-sync-transport.js';
import type { PushItem, PushResult, SyncPage } from '../../sync/sync-transport.js';
import { FolderFiles, type FolderSource } from './folder-files.js';

/** The largest file the transport writes: the Dropbox transport's limit, so what a folder holds can be moved there. */
const MAX_FILE_BYTES = 150_000_000;

/** The records of one pull. Every pull looks at all the collection's records, so a page is large. */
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
 * and blobs in it through the File System Access API.
 *
 * The files and how a push writes them are `FileSyncTransport`'s, the same on every storage, so data copied into the
 * folder from a Dropbox or a OneDrive opens as it is. A pull gives the records whose version files changed since its
 * cursor, which keeps each record's versions.
 *
 * It is for one browser on one computer: its tabs take turns through Web Locks. Another browser or browser profile, or
 * a service that copies the folder, takes no part in them, and may lose writes.
 *
 * A call that can't reach the files throws the `DOMException` the browser threw: `NotAllowedError` when the page has to
 * be given access again, `NotFoundError` when the directory is gone, `QuotaExceededError` when the disk is full.
 */
export class FolderSyncTransport extends FileSyncTransport
{
    private readonly _files: FolderFiles;

    /**
     * @throws SyncConfigError when a collection id isn't one the contract gives an app, or two differ only in case,
     * which a folder's paths may not tell apart.
     */
    constructor(options: FolderSyncTransportOptions)
    {
        const files = new FolderFiles(options.directory);
        super({ store: files, collections: options.collections, maxFileBytes: MAX_FILE_BYTES, maxPageItems: MAX_PAGE_ITEMS, paths: 'a folder\'s' });
        this._files = files;
    }

    public async pull(collectionId: string, cursor: string | undefined, limit: number): Promise<SyncPage>
    {
        const folder = this.collectionFolder(collectionId);
        const seen = cursor === undefined ? new Map<string, string>() : versionsSeen(cursor);
        const pageSize = Math.max(1, Math.min(limit, MAX_PAGE_ITEMS));
        return this._files.reading(async () => {
            const stamps: Record<string, string> = {};
            const changed: { id: string; names: string[]; stamp: string }[] = [];
            for (const id of await this._files.folders(folder))
            {
                if (!isRecordId(id)) continue;
                const names = (await this._files.list(`${folder}/${id}`)).map(file => file.name);
                const versions = recordVersions(names).filter(([other]) => other === id);
                if (versions.length === 0) continue;
                // A version's file is never written again, so the numbers there tell whether a record changed.
                const stamp = versions.map(([, version]) => version).join();
                if (seen.get(id) === stamp) stamps[id] = stamp;
                else changed.push({ id, names, stamp });
            }

            const page = changed.slice(0, pageSize);
            const items = await this.readRecords(folder, page.flatMap(record => record.names));
            for (const { id, stamp } of page) stamps[id] = stamp;
            return { items, cursor: JSON.stringify(stamps), hasMore: changed.length > page.length };
        });
    }

    /** Under the writing lock, so no other tab writes between a push's write and its look at what else is there. */
    public override async push(collectionId: string, items: PushItem[]): Promise<PushResult[]>
    {
        return this._files.writing(() => super.push(collectionId, items));
    }

    public override async putBlob(collectionId: string, recordId: string, blobId: string, sealed: Uint8Array): Promise<void>
    {
        await this._files.writing(() => super.putBlob(collectionId, recordId, blobId, sealed));
    }

    public override async getBlob(collectionId: string, recordId: string, blobId: string): Promise<Uint8Array | undefined>
    {
        return this._files.reading(() => super.getBlob(collectionId, recordId, blobId));
    }

    public override async deleteBlob(collectionId: string, recordId: string, blobId: string): Promise<void>
    {
        await this._files.writing(() => super.deleteBlob(collectionId, recordId, blobId));
    }

    public override async recordIds(collectionId: string): Promise<string[]>
    {
        return this._files.reading(() => super.recordIds(collectionId));
    }

    protected async fileNames(folder: string): Promise<string[]>
    {
        const names: string[] = [];
        for (const id of await this._files.folders(folder))
        {
            names.push(...(await this._files.list(`${folder}/${id}`)).map(file => file.name));
        }
        return names;
    }
}

/** The versions of each record that the pull which gave a cursor saw. */
function versionsSeen(cursor: string): Map<string, string>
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
