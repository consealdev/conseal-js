// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { delay, isRecord } from '../../sync/cloud-files.js';
import type { CollectionDefinition } from '../../sync/collections.js';
import { SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import type { FetchFunction } from '../../sync/fetch-client.js';
import { FileSyncTransport } from '../../sync/file-sync-transport.js';
import type { SyncPage } from '../../sync/sync-transport.js';
import {
    checkedFolder,
    DropboxClient,
    isNotFound,
    isReset,
    type DropboxListing,
    type DropboxTokenSource,
} from './dropbox-client.js';
import { DropboxStore } from './dropbox-store.js';

/** The largest file one `files/upload` call takes: Dropbox says 150 MB. */
const MAX_UPLOAD_BYTES = 150_000_000;

/** The records of one pull: each is one download, and the engine keeps its cursor after every page. */
const MAX_PAGE_ITEMS = 100;

/** How long one wait for a change lasts, in seconds, before `waitForChange` returns false. */
const LONGPOLL_TIMEOUT_SECONDS = 90;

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
 * The files and how a push writes them are `FileSyncTransport`'s, the same on every storage: a record is a new file for
 * each version, `sync/<collectionId>/<recordId>/<recordId>.<n>.json`, which Dropbox refuses to add over a file that is
 * there. A pull lists the collection's folder from its cursor, Dropbox's, and downloads each version that is new.
 *
 * Every method throws `SyncTransportError` for an answer that isn't a success, with Dropbox's status: `401` when the
 * user has to sign in to Dropbox again. A network failure comes through as `fetch` threw it, and a call Dropbox doesn't
 * answer in time as a `DOMException` named `TimeoutError`: a minute, plus a second for each 10 kB it moves, and for
 * `waitForChange` 4 minutes.
 */
export class DropboxSyncTransport extends FileSyncTransport
{
    private readonly _client: DropboxClient;
    private readonly _files: DropboxStore;
    private _watchCursor: string | undefined;
    private _quietUntil = 0;

    /**
     * @throws TypeError when the folder isn't one Dropbox takes.
     * @throws SyncConfigError when a collection id isn't one the contract gives an app, or two differ only in case,
     * which Dropbox's paths don't tell apart.
     */
    constructor(options: DropboxSyncTransportOptions)
    {
        const client = new DropboxClient(options.accessToken, options.fetch);
        const files = new DropboxStore(client, checkedFolder(options.folder));
        super({ store: files, collections: options.collections, maxFileBytes: MAX_UPLOAD_BYTES, maxPageItems: MAX_PAGE_ITEMS, paths: 'Dropbox\'s' });
        this._client = client;
        this._files = files;
    }

    public async pull(collectionId: string, cursor: string | undefined, limit: number): Promise<SyncPage>
    {
        const folder = this.collectionFolder(collectionId);
        let listing = cursor === undefined ? await this._listCollection(this._files.path(folder), limit) : await this._listMore(cursor);
        for (;;)
        {
            const items = await this.readRecords(folder, fileNamesOf(listing));
            // A page of folders, blobs and deletions only: the engine reads an empty page that has more as a broken server.
            if (items.length > 0 || !listing.hasMore) return { items, cursor: listing.cursor, hasMore: listing.hasMore };
            listing = await this._listMore(listing.cursor);
        }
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

    protected async fileNames(folder: string): Promise<string[]>
    {
        let listing: DropboxListing;
        try
        {
            listing = await this._client.list(this._files.path(folder), MAX_PAGE_ITEMS, true);
        }
        catch (error)
        {
            if (isNotFound(error)) return [];
            throw error;
        }
        const names = fileNamesOf(listing);
        while (listing.hasMore)
        {
            listing = await this._client.listMore(listing.cursor);
            names.push(...fileNamesOf(listing));
        }
        return names;
    }

    /** The first page of a collection's folder, which is made when it isn't there yet. */
    private async _listCollection(folder: string, limit: number): Promise<DropboxListing>
    {
        const pageSize = Math.max(1, Math.min(limit, MAX_PAGE_ITEMS));
        try
        {
            return await this._client.list(folder, pageSize, true);
        }
        catch (error)
        {
            if (!isNotFound(error)) throw error;
        }
        await this._client.createFolder(folder);
        return this._client.list(folder, pageSize, true);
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
        const path = this._files.path('sync');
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
}

function fileNamesOf(listing: DropboxListing): string[]
{
    return listing.entries.flatMap(entry => entry.tag === 'file' ? [entry.name] : []);
}
