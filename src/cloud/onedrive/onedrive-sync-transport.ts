// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { delay } from '../../sync/cloud-files.js';
import type { CollectionDefinition } from '../../sync/collections.js';
import { SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import type { FetchFunction } from '../../sync/fetch-client.js';
import { FileSyncTransport } from '../../sync/file-sync-transport.js';
import type { SyncPage } from '../../sync/sync-transport.js';
import { checkedFolder, OneDriveClient, type DeltaPage, type OneDriveTokenSource } from './onedrive-client.js';
import { OneDriveStore } from './onedrive-store.js';

/** The largest file one simple upload takes: Microsoft says 250 MB. */
const MAX_UPLOAD_BYTES = 250_000_000;

/** The records of one pull: each is one download, and the engine keeps its cursor after every page. */
const MAX_PAGE_ITEMS = 100;

/**
 * How long `waitForChange` waits before it asks OneDrive what changed, in milliseconds: OneDrive's webhooks need a
 * server, so a device polls.
 */
const POLL_INTERVAL_MS = 15_000;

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
 * The files and how a push writes them are `FileSyncTransport`'s, the same on every storage: a record is a new file for
 * each version, `sync/<collectionId>/<recordId>/<recordId>.<n>.json`, which OneDrive creates only when no file is
 * there. A pull follows the collection folder's change list, OneDrive's `delta`, from its link, and downloads each
 * version that is new.
 *
 * Every method throws `SyncTransportError` for an answer that isn't a success, with Microsoft's status: `401` when the
 * user has to sign in again. A network failure comes through as `fetch` threw it, and a call OneDrive doesn't answer
 * in time as a `DOMException` named `TimeoutError`: a minute, plus a second for each 10 kB it moves.
 */
export class OneDriveSyncTransport extends FileSyncTransport
{
    private readonly _client: OneDriveClient;
    private readonly _files: OneDriveStore;
    private _watchLink: string | undefined;

    /**
     * @throws TypeError when the folder isn't one OneDrive takes.
     * @throws SyncConfigError when a collection id isn't one the contract gives an app, or two differ only in case,
     * which OneDrive's paths don't tell apart.
     */
    constructor(options: OneDriveSyncTransportOptions)
    {
        const client = new OneDriveClient(options.accessToken, options.fetch);
        const files = new OneDriveStore(client, checkedFolder(options.folder));
        super({ store: files, collections: options.collections, maxFileBytes: MAX_UPLOAD_BYTES, maxPageItems: MAX_PAGE_ITEMS, paths: 'OneDrive\'s' });
        this._client = client;
        this._files = files;
    }

    public async pull(collectionId: string, cursor: string | undefined, limit: number): Promise<SyncPage>
    {
        const folder = this.collectionFolder(collectionId);
        let page = cursor === undefined ? await this._firstPage(this._files.path(folder), limit) : await this._nextPage(cursor);
        for (;;)
        {
            const items = await this.readRecords(folder, fileNamesOf(page));
            // A page of folders, blobs and deletions only: the engine reads an empty page that has more as a broken server.
            if (items.length > 0 || !page.hasMore) return { items, cursor: page.cursor, hasMore: page.hasMore };
            page = await this._nextPage(page.cursor);
        }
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

    protected async fileNames(folder: string): Promise<string[]>
    {
        const folderId = await this._client.folderId(this._files.path(folder), false);
        if (folderId === undefined) return [];
        let page = await this._client.deltaFirst(folderId, MAX_PAGE_ITEMS);
        const names = fileNamesOf(page);
        while (page.hasMore)
        {
            page = await this._nextPage(page.cursor);
            names.push(...fileNamesOf(page));
        }
        return names;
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
        const folderId = await this._client.folderId(this._files.path('sync'), true);
        if (folderId === undefined) throw new SyncProtocolError('OneDrive has no sync folder after making it.');
        return this._client.deltaLatest(folderId);
    }
}

/** The names of the files a page of the change list names: not folders, and not deletions, which have no name. */
function fileNamesOf(page: DeltaPage): string[]
{
    return page.entries.flatMap(entry => entry.kind === 'file' && entry.name !== undefined ? [entry.name] : []);
}
