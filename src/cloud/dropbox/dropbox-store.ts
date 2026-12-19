// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { FileStore, StoredFile } from '../../sync/file-store.js';
import { isConflict, isNotFound, type DropboxClient, type DropboxFile, type DropboxListing } from './dropbox-client.js';

/** How many names one page of a folder's listing asks for. */
const LIST_PAGE_ITEMS = 500;

/** The app's folder on the user's Dropbox as the file transports use it. */
export class DropboxStore implements FileStore
{
    private readonly _client: DropboxClient;
    private readonly _folder: string;

    /** `folder` is checked already (`checkedFolder`). */
    constructor(client: DropboxClient, folder: string)
    {
        this._client = client;
        this._folder = folder;
    }

    /** A store's path as Dropbox takes it: from the app's space, under the app's folder. */
    public path(path: string): string
    {
        return `${this._folder}/${path}`;
    }

    public async read(path: string): Promise<Uint8Array | undefined>
    {
        return (await this._client.download(this.path(path)))?.bytes;
    }

    public async create(path: string, bytes: Uint8Array): Promise<boolean>
    {
        try
        {
            await this._client.upload(this.path(path), 'add', bytes);
        }
        catch (error)
        {
            if (!isConflict(error)) throw error;
            return false;
        }
        return true;
    }

    public async put(path: string, bytes: Uint8Array): Promise<void>
    {
        await this._client.upload(this.path(path), 'overwrite', bytes);
    }

    public async stat(path: string): Promise<StoredFile | undefined>
    {
        const file = await this._client.metadata(this.path(path));
        return file && storedFile(file);
    }

    public async list(folder: string): Promise<StoredFile[]>
    {
        const files: StoredFile[] = [];
        let listing: DropboxListing;
        try
        {
            listing = await this._client.list(this.path(folder), LIST_PAGE_ITEMS);
        }
        catch (error)
        {
            if (isNotFound(error)) return files;
            throw error;
        }
        for (;;)
        {
            for (const entry of listing.entries)
            {
                if (entry.tag === 'file') files.push(storedFile(entry));
            }
            if (!listing.hasMore) return files;
            listing = await this._client.listMore(listing.cursor);
        }
    }

    public async delete(path: string): Promise<void>
    {
        await this._client.delete(this.path(path));
    }
}

function storedFile(file: DropboxFile): StoredFile
{
    return { name: file.name, modified: Date.parse(file.serverModified) };
}
