// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { FileStore, StoredFile } from '../../sync/file-store.js';
import { isConflict, type OneDriveClient, type OneDriveFile } from './onedrive-client.js';

/**
 * The app's folder on the user's OneDrive as the file transports use it. A new file is written with OneDrive's
 * create-only flag, which it refuses when the file is there. OneDrive's own check on a file's version, `If-Match`,
 * isn't all-or-nothing: two writes started at almost the same moment can both succeed, so a write over a file can lose
 * an update unseen.
 */
export class OneDriveStore implements FileStore
{
    private readonly _client: OneDriveClient;
    private readonly _folder: string;

    /** `folder` is checked already (`checkedFolder`). */
    constructor(client: OneDriveClient, folder: string)
    {
        this._client = client;
        this._folder = folder;
    }

    /** A store's path as the client takes it: in the app's folder on OneDrive, under the app's own folder there. */
    public path(path: string): string
    {
        return [this._folder, path].filter(part => part !== '').join('/');
    }

    public async read(path: string): Promise<Uint8Array | undefined>
    {
        return this._client.download(this.path(path));
    }

    public async create(path: string, bytes: Uint8Array): Promise<boolean>
    {
        try
        {
            await this._client.put(this.path(path), bytes, true);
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
        await this._client.put(this.path(path), bytes, false);
    }

    public async stat(path: string): Promise<StoredFile | undefined>
    {
        const file = await this._client.stat(this.path(path));
        return file && storedFile(file);
    }

    public async list(folder: string): Promise<StoredFile[]>
    {
        return (await this._client.list(this.path(folder))).map(storedFile);
    }

    public async delete(path: string): Promise<void>
    {
        await this._client.delete(this.path(path));
    }
}

function storedFile(file: OneDriveFile): StoredFile
{
    return { name: file.name, modified: Date.parse(file.lastModified) };
}
