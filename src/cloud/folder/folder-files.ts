// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { FileStore, StoredFile } from '../../sync/file-store.js';

/** The Web Lock the transports hold, so a tab's read never falls inside another tab's write. */
const LOCK_NAME = 'conseal-cloud-folder';

/**
 * The directory the transports work in, or a function that returns it, for an app that reads its handle first, as from
 * IndexedDB. The transports call the function for each of their calls.
 */
export type FolderSource = FileSystemDirectoryHandle | (() => Promise<FileSystemDirectoryHandle>);

/**
 * The files of a directory the app was given, by paths such as `circle/commitment.json`. A file with no bytes reads as
 * no file: nothing the transports write is empty, so it is a write that was cut short. A directory that is gone itself
 * is an error, never one with no files. Its calls take no lock of their own: the transports hold one around them
 * (`reading`, `writing`).
 */
export class FolderFiles implements FileStore
{
    private readonly _source: FolderSource;

    constructor(source: FolderSource)
    {
        this._source = source;
    }

    /** Runs `work` while no tab writes. Readers hold the lock together. */
    public reading<T>(work: () => Promise<T>): Promise<T>
    {
        return navigator.locks.request(LOCK_NAME, { mode: 'shared' }, work) as Promise<T>;
    }

    /** Runs `work` while no other tab reads or writes. `work` takes the lock no second time. */
    public writing<T>(work: () => Promise<T>): Promise<T>
    {
        return navigator.locks.request(LOCK_NAME, work) as Promise<T>;
    }

    /** A file's bytes, or undefined when there is no such file. */
    public async read(path: string): Promise<Uint8Array | undefined>
    {
        const { folders, name } = split(path);
        const directory = await this._find(folders);
        if (directory === undefined) return undefined;
        try
        {
            const file = await (await directory.getFileHandle(name)).getFile();
            return file.size === 0 ? undefined : new Uint8Array(await file.arrayBuffer());
        }
        catch (error)
        {
            return this._missing(error);
        }
    }

    /** Writes a new file, making its folders, unless a file is at the path already. */
    public async create(path: string, bytes: Uint8Array): Promise<boolean>
    {
        if (await this.stat(path) !== undefined) return false;
        await this.put(path, bytes);
        return true;
    }

    /** Writes a file, making its folders. The file changes only once all its bytes are written. */
    public async put(path: string, bytes: Uint8Array): Promise<void>
    {
        const { folders, name } = split(path);
        let directory = await this._root();
        for (const folder of folders)
        {
            directory = await directory.getDirectoryHandle(folder, { create: true });
        }
        const writable = await (await directory.getFileHandle(name, { create: true })).createWritable();
        try
        {
            await writable.write(bytes as Uint8Array<ArrayBuffer>);
            await writable.close();
        }
        catch (error)
        {
            // Drops the swap file the bytes were going into. A stream that failed may refuse, having dropped it.
            await writable.abort().catch(() => undefined);
            throw error;
        }
    }

    /** A file, or undefined when there is no such file. */
    public async stat(path: string): Promise<StoredFile | undefined>
    {
        const { folders, name } = split(path);
        const directory = await this._find(folders);
        if (directory === undefined) return undefined;
        try
        {
            const file = await (await directory.getFileHandle(name)).getFile();
            return file.size === 0 ? undefined : { name, modified: file.lastModified };
        }
        catch (error)
        {
            return this._missing(error);
        }
    }

    /** Deletes a file, or a folder with all in it. Nothing when it is gone already. */
    public async delete(path: string): Promise<void>
    {
        const { folders, name } = split(path);
        const directory = await this._find(folders);
        if (directory === undefined) return;
        try
        {
            await directory.removeEntry(name, { recursive: true });
        }
        catch (error)
        {
            await this._missing(error);
        }
    }

    /** The files in a folder, none when there is no such folder. Folders in it are left out. */
    public async list(path: string): Promise<StoredFile[]>
    {
        const files: StoredFile[] = [];
        for (const handle of await this._entries(path))
        {
            if (handle.kind !== 'file') continue;
            const file = await (handle as FileSystemFileHandle).getFile();
            if (file.size > 0) files.push({ name: file.name, modified: file.lastModified });
        }
        return files;
    }

    /** The names of the folders in a folder, none when there is no such folder. */
    public async folders(path: string): Promise<string[]>
    {
        return (await this._entries(path)).filter(handle => handle.kind === 'directory').map(handle => handle.name);
    }

    private async _entries(path: string): Promise<(FileSystemFileHandle | FileSystemDirectoryHandle)[]>
    {
        const directory = await this._find(path.split('/'));
        if (directory === undefined) return [];
        const entries: (FileSystemFileHandle | FileSystemDirectoryHandle)[] = [];
        for await (const handle of directory.values()) entries.push(handle as FileSystemFileHandle | FileSystemDirectoryHandle);
        return entries;
    }

    /** The folder at the end of `folders`, or undefined when one of them isn't there. */
    private async _find(folders: string[]): Promise<FileSystemDirectoryHandle | undefined>
    {
        let directory = await this._root();
        for (const folder of folders)
        {
            try
            {
                directory = await directory.getDirectoryHandle(folder);
            }
            catch (error)
            {
                return this._missing(error);
            }
        }
        return directory;
    }

    /** Undefined for a file or folder that isn't there. Throws what else went wrong, and when the root itself is gone. */
    private async _missing(error: unknown): Promise<undefined>
    {
        if (!(error instanceof DOMException) || error.name !== 'NotFoundError') throw error;
        // Listing a directory that is gone throws `NotFoundError`.
        await (await this._root()).keys().next();
        return undefined;
    }

    private async _root(): Promise<FileSystemDirectoryHandle>
    {
        return typeof this._source === 'function' ? this._source() : this._source;
    }
}

/** A path as its folders and its last name. */
function split(path: string): { folders: string[]; name: string }
{
    const folders = path.split('/');
    const name = folders.pop() as string;
    return { folders, name };
}
