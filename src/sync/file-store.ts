// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

/** A file of a storage, as a listing or a look at it names it. */
export interface StoredFile
{
    name: string;
    /** When the storage received the file's last write, in Unix milliseconds, by the storage's clock. */
    modified: number;
}

/**
 * The few calls on a user's storage that the file transports make (`FileSyncTransport`, `FileCircleTransport`): each
 * storage gives them over its own API. Paths are under the app's folder there, with no slash at their start, such as
 * `circle/commitment.json`, so every storage holds the same files in the same folders, and what one holds opens when it
 * is copied into another.
 */
export interface FileStore
{
    /** A file's bytes, or undefined when there is no such file. */
    read(path: string): Promise<Uint8Array | undefined>;

    /** Writes a new file, with its folders. False when a file is at the path already, which is left as it was. */
    create(path: string, bytes: Uint8Array): Promise<boolean>;

    /** Writes a file, with its folders, over any at the path. */
    put(path: string, bytes: Uint8Array): Promise<void>;

    /** A file, or undefined when there is no such file. */
    stat(path: string): Promise<StoredFile | undefined>;

    /** The files in a folder, its folders left out. None when there is no such folder. */
    list(folder: string): Promise<StoredFile[]>;

    /** Deletes a file, or a folder with all it holds. Deleting what isn't there succeeds. */
    delete(path: string): Promise<void>;
}
