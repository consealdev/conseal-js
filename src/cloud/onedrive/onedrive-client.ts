// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { delay, isRecord } from '../../sync/cloud-files.js';
import { toArrayBuffer } from '../../sync/encoding.js';
import { SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import type { FetchFunction } from '../../sync/fetch-client.js';
import { fetchWithin, type TimedAnswer } from '../../sync/time-limit.js';

const GRAPH_ORIGIN = 'https://graph.microsoft.com';
const DRIVE = `${GRAPH_ORIGIN}/v1.0/me/drive`;
const APP_FOLDER = `${DRIVE}/special/approot`;

/** What a folder listing asks for of each file. */
const FILE_FIELDS = 'id,name,size,lastModifiedDateTime,eTag';

/** How many entries one listing page asks for. */
const LIST_PAGE_ITEMS = 200;

/** How many times a call Microsoft rate-limits is sent again, after the wait it asks for, before the error goes out. */
const MAX_RATE_LIMIT_RETRIES = 3;
const DEFAULT_RETRY_AFTER_SECONDS = 1;

/**
 * Returns an access token for the user's OneDrive. Given the token Microsoft has just refused as expired, it returns a
 * new one rather than that one again. `onedriveTokenSource` makes one over the tokens the sign-in returned.
 *
 * It throws `SyncTransportError` with status 401 when no Microsoft account is signed in on the device, or Microsoft no
 * longer accepts the sign-in, so the app handles it as it handles Microsoft refusing a token: by signing in again.
 */
export type OneDriveTokenSource = (expired?: string) => Promise<string>;

/** A file in OneDrive, as its metadata names it. */
export interface OneDriveFile
{
    id: string;
    name: string;
    size: number;
    /** When OneDrive received the file's last write, by OneDrive's clock. */
    lastModified: string;
}

/** An entry of a change list: a file or folder that changed, or one deleted. A deleted entry has no name. */
export interface DeltaEntry
{
    name: string | undefined;
    kind: 'file' | 'folder' | 'deleted';
}

/** One page of a change list. */
export interface DeltaPage
{
    entries: DeltaEntry[];
    /** The link to the next page, or on the last page to the changes after it. */
    cursor: string;
    hasMore: boolean;
}

interface ApiError
{
    /** `error.code`, such as `nameAlreadyExists`. */
    code: string | undefined;
    retryAfterSeconds: number;
}

/**
 * The calls to OneDrive both transports make, on the app's own folder (`/me/drive/special/approot`), by path: reads,
 * writes, deletes, folder listings and the change list. It never calls `/me/drive`, which the app folder's permission
 * doesn't allow.
 *
 * Every answer that isn't a success comes out as `SyncTransportError` with Microsoft's status and `error.code`. A token
 * Microsoft refuses is asked for again once, and a rate limit, a service that is busy, or `409 resourceModified` is
 * waited out a few times. A network failure comes through as `fetch` threw it, and a call that runs out of time as a
 * `TimeoutError` (`fetchWithin`).
 */
export class OneDriveClient
{
    private readonly _accessToken: OneDriveTokenSource;
    private readonly _fetch: FetchFunction;
    private _appFolderId: string | undefined;

    constructor(accessToken: OneDriveTokenSource, fetch: FetchFunction | undefined)
    {
        this._accessToken = accessToken;
        // Never called as a method of this object: a browser's fetch throws when `this` is anything but the window.
        this._fetch = fetch === undefined ? (url, init) => globalThis.fetch(url, init) : (url, init) => fetch(url, init);
    }

    /**
     * Writes `bytes` as a file's whole content, making the folders on the way. With `createOnly` OneDrive refuses to
     * write over a file: the call throws `409` with the code `nameAlreadyExists` (`isConflict`), and which of two
     * writes at once wins is OneDrive's to say. Without it, an existing file is replaced.
     *
     * OneDrive can answer a write with a refusal after it has made the file (`409 resourceModified`, seen on a real
     * account, then `nameAlreadyExists` on the retry). So a create-only write that was refused or sent again reads the
     * file back: one that holds these bytes is this write's own, and the call succeeds.
     */
    public async put(path: string, bytes: Uint8Array, createOnly: boolean): Promise<OneDriveFile>
    {
        const query = createOnly ? '?@microsoft.graph.conflictBehavior=fail' : '';
        let sentAgain = false;
        try
        {
            const response = await this._authorized(token => fetchWithin('OneDrive', this._fetch, `${itemUrl(path)}:/content${query}`, {
                method: 'PUT',
                headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/octet-stream' },
                body: toArrayBuffer(bytes),
            }, 'PUT content', { sentBytes: bytes.byteLength }), () => {
                sentAgain = true;
            });
            return fileOf(parseJson('PUT content', await response.text()), 'PUT content');
        }
        catch (error)
        {
            if (!createOnly || !mayHaveWritten(error, sentAgain)) throw error;
            const own = await this._ownFile(path, bytes);
            if (own === undefined) throw error;
            return own;
        }
    }

    /** A file's content. Undefined when there is no such file. */
    public async download(path: string): Promise<Uint8Array | undefined>
    {
        try
        {
            const response = await this._authorized(token => fetchWithin('OneDrive', this._fetch, `${itemUrl(path)}:/content`, {
                method: 'GET',
                headers: { Authorization: `Bearer ${token}` },
            }, 'GET content'));
            return new Uint8Array(await response.arrayBuffer());
        }
        catch (error)
        {
            if (isNotFound(error)) return undefined;
            throw error;
        }
    }

    /** A file's metadata. Undefined when there is no such file. */
    public async stat(path: string): Promise<OneDriveFile | undefined>
    {
        try
        {
            return fileOf(await this._json('GET', `${itemUrl(path)}?$select=${FILE_FIELDS}`, 'GET item'), 'GET item');
        }
        catch (error)
        {
            if (isNotFound(error)) return undefined;
            throw error;
        }
    }

    /** Deletes a file, or a folder with all it holds. Deleting what isn't there succeeds. */
    public async delete(path: string): Promise<void>
    {
        try
        {
            await this._authorized(token => fetchWithin('OneDrive', this._fetch, itemUrl(path), {
                method: 'DELETE',
                headers: { Authorization: `Bearer ${token}` },
            }, 'DELETE item'));
        }
        catch (error)
        {
            if (!isNotFound(error)) throw error;
        }
    }

    /** The files in a folder, none when the folder isn't there. Its folders are left out. */
    public async list(path: string): Promise<OneDriveFile[]>
    {
        const files: OneDriveFile[] = [];
        let url: string | undefined = `${childrenUrl(path)}?$select=${FILE_FIELDS},file&$top=${LIST_PAGE_ITEMS}`;
        try
        {
            while (url !== undefined)
            {
                const body = await this._json('GET', url, 'GET children');
                const { value, '@odata.nextLink': nextLink } = isRecord(body) ? body : {};
                if (!Array.isArray(value)) throw new SyncProtocolError('OneDrive answered a folder listing without its value.');
                for (const entry of value)
                {
                    if (isRecord(entry) && isRecord(entry['file'])) files.push(fileOf(entry, 'GET children'));
                }
                url = typeof nextLink === 'string' ? checkedGraphUrl(nextLink) : undefined;
            }
        }
        catch (error)
        {
            if (isNotFound(error)) return [];
            throw error;
        }
        return files;
    }

    /** The id of a folder, which is made, with the folders on the way, when it isn't there and `create` is set. */
    public async folderId(path: string, create: boolean): Promise<string | undefined>
    {
        const found = await this.stat(path);
        if (found !== undefined) return found.id;
        return create ? this._createFolders(path) : undefined;
    }

    /**
     * The first page of a folder's change list: everything in it and under it, as it is now. `limit` is the page size,
     * which OneDrive may exceed by the folder itself.
     */
    public async deltaFirst(folderId: string, limit: number): Promise<DeltaPage>
    {
        return this.deltaMore(`${DRIVE}/items/${folderId}/delta?$top=${limit}`);
    }

    /** The page a change list's link gives: the next page, or what changed since the last page. */
    public async deltaMore(link: string): Promise<DeltaPage>
    {
        return deltaOf(await this._json('GET', checkedGraphUrl(link), 'GET delta'));
    }

    /** A link to the changes in a folder from now on, with none of what is in it already. */
    public async deltaLatest(folderId: string): Promise<string>
    {
        return (await this.deltaMore(`${DRIVE}/items/${folderId}/delta?token=latest`)).cursor;
    }

    /** The file at `path` when it holds exactly `bytes`, which a write of them may have made before OneDrive refused it. */
    private async _ownFile(path: string, bytes: Uint8Array): Promise<OneDriveFile | undefined>
    {
        const held = await this.download(path);
        if (held === undefined || held.byteLength !== bytes.byteLength || held.some((byte, index) => byte !== bytes[index])) return undefined;
        return this.stat(path);
    }

    /**
     * Makes each folder of a path that isn't there, and returns the last one's id. A folder is made by its parent's id:
     * OneDrive answers `400` to a folder made under the app folder's name or under a path.
     */
    private async _createFolders(path: string): Promise<string>
    {
        const kept = this._appFolderId;
        try
        {
            return await this._createFoldersUnder(await this._appFolder(), path);
        }
        catch (error)
        {
            // An id kept from before the user deleted the app's own folder: OneDrive made a new one, with an id of its own.
            if (kept === undefined || !isNotFound(error)) throw error;
        }
        this._appFolderId = undefined;
        return this._createFoldersUnder(await this._appFolder(), path);
    }

    /** The app folder's id, which is read once and kept until `_createFolders` finds it stale. */
    private async _appFolder(): Promise<string>
    {
        this._appFolderId ??= idOf(await this._json('GET', `${APP_FOLDER}?$select=id`, 'GET item'), 'GET item');
        return this._appFolderId;
    }

    private async _createFoldersUnder(appFolderId: string, path: string): Promise<string>
    {
        let parentId = appFolderId;
        let parentPath = '';
        for (const name of path.split('/'))
        {
            const folderPath = parentPath === '' ? name : `${parentPath}/${name}`;
            try
            {
                parentId = idOf(await this._json('POST', `${DRIVE}/items/${parentId}/children`, 'POST children', {
                    name,
                    folder: {},
                    '@microsoft.graph.conflictBehavior': 'fail',
                }), 'POST children');
            }
            catch (error)
            {
                if (!isConflict(error)) throw error;
                // Another device made it at the same moment, or it is there already.
                const there = await this.stat(folderPath);
                if (there === undefined) throw error;
                parentId = there.id;
            }
            parentPath = folderPath;
        }
        return parentId;
    }

    /** A call with a JSON body, or none, and the answer's JSON, unchecked. */
    private async _json(method: string, url: string, endpoint: string, body?: unknown): Promise<unknown>
    {
        const response = await this._authorized(token => fetchWithin('OneDrive', this._fetch, url, {
            method,
            headers: body === undefined
                ? { Authorization: `Bearer ${token}` }
                : { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
            ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        }, endpoint));
        return parseJson(endpoint, await response.text());
    }

    /**
     * Sends a request with the current access token, and returns its successful answer. Asks for a new token once when
     * Microsoft refuses the token, and waits out a rate limit, or a service that is busy, a few times, calling `onRetry`
     * before each.
     */
    private async _authorized(send: (token: string) => Promise<TimedAnswer>, onRetry?: () => void): Promise<TimedAnswer>
    {
        let token = await this._accessToken();
        let askedAgain = false;
        let retries = 0;
        for (;;)
        {
            const response = await send(token);
            if (response.ok) return response;

            const error = await readApiError(response);
            if (response.status === 401 && !askedAgain)
            {
                askedAgain = true;
                token = await this._accessToken(token);
                continue;
            }
            if (isBusy(response.status, error) && retries < MAX_RATE_LIMIT_RETRIES)
            {
                retries++;
                onRetry?.();
                await delay(error.retryAfterSeconds * 1000);
                continue;
            }
            throw transportError(response.status, error);
        }
    }
}

/**
 * Whether a create-only write that failed with `error` may have made its file anyway: OneDrive answered `409
 * resourceModified` or `503` after making it, or answered a retry that the file is there, which an earlier attempt made.
 */
function mayHaveWritten(error: unknown, sentAgain: boolean): boolean
{
    if (!(error instanceof SyncTransportError)) return false;
    if (isConflict(error)) return sentAgain;
    return error.status === 503 || (error.status === 409 && error.code === 'resourceModified');
}

/**
 * Whether OneDrive turned a call down for a moment: a rate limit, a service that is busy, or `409 resourceModified`,
 * which it answers a write into a folder another write was changing just before. No call here is conditional on a
 * file's version, so that answer never means the content conflicts, only that the call may be sent again.
 */
function isBusy(status: number, error: ApiError): boolean
{
    return status === 429 || status === 503 || (status === 409 && error.code === 'resourceModified');
}

/** Whether OneDrive turned a call down because there is nothing at the path. */
export function isNotFound(error: unknown): boolean
{
    return error instanceof SyncTransportError && error.status === 404;
}

/** Whether OneDrive turned a create-only write, or a folder, down because the name is there already. */
export function isConflict(error: unknown): boolean
{
    return error instanceof SyncTransportError && error.status === 409 && error.code === 'nameAlreadyExists';
}

/**
 * The folder an app gives, checked: `''` for the root of the app's folder, or a path such as `/conseal`, with no slash
 * at its end. Returns it as the path the client takes, with no slash at its start.
 *
 * @throws TypeError for any other.
 */
export function checkedFolder(folder: string): string
{
    if (folder === '') return '';
    if (/^(\/[^/]+)+$/.test(folder)) return folder.slice(1);
    throw new TypeError(`The OneDrive folder "${folder}" isn't '' or a path such as /conseal.`);
}

/**
 * A link out of a change list or a listing, checked before the access token goes to it: it has to be on Graph's host
 * and under the user's drive, so a cursor an app kept, and someone changed, can't send the token anywhere else.
 *
 * @throws SyncTransportError with the contract's `invalid_cursor` for any other.
 */
export function checkedGraphUrl(link: string): string
{
    let url: URL | undefined;
    try
    {
        url = new URL(link);
    }
    catch (error)
    {
        if (!(error instanceof TypeError)) throw error;
    }
    if (url === undefined || url.origin !== GRAPH_ORIGIN || !url.pathname.startsWith('/v1.0/me/drive/') || url.username !== '' || url.password !== '')
    {
        throw new SyncTransportError(400, { code: 'invalid_cursor', message: 'The link isn\'t one OneDrive gave.' });
    }
    return url.href;
}

/** The address of a file or folder by its path in the app's folder, as a path with no slash at its start. */
function itemUrl(path: string): string
{
    return `${APP_FOLDER}:/${path.split('/').map(encodeURIComponent).join('/')}`;
}

/** The address of a folder's children: the app's folder itself for the path `''`. */
function childrenUrl(path: string): string
{
    return path === '' ? `${APP_FOLDER}/children` : `${itemUrl(path)}:/children`;
}

function transportError(status: number, error: ApiError): SyncTransportError
{
    return new SyncTransportError(status, {
        code: error.code,
        message: `OneDrive answered ${status}${error.code ? ` (${error.code})` : ''}.`,
        retryAfter: status === 429 || status === 503 ? error.retryAfterSeconds : undefined,
    });
}

function parseJson(endpoint: string, text: string): unknown
{
    if (text === '') return undefined;
    try
    {
        return JSON.parse(text);
    }
    catch (error)
    {
        if (error instanceof SyntaxError) throw new SyncProtocolError(`OneDrive answered ${endpoint} with a body that isn't JSON.`);
        throw error;
    }
}

/** The id an answer gives for an item. */
function idOf(value: unknown, endpoint: string): string
{
    const id = isRecord(value) ? value['id'] : undefined;
    if (typeof id !== 'string' || id === '') throw new SyncProtocolError(`OneDrive answered ${endpoint} without an id.`);
    return id;
}

function fileOf(value: unknown, endpoint: string): OneDriveFile
{
    const { id, name, size, lastModifiedDateTime: lastModified } = isRecord(value) ? value : {};
    if (typeof id !== 'string' || typeof name !== 'string' || typeof size !== 'number' || typeof lastModified !== 'string')
    {
        throw new SyncProtocolError(`OneDrive answered ${endpoint} without an item's id, name, size and lastModifiedDateTime.`);
    }
    return { id, name, size, lastModified };
}

function deltaOf(body: unknown): DeltaPage
{
    const { value, '@odata.nextLink': nextLink, '@odata.deltaLink': deltaLink } = isRecord(body) ? body : {};
    if (!Array.isArray(value)) throw new SyncProtocolError('OneDrive answered a change list without its value.');
    const entries = value.flatMap((entry): DeltaEntry[] => {
        if (!isRecord(entry)) return [];
        const name = typeof entry['name'] === 'string' ? entry['name'] : undefined;
        if (isRecord(entry['deleted'])) return [{ name, kind: 'deleted' }];
        return [{ name, kind: isRecord(entry['folder']) ? 'folder' : 'file' }];
    });
    if (typeof nextLink === 'string') return { entries, cursor: nextLink, hasMore: true };
    if (typeof deltaLink === 'string') return { entries, cursor: deltaLink, hasMore: false };
    throw new SyncProtocolError('OneDrive answered a change list with neither a next page nor a delta link.');
}

/** Microsoft's error body, and how long it asks to wait after a rate limit. */
async function readApiError(response: TimedAnswer): Promise<ApiError>
{
    const header = response.headers.get('Retry-After')?.trim();
    const retryAfterSeconds = header !== undefined && /^\d+$/.test(header) ? Number(header) : DEFAULT_RETRY_AFTER_SECONDS;
    let body: unknown;
    try
    {
        body = JSON.parse(await response.text());
    }
    catch
    {
        return { code: undefined, retryAfterSeconds };
    }
    const error = isRecord(body) && isRecord(body['error']) ? body['error'] : {};
    return { code: typeof error['code'] === 'string' ? error['code'] : undefined, retryAfterSeconds };
}
