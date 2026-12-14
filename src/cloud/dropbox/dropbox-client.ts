// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { toArrayBuffer } from '../../sync/encoding.js';
import { SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import type { FetchFunction } from '../../sync/fetch-client.js';
import { fetchWithin, type DropboxAnswer } from './time-limit.js';

const API_BASE = 'https://api.dropboxapi.com/2/';
const CONTENT_BASE = 'https://content.dropboxapi.com/2/';
const NOTIFY_BASE = 'https://notify.dropboxapi.com/2/';

/** How many times a call Dropbox rate-limits is sent again, after the wait it asks for, before the error goes out. */
const MAX_RATE_LIMIT_RETRIES = 3;
const DEFAULT_RETRY_AFTER_SECONDS = 1;

/** The random delay Dropbox adds to a long poll's timeout, at most, so the devices that poll don't all come back at once. */
const LONGPOLL_JITTER_SECONDS = 90;

/**
 * Returns an access token for the user's Dropbox. Given the token Dropbox has just refused as expired, it returns a
 * new one rather than that one again. `dropboxTokenSource` makes one over the tokens the sign-in returned.
 *
 * It throws `SyncTransportError` with status 401 when no Dropbox account is signed in on the device, or Dropbox no
 * longer accepts the sign-in, so the app handles it as it handles Dropbox refusing a token: by signing in again.
 */
export type DropboxTokenSource = (expired?: string) => Promise<string>;

/** A file in Dropbox, as its metadata names it. */
export interface DropboxFile
{
    name: string;
    /** The file's version: it changes with every write, and a write can name the one it replaces. */
    rev: string;
    /** When Dropbox received the write, by Dropbox's clock. */
    serverModified: string;
}

/** An entry of a folder listing: a file, a folder, or a file or folder deleted since the cursor. */
export type DropboxEntry =
    | ({ tag: 'file' } & DropboxFile)
    | { tag: 'folder' | 'deleted'; name: string };

/** One page of a folder listing. */
export interface DropboxListing
{
    entries: DropboxEntry[];
    cursor: string;
    hasMore: boolean;
}

/** How `files/upload` writes: as a new file, over any file, or over the version named. */
export type UploadMode = 'add' | 'overwrite' | { '.tag': 'update'; update: string };

/** What a long poll on a folder's cursor ended with. */
export interface LongpollResult
{
    changes: boolean;
    /** Seconds Dropbox asks to wait before the next poll; 0 when it asked for none. */
    backoff: number;
}

interface ApiError
{
    /** `error[".tag"]`, such as `expired_access_token`. */
    tag: string | undefined;
    /** `error_summary`, such as `path/not_found/..`. */
    summary: string | undefined;
    retryAfterSeconds: number;
}

/**
 * The calls to Dropbox both transports make: the RPC endpoints, uploads and downloads on the content host, and the
 * long poll, the one call that needs no token.
 *
 * Every answer that isn't a success comes out as `SyncTransportError` with Dropbox's status: a `409` with Dropbox's
 * `error_summary` as its `code`, any other with the error's tag. A token Dropbox refuses as expired is asked for again
 * once, and a rate limit is waited out a few times. A network failure comes through as `fetch` threw it, and a call
 * that runs out of time as a `TimeoutError` (`fetchWithin`).
 */
export class DropboxClient
{
    private readonly _accessToken: DropboxTokenSource;
    private readonly _fetch: FetchFunction;

    constructor(accessToken: DropboxTokenSource, fetch: FetchFunction | undefined)
    {
        this._accessToken = accessToken;
        // Never called as a method of this object: a browser's fetch throws when `this` is anything but the window.
        this._fetch = fetch === undefined ? (url, init) => globalThis.fetch(url, init) : (url, init) => fetch(url, init);
    }

    /** POSTs to an RPC endpoint with `args` as JSON, and returns the answer's JSON, unchecked. */
    public async rpc(endpoint: string, args: unknown): Promise<unknown>
    {
        const response = await this._authorized(token => fetchWithin(this._fetch, API_BASE + endpoint, {
            method: 'POST',
            headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
            body: JSON.stringify(args),
        }, endpoint));
        return parseJson(endpoint, await response.text());
    }

    /** Uploads `bytes` as a file's whole content, and returns the file written. */
    public async upload(path: string, mode: UploadMode, bytes: Uint8Array): Promise<DropboxFile>
    {
        // `strict_conflict` makes an update over a file deleted since its version a conflict, never a new file.
        const args = { path, mode, autorename: false, mute: true, strict_conflict: true };
        const response = await this._authorized(token => fetchWithin(this._fetch, `${CONTENT_BASE}files/upload`, {
            method: 'POST',
            headers: {
                Authorization: `Bearer ${token}`,
                'Content-Type': 'application/octet-stream',
                'Dropbox-API-Arg': asciiJson(args),
            },
            body: toArrayBuffer(bytes),
        }, 'files/upload', { sentBytes: bytes.byteLength }));
        return fileOf(parseJson('files/upload', await response.text()), 'files/upload');
    }

    /**
     * A file's content and metadata. `path` is a path, or `rev:<rev>` for the file as it was at that version.
     * Undefined when there is no such file.
     */
    public async download(path: string): Promise<{ file: DropboxFile; bytes: Uint8Array } | undefined>
    {
        let response: DropboxAnswer;
        try
        {
            response = await this._authorized(token => fetchWithin(this._fetch, `${CONTENT_BASE}files/download`, {
                method: 'POST',
                headers: { Authorization: `Bearer ${token}`, 'Dropbox-API-Arg': asciiJson({ path }) },
            }, 'files/download'));
        }
        catch (error)
        {
            if (isNotFound(error)) return undefined;
            throw error;
        }
        const result = response.headers.get('Dropbox-API-Result');
        if (result === null) throw new SyncProtocolError('Dropbox answered files/download without the file\'s metadata.');
        const file = fileOf(parseJson('files/download', result), 'files/download');
        return { file, bytes: new Uint8Array(await response.arrayBuffer()) };
    }

    /** Deletes a file, or a folder with all it holds. Deleting what isn't there succeeds. */
    public async delete(path: string): Promise<void>
    {
        try
        {
            await this.rpc('files/delete_v2', { path });
        }
        catch (error)
        {
            if (!isNotFound(error)) throw error;
        }
    }

    /** The first page of a folder's listing, not recursive. */
    public async list(path: string, limit: number): Promise<DropboxListing>
    {
        return listingOf(await this.rpc('files/list_folder', { path, recursive: false, limit }));
    }

    /** The next page of a listing: the rest of it, then what changed since. */
    public async listMore(cursor: string): Promise<DropboxListing>
    {
        return listingOf(await this.rpc('files/list_folder/continue', { cursor }));
    }

    /** Makes a folder. Making one that is there already succeeds. */
    public async createFolder(path: string): Promise<void>
    {
        try
        {
            await this.rpc('files/create_folder_v2', { path, autorename: false });
        }
        catch (error)
        {
            if (!isConflict(error)) throw error;
        }
    }

    /**
     * Waits up to `timeoutSeconds` for a change under a listing's cursor, and returns as soon as there is one. Needs no
     * token: the cursor is the authority. Dropbox may hold it up to 90 seconds past `timeoutSeconds`, and the call
     * allows that and the minute every call has to be answered, then throws a `TimeoutError`.
     */
    public async longpoll(cursor: string, timeoutSeconds: number, signal: AbortSignal | undefined): Promise<LongpollResult>
    {
        const response = await fetchWithin(this._fetch, `${NOTIFY_BASE}files/list_folder/longpoll`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ cursor, timeout: timeoutSeconds }),
        }, 'files/list_folder/longpoll', { heldMs: (timeoutSeconds + LONGPOLL_JITTER_SECONDS) * 1000, signal });
        if (!response.ok) throw transportError(response.status, await readApiError(response));

        const body = parseJson('files/list_folder/longpoll', await response.text());
        const { changes, backoff } = isRecord(body) ? body : {};
        if (typeof changes !== 'boolean') throw new SyncProtocolError('Dropbox answered files/list_folder/longpoll with no changes flag.');
        return { changes, backoff: typeof backoff === 'number' && backoff > 0 ? backoff : 0 };
    }

    /**
     * Sends a request with the current access token, and returns its successful answer. Asks for a new token once when
     * Dropbox refuses the token as expired, and waits out a rate limit a few times.
     */
    private async _authorized(send: (token: string) => Promise<DropboxAnswer>): Promise<DropboxAnswer>
    {
        let token = await this._accessToken();
        let askedAgain = false;
        let retries = 0;
        for (;;)
        {
            const response = await send(token);
            if (response.ok) return response;

            const error = await readApiError(response);
            if (response.status === 401 && error.tag === 'expired_access_token' && !askedAgain)
            {
                askedAgain = true;
                token = await this._accessToken(token);
                continue;
            }
            if (response.status === 429 && retries < MAX_RATE_LIMIT_RETRIES)
            {
                retries++;
                await delay(error.retryAfterSeconds * 1000);
                continue;
            }
            throw transportError(response.status, error);
        }
    }
}

/** Whether Dropbox turned a call down because there is nothing at the path. */
export function isNotFound(error: unknown): boolean
{
    return hasSummary(error, 'path/not_found/') || hasSummary(error, 'path_lookup/not_found/');
}

/** Whether Dropbox turned a write down because the file or folder changed, or is there already. */
export function isConflict(error: unknown): boolean
{
    return hasSummary(error, 'path/conflict/');
}

/** Whether Dropbox can't resume a listing from its cursor, and the listing has to start again. */
export function isReset(error: unknown): boolean
{
    return hasSummary(error, 'reset/');
}

/** A value as the UTF-8 bytes of its JSON, as a file holds it. */
export function jsonBytes(value: unknown): Uint8Array
{
    return new TextEncoder().encode(JSON.stringify(value));
}

/** A file's bytes as JSON, or undefined when they aren't JSON. */
export function parseJsonBytes(bytes: Uint8Array): unknown
{
    try
    {
        return JSON.parse(new TextDecoder().decode(bytes));
    }
    catch (error)
    {
        if (error instanceof SyntaxError) return undefined;
        throw error;
    }
}

/** Whether a value is a JSON object, not an array or null. */
export function isRecord(value: unknown): value is Record<string, unknown>
{
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * The folder an app gives, checked: `''` for the root of the app's space, or a path such as `/conseal`, with no slash
 * at its end.
 *
 * @throws TypeError for any other.
 */
export function checkedFolder(folder: string): string
{
    if (folder === '' || /^(\/[^/]+)+$/.test(folder)) return folder;
    throw new TypeError(`The Dropbox folder "${folder}" isn't '' or a path such as /conseal.`);
}

/** Waits `ms`, or until `signal` aborts, which throws its reason. */
export function delay(ms: number, signal?: AbortSignal): Promise<void>
{
    return new Promise((resolve, reject) => {
        if (signal?.aborted)
        {
            reject(signal.reason);
            return;
        }
        const onAbort = (): void => {
            clearTimeout(timer);
            reject(signal?.reason);
        };
        const timer = setTimeout(() => {
            signal?.removeEventListener('abort', onAbort);
            resolve();
        }, ms);
        signal?.addEventListener('abort', onAbort, { once: true });
    });
}

function hasSummary(error: unknown, prefix: string): boolean
{
    return error instanceof SyncTransportError && error.status === 409 && error.code?.startsWith(prefix) === true;
}

function transportError(status: number, error: ApiError): SyncTransportError
{
    return new SyncTransportError(status, {
        code: status === 409 ? error.summary : error.tag ?? error.summary,
        message: `Dropbox answered ${status}${error.summary ? ` (${error.summary})` : ''}.`,
        retryAfter: status === 429 ? error.retryAfterSeconds : undefined,
    });
}

/** JSON for a header: Dropbox takes it in ASCII only, with anything else written as a `\uXXXX` escape. */
function asciiJson(value: unknown): string
{
    return JSON.stringify(value).replace(/[\u007f-\uffff]/g, char => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`);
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
        if (error instanceof SyntaxError) throw new SyncProtocolError(`Dropbox answered ${endpoint} with a body that isn't JSON.`);
        throw error;
    }
}

function fileOf(value: unknown, endpoint: string): DropboxFile
{
    const { name, rev, server_modified: serverModified } = isRecord(value) ? value : {};
    if (typeof name !== 'string' || typeof rev !== 'string' || typeof serverModified !== 'string')
    {
        throw new SyncProtocolError(`Dropbox answered ${endpoint} without a file's name, rev and server_modified.`);
    }
    return { name, rev, serverModified };
}

function listingOf(body: unknown): DropboxListing
{
    const { entries, cursor, has_more: hasMore } = isRecord(body) ? body : {};
    if (!Array.isArray(entries) || typeof cursor !== 'string' || typeof hasMore !== 'boolean')
    {
        throw new SyncProtocolError('Dropbox answered a folder listing without entries, cursor and has_more.');
    }
    return { entries: entries.flatMap(entryOf), cursor, hasMore };
}

/** A listing's entry, or none when it isn't one this code reads. */
function entryOf(value: unknown): DropboxEntry[]
{
    if (!isRecord(value) || typeof value['name'] !== 'string') return [];
    const tag = value['.tag'];
    if (tag === 'file') return [{ tag, ...fileOf(value, 'files/list_folder') }];
    if (tag === 'folder' || tag === 'deleted') return [{ tag, name: value['name'] }];
    return [];
}

/** Dropbox's error body, and how long it asks to wait after a rate limit. */
async function readApiError(response: DropboxAnswer): Promise<ApiError>
{
    const header = response.headers.get('Retry-After')?.trim();
    const fallback = header !== undefined && /^\d+$/.test(header) ? Number(header) : DEFAULT_RETRY_AFTER_SECONDS;
    let body: unknown;
    try
    {
        body = JSON.parse(await response.text());
    }
    catch
    {
        return { tag: undefined, summary: undefined, retryAfterSeconds: fallback };
    }

    const error = isRecord(body) && isRecord(body['error']) ? body['error'] : {};
    const tag = typeof error['.tag'] === 'string' ? error['.tag'] : undefined;
    const summary = isRecord(body) && typeof body['error_summary'] === 'string' ? body['error_summary'] : undefined;
    // A 429's body carries `retry_after`, since the Retry-After header may not reach a browser's script.
    const retryAfter = error['retry_after'];
    return { tag, summary, retryAfterSeconds: typeof retryAfter === 'number' && retryAfter >= 0 ? retryAfter : fallback };
}
