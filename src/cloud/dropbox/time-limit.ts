// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { FetchFunction } from '../../sync/fetch-client.js';

/** How long Dropbox has to answer a call, before the time the bytes it moves add. */
export const ANSWER_TIME_LIMIT_MS = 60_000;

/** The slowest transfer a call allows for: each 10 kB it moves adds a second to its time limit. */
export const SLOWEST_BYTES_PER_SECOND = 10_000;

/** What a call's time limit counts beyond Dropbox's minute to answer, and the caller's own way to stop it. */
export interface TimeLimitOptions
{
    /** The bytes the request sends, an upload's body: each 10 kB adds a second. */
    sentBytes?: number | undefined;
    /** How long Dropbox may hold the request open before it answers, as it holds a long poll. */
    heldMs?: number | undefined;
    /** Cancels the request when it aborts, and the call throws its reason. */
    signal?: AbortSignal | undefined;
}

/**
 * A call's answer, read whole within its time limit: its status and headers, and its body, which reads as text, JSON or
 * bytes without a wait. The bytes are the ones read, not a copy, so a download of a large file holds them once.
 */
export class DropboxAnswer
{
    public readonly status: number;
    public readonly headers: Headers;
    private readonly _body: ArrayBuffer;

    constructor(status: number, headers: Headers, body: ArrayBuffer)
    {
        this.status = status;
        this.headers = headers;
        this._body = body;
    }

    /** Whether the status is a success, 200 to 299. */
    public get ok(): boolean
    {
        return this.status >= 200 && this.status < 300;
    }

    /** The body's bytes: the buffer read, not a copy. */
    public async arrayBuffer(): Promise<ArrayBuffer>
    {
        return this._body;
    }

    public async text(): Promise<string>
    {
        return new TextDecoder().decode(this._body);
    }

    public async json(): Promise<unknown>
    {
        return JSON.parse(await this.text());
    }
}

/**
 * Sends a request and reads its whole answer within a time limit: `ANSWER_TIME_LIMIT_MS`, plus a second for each 10 kB
 * it sends and each 10 kB of the file a download says it carries, plus what Dropbox may hold it open (`heldMs`). Past
 * the limit the request is cancelled, and the call throws a `TimeoutError` `DOMException` that names `endpoint` and
 * the limit, so it never waits on a connection that died. A fetch has no time limit of its own.
 *
 * The answer comes back read (`DropboxAnswer`), so its body can be taken as text, JSON or bytes without a wait.
 */
export async function fetchWithin(fetch: FetchFunction, url: string, init: RequestInit, endpoint: string, options: TimeLimitOptions = {}): Promise<DropboxAnswer>
{
    const { signal } = options;
    signal?.throwIfAborted();

    const controller = new AbortController();
    const stop = () => controller.abort(signal?.reason);
    signal?.addEventListener('abort', stop, { once: true });
    const started = Date.now();
    let limitMs = ANSWER_TIME_LIMIT_MS + (options.heldMs ?? 0) + transferMs(options.sentBytes ?? 0);
    let timedOut: DOMException | undefined;
    const expire = () => {
        timedOut = new DOMException(`Dropbox didn't answer ${endpoint} within its time limit of ${Math.ceil(limitMs / 1000)} seconds.`, 'TimeoutError');
        controller.abort(timedOut);
    };
    let timer = setTimeout(expire, limitMs);
    try
    {
        const response = await fetch(url, { ...init, signal: controller.signal });
        const receivedBytes = downloadBytes(response);
        if (receivedBytes > 0)
        {
            clearTimeout(timer);
            limitMs += transferMs(receivedBytes);
            timer = setTimeout(expire, started + limitMs - Date.now());
        }
        return new DropboxAnswer(response.status, response.headers, await response.arrayBuffer());
    }
    catch (error)
    {
        // A browser may reject with an `AbortError` of its own rather than the reason the request was cancelled with.
        if (timedOut) throw timedOut;
        if (signal?.aborted) throw signal.reason;
        throw error;
    }
    finally
    {
        clearTimeout(timer);
        signal?.removeEventListener('abort', stop);
    }
}

function transferMs(bytes: number): number
{
    return Math.ceil(bytes / SLOWEST_BYTES_PER_SECOND) * 1000;
}

/** The size of the file a download carries, from the metadata in its `Dropbox-API-Result` header; 0 for any other answer. */
function downloadBytes(response: Response): number
{
    const result = response.headers.get('Dropbox-API-Result');
    if (result === null) return 0;
    try
    {
        const size: unknown = (JSON.parse(result) as { size?: unknown } | null)?.size;
        return typeof size === 'number' && Number.isSafeInteger(size) && size > 0 ? size : 0;
    }
    catch
    {
        // The caller reads the metadata again, and reports it when it isn't JSON.
        return 0;
    }
}
