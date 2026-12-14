import type { FetchFunction } from '../../src/sync/fetch-client.js';

export interface SilentFetch
{
    fetch: FetchFunction;
    /** The URL of every request so far, in order. */
    urls: string[];
    /** Settles once the first request is sent. */
    sent: Promise<void>;
}

/**
 * A `fetch` that never answers, as over a connection that died. It gives up only when the request's signal aborts, with
 * the signal's reason, as a browser's fetch does, or with `abortError` when given, as an older browser's may.
 */
export function silentFetch(abortError?: unknown): SilentFetch
{
    const urls: string[] = [];
    let markSent: () => void = () => {};
    const sent = new Promise<void>(resolve => {
        markSent = resolve;
    });
    const fetch: FetchFunction = (url, init) => new Promise<Response>((_resolve, reject) => {
        urls.push(url);
        markSent();
        const signal = init.signal;
        signal?.addEventListener('abort', () => reject(abortError ?? signal.reason), { once: true });
    });
    return { fetch, urls, sent };
}
