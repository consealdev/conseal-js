// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { FetchFunction } from '../../sync/fetch-client.js';
import { fetchWithin as fetchWithinService, type TimedAnswer, type TimeLimitOptions } from '../../sync/time-limit.js';

export { ANSWER_TIME_LIMIT_MS, SLOWEST_BYTES_PER_SECOND } from '../../sync/time-limit.js';
export type { TimeLimitOptions } from '../../sync/time-limit.js';

/** A Dropbox call's answer, read whole within its time limit. */
export type DropboxAnswer = TimedAnswer;

/**
 * Sends a request to Dropbox and reads its whole answer within a time limit (`fetchWithin` in `sync/time-limit`): a
 * minute, plus a second for each 10 kB it sends and each 10 kB of the file a download says it carries, in its
 * `Dropbox-API-Result` header, plus what Dropbox may hold it open. Past it the call throws a `TimeoutError` that names
 * Dropbox, `endpoint` and the limit.
 */
export function fetchWithin(fetch: FetchFunction, url: string, init: RequestInit, endpoint: string, options: TimeLimitOptions = {}): Promise<DropboxAnswer>
{
    return fetchWithinService('Dropbox', fetch, url, init, endpoint, { receivedBytes: downloadBytes, ...options });
}

/** The size of the file a download carries, from the metadata in its `Dropbox-API-Result` header; 0 for any other answer. */
function downloadBytes(headers: Headers): number
{
    const result = headers.get('Dropbox-API-Result');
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
