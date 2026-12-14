import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fetchWithin, type DropboxAnswer } from '../../../src/cloud/dropbox/time-limit.js';
import type { FetchFunction } from '../../../src/sync/fetch-client.js';
import { silentFetch } from '../../support/silent-fetch.js';

const LIST_FOLDER = 'https://api.dropboxapi.com/2/files/list_folder';

/** What a call came to so far: still waiting, its answer, or what it threw. */
interface Outcome
{
    settled: boolean;
    response?: DropboxAnswer;
    error?: unknown;
}

function watch(call: Promise<DropboxAnswer>): Outcome
{
    const outcome: Outcome = { settled: false };
    call.then(
        response => Object.assign(outcome, { settled: true, response }),
        (error: unknown) => Object.assign(outcome, { settled: true, error }),
    );
    return outcome;
}

/** A download whose metadata says it carries `size` bytes, and whose body never comes, until the request aborts. */
function stalledDownload(size: number): FetchFunction
{
    return async (_url, init) => {
        const signal = init.signal;
        const body = new ReadableStream<Uint8Array>({
            start(controller)
            {
                signal?.addEventListener('abort', () => controller.error(signal.reason), { once: true });
            },
        });
        return new Response(body, { status: 200, headers: { 'Dropbox-API-Result': JSON.stringify({ name: 'a', size }) } });
    };
}

describe('fetchWithin', () => {
    beforeEach(() => {
        vi.useFakeTimers();
    });

    afterEach(() => {
        vi.useRealTimers();
    });

    it('gives up on a call Dropbox never answers after a minute, with a TimeoutError that names the call and the limit', async () => {
        const silent = silentFetch();

        const outcome = watch(fetchWithin(silent.fetch, LIST_FOLDER, { method: 'POST' }, 'files/list_folder'));
        await vi.advanceTimersByTimeAsync(59_999);
        expect(outcome.settled).toBe(false);
        await vi.advanceTimersByTimeAsync(1);

        expect(outcome.error).toBeInstanceOf(DOMException);
        expect(outcome.error).toMatchObject({
            name: 'TimeoutError',
            message: 'Dropbox didn\'t answer files/list_folder within its time limit of 60 seconds.',
        });
    });

    it('throws its TimeoutError when the browser rejects the cancelled request with an AbortError of its own', async () => {
        const silent = silentFetch(new DOMException('The operation was aborted.', 'AbortError'));

        const outcome = watch(fetchWithin(silent.fetch, LIST_FOLDER, { method: 'POST' }, 'files/list_folder'));
        await vi.advanceTimersByTimeAsync(60_000);

        expect(outcome.error).toMatchObject({ name: 'TimeoutError' });
    });

    it('gives an upload a second more for each 10 kB it sends', async () => {
        const silent = silentFetch();

        const outcome = watch(fetchWithin(silent.fetch, LIST_FOLDER, { method: 'POST' }, 'files/upload', { sentBytes: 100_000 }));
        await vi.advanceTimersByTimeAsync(69_999);
        expect(outcome.settled).toBe(false);
        await vi.advanceTimersByTimeAsync(1);

        expect(outcome.error).toMatchObject({
            name: 'TimeoutError',
            message: 'Dropbox didn\'t answer files/upload within its time limit of 70 seconds.',
        });
    });

    it('gives a download a second more for each 10 kB its file holds, and gives up when its bytes stop coming', async () => {
        const outcome = watch(fetchWithin(stalledDownload(50_000), LIST_FOLDER, { method: 'POST' }, 'files/download'));
        await vi.advanceTimersByTimeAsync(64_999);
        expect(outcome.settled).toBe(false);
        await vi.advanceTimersByTimeAsync(1);

        expect(outcome.error).toMatchObject({
            name: 'TimeoutError',
            message: 'Dropbox didn\'t answer files/download within its time limit of 65 seconds.',
        });
    });

    it('gives a call Dropbox holds open, as a long poll, that time more', async () => {
        const silent = silentFetch();

        const outcome = watch(fetchWithin(silent.fetch, LIST_FOLDER, { method: 'POST' }, 'files/list_folder/longpoll', { heldMs: 180_000 }));
        await vi.advanceTimersByTimeAsync(239_999);
        expect(outcome.settled).toBe(false);
        await vi.advanceTimersByTimeAsync(1);

        expect(outcome.error).toMatchObject({ name: 'TimeoutError', message: expect.stringContaining('240 seconds') });
    });

    it('stops at once when the caller\'s signal aborts, and throws its reason', async () => {
        const silent = silentFetch();
        const caller = new AbortController();
        const reason = new Error('the app went to the background');

        const outcome = watch(fetchWithin(silent.fetch, LIST_FOLDER, { method: 'POST' }, 'files/list_folder/longpoll', { signal: caller.signal }));
        await silent.sent;
        caller.abort(reason);
        await vi.advanceTimersByTimeAsync(0);

        expect(outcome.error).toBe(reason);
        expect(vi.getTimerCount()).toBe(0);
    });

    it('returns an answer that comes in time, read, with its status and headers', async () => {
        const answer: FetchFunction = async () => new Response('{"error_summary":"path/not_found/"}', {
            status: 409,
            headers: { 'Content-Type': 'application/json' },
        });

        const response = await fetchWithin(answer, LIST_FOLDER, { method: 'POST' }, 'files/list_folder');

        expect(response.status).toBe(409);
        expect(response.headers.get('Content-Type')).toBe('application/json');
        expect(await response.json()).toEqual({ error_summary: 'path/not_found/' });
        // Nothing waits once the answer is in.
        expect(vi.getTimerCount()).toBe(0);
    });

    it('returns an answer with no body, as a 204', async () => {
        const answer: FetchFunction = async () => new Response(null, { status: 204 });

        const response = await fetchWithin(answer, LIST_FOLDER, { method: 'POST' }, 'files/list_folder');

        expect(response.status).toBe(204);
        expect(await response.text()).toBe('');
    });

    it('lets a network failure through as fetch threw it', async () => {
        const failure = new TypeError('Failed to fetch');
        const offline: FetchFunction = async () => {
            throw failure;
        };

        await expect(fetchWithin(offline, LIST_FOLDER, { method: 'POST' }, 'files/list_folder')).rejects.toBe(failure);
    });
});
