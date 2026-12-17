import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { FetchFunction } from '../../src/sync/fetch-client.js';
import { fetchWithin, type TimedAnswer } from '../../src/sync/time-limit.js';
import { silentFetch } from '../support/silent-fetch.js';

const URL = 'https://graph.example/v1.0/item';

/** What a call came to so far: still waiting, its answer, or what it threw. */
interface Outcome
{
    settled: boolean;
    response?: TimedAnswer;
    error?: unknown;
}

function watch(call: Promise<TimedAnswer>): Outcome
{
    const outcome: Outcome = { settled: false };
    call.then(
        response => Object.assign(outcome, { settled: true, response }),
        (error: unknown) => Object.assign(outcome, { settled: true, error }),
    );
    return outcome;
}

/** A download whose headers say it carries `length` bytes, and whose body never comes, until the request aborts. */
function stalledDownload(length: number): FetchFunction
{
    return async (_url, init) => {
        const signal = init.signal;
        const body = new ReadableStream<Uint8Array>({
            start(controller)
            {
                signal?.addEventListener('abort', () => controller.error(signal.reason), { once: true });
            },
        });
        return new Response(body, { status: 200, headers: { 'Content-Length': String(length) } });
    };
}

describe('fetchWithin, for a service that tells a download\'s size in Content-Length', () => {
    beforeEach(() => {
        vi.useFakeTimers();
    });

    afterEach(() => {
        vi.useRealTimers();
    });

    it('names the service and the call in its TimeoutError', async () => {
        const silent = silentFetch();

        const outcome = watch(fetchWithin('OneDrive', silent.fetch, URL, { method: 'GET' }, 'GET content'));
        await vi.advanceTimersByTimeAsync(60_000);

        expect(outcome.error).toMatchObject({
            name: 'TimeoutError',
            message: 'OneDrive didn\'t answer GET content within its time limit of 60 seconds.',
        });
    });

    it('gives a download a second more for each 10 kB its Content-Length says, and gives up when its bytes stop coming', async () => {
        const outcome = watch(fetchWithin('OneDrive', stalledDownload(50_000), URL, { method: 'GET' }, 'GET content'));
        await vi.advanceTimersByTimeAsync(64_999);
        expect(outcome.settled).toBe(false);
        await vi.advanceTimersByTimeAsync(1);

        expect(outcome.error).toMatchObject({
            name: 'TimeoutError',
            message: 'OneDrive didn\'t answer GET content within its time limit of 65 seconds.',
        });
    });

    it('gives a download that says no size a minute only, and a header that isn\'t a number the same', async () => {
        for (const length of [undefined, 'many'])
        {
            const fetch: FetchFunction = async (_url, init) => {
                const signal = init.signal;
                const body = new ReadableStream<Uint8Array>({
                    start(controller)
                    {
                        signal?.addEventListener('abort', () => controller.error(signal.reason), { once: true });
                    },
                });
                return new Response(body, { status: 200, headers: length === undefined ? {} : { 'Content-Length': length } });
            };

            const outcome = watch(fetchWithin('OneDrive', fetch, URL, { method: 'GET' }, 'GET content'));
            await vi.advanceTimersByTimeAsync(60_000);

            expect(outcome.error).toMatchObject({ name: 'TimeoutError', message: expect.stringContaining('60 seconds') });
        }
    });

    it('lets a service that tells the size another way give it, as Dropbox does', async () => {
        const fetch: FetchFunction = async (_url, init) => {
            const signal = init.signal;
            const body = new ReadableStream<Uint8Array>({
                start(controller)
                {
                    signal?.addEventListener('abort', () => controller.error(signal.reason), { once: true });
                },
            });
            return new Response(body, { status: 200, headers: { 'X-Size': '100000' } });
        };

        const outcome = watch(fetchWithin('Dropbox', fetch, URL, { method: 'POST' }, 'files/download', { receivedBytes: headers => Number(headers.get('X-Size')) }));
        await vi.advanceTimersByTimeAsync(69_999);
        expect(outcome.settled).toBe(false);
        await vi.advanceTimersByTimeAsync(1);

        expect(outcome.error).toMatchObject({ message: 'Dropbox didn\'t answer files/download within its time limit of 70 seconds.' });
    });

    it('returns an answer that comes in time, read, and leaves no timer waiting', async () => {
        const answer: FetchFunction = async () => new Response('{"ok":true}', { status: 200, headers: { 'Content-Length': '11' } });

        const response = await fetchWithin('OneDrive', answer, URL, { method: 'GET' }, 'GET item');

        expect(response.status).toBe(200);
        expect(await response.json()).toEqual({ ok: true });
        expect(vi.getTimerCount()).toBe(0);
    });
});
