// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { CircleClient } from './circle-client.js';
import { toArrayBuffer } from './encoding.js';
import { DeviceNotRegisteredError, SyncProtocolError, SyncTransportError } from './errors.js';
import { FetchClient, field, isArray, isBoolean, isObject, isString, type FetchFunction, type FetchTransportOptions } from './fetch-client.js';
import type { BlobUrl, PushItem, PushResult, SyncConfig, SyncPage, SyncRecord, SyncTransport } from './sync-transport.js';

/** The header every request names this device in, as the sync contract asks. */
const DEVICE_HEADER = 'Conseal-Device-Id';

export interface FetchSyncTransportOptions extends FetchTransportOptions
{
    /**
     * This device's `CircleClient`, for the device's id. Every request names the device, and the server refuses one its
     * circle doesn't have, or revoked.
     */
    circle: Pick<CircleClient, 'deviceId'>;

    /**
     * The `fetch` for the storage URLs the server presigns. It must not add the app's sign-in: a presigned URL carries
     * its own, and object storage refuses a request that carries two. Defaults to the global one.
     */
    blobFetch?: FetchFunction | undefined;
}

/**
 * A `SyncTransport` over `fetch`, for the sync routes of conseal-sync-spec (`openapi.yaml`), which a backend such as
 * `ConsealDev.ConsealSync` serves. The app's `fetch` carries its sign-in, and every request names this device in
 * `Conseal-Device-Id`; a blob's bytes go to and from object storage directly, through the URLs the server presigns.
 *
 * Every method throws `SyncTransportError` for an answer that isn't a success, with the status, the body's `code` and
 * `Retry-After`, and `SyncProtocolError` for a success the contract doesn't allow. A device the server no longer takes is
 * answered `403`, with the code `device_revoked`, or `unknown_device` when the circle never had it. A network failure
 * comes through as `fetch` threw it. Before sending anything, every method throws `DeviceNotRegisteredError` when the
 * circle holds no id for this device yet.
 */
export class FetchSyncTransport implements SyncTransport
{
    private readonly _client: FetchClient;
    private readonly _circle: Pick<CircleClient, 'deviceId'>;
    private readonly _blobFetch: FetchFunction;

    constructor(options: FetchSyncTransportOptions)
    {
        this._client = new FetchClient(options);
        this._circle = options.circle;
        // Called as a plain function, as FetchClient calls the app's fetch, so `window.fetch` itself works here too.
        const blobFetch = options.blobFetch;
        this._blobFetch = blobFetch === undefined
            ? (url, init) => globalThis.fetch(url, init)
            : (url, init) => blobFetch(url, init);
    }

    public async getConfig(): Promise<SyncConfig>
    {
        const body = await this._send('GET', '');
        // The engine checks the limits it uses.
        field(body, 'collections', isArray);
        return body as SyncConfig;
    }

    public async pull(collectionId: string, cursor: string | undefined, limit: number): Promise<SyncPage>
    {
        const query = new URLSearchParams({ limit: String(limit) });
        if (cursor !== undefined) query.set('cursor', cursor);
        const body = await this._send('GET', `/${encodeURIComponent(collectionId)}?${query}`);
        return {
            items: field(body, 'items', isArray) as SyncRecord[],
            cursor: field(body, 'cursor', isString),
            hasMore: field(body, 'hasMore', isBoolean),
        };
    }

    public async push(collectionId: string, items: PushItem[]): Promise<PushResult[]>
    {
        const body = await this._send('POST', `/${encodeURIComponent(collectionId)}`, { items });
        return field(body, 'results', isArray) as PushResult[];
    }

    public async putBlob(collectionId: string, recordId: string, blobId: string, sealed: Uint8Array): Promise<void>
    {
        const target = blobUrl(await this._send('POST', blobPath(collectionId, recordId, blobId), { size: sealed.byteLength }), 'PUT');
        const response = await this._blobFetch(target.url, { method: 'PUT', headers: target.headers, body: toArrayBuffer(sealed) });
        if (!response.ok) throw storageError(response, 'upload');
    }

    public async getBlob(collectionId: string, recordId: string, blobId: string): Promise<Uint8Array | undefined>
    {
        const target = blobUrl(await this._send('GET', blobPath(collectionId, recordId, blobId)), 'GET');
        const response = await this._blobFetch(target.url, { method: 'GET', headers: target.headers });
        if (response.status === 404) return undefined;
        if (!response.ok) throw storageError(response, 'download');
        return new Uint8Array(await response.arrayBuffer());
    }

    public async deleteBlob(collectionId: string, recordId: string, blobId: string): Promise<void>
    {
        await this._send('DELETE', blobPath(collectionId, recordId, blobId));
    }

    /** Sends a request to the sync routes, naming this device. */
    private async _send(method: string, path: string, body?: unknown): Promise<unknown>
    {
        const deviceId = await this._circle.deviceId();
        if (deviceId === undefined)
        {
            throw new DeviceNotRegisteredError('This device isn\'t in the circle yet. Join or recover before syncing.');
        }
        return this._client.send(method, path, body, { [DEVICE_HEADER]: deviceId });
    }
}

function blobPath(collectionId: string, recordId: string, blobId: string): string
{
    return `/${encodeURIComponent(collectionId)}/${encodeURIComponent(recordId)}/blobs/${encodeURIComponent(blobId)}`;
}

/** A presigned URL from the server, checked, so a server that breaks the contract can't send the blob elsewhere unnoticed. */
function blobUrl(body: unknown, method: BlobUrl['method']): BlobUrl
{
    const headers = field(body, 'headers', isObject) as Record<string, unknown>;
    if (!Object.values(headers).every(isString)) throw new SyncProtocolError('The server\'s blob URL has a header that isn\'t a string.');
    if (field(body, 'method', isString) !== method) throw new SyncProtocolError(`The server's blob URL isn't for a ${method}.`);
    return {
        url: field(body, 'url', isString),
        method,
        headers: headers as Record<string, string>,
        expiresAt: field(body, 'expiresAt', isString),
    };
}

/** Object storage answers in its own format, not the contract's, so only the status is kept. */
function storageError(response: Response, transfer: 'upload' | 'download'): SyncTransportError
{
    return new SyncTransportError(response.status, { message: `The storage answered the blob ${transfer} with ${response.status}.` });
}
