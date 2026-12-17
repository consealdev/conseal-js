// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { fromBase64, seal, toBase64, unseal } from '../core/index.js';
import { toArrayBuffer } from './encoding.js';
import { UnreadableRecordError } from './errors.js';
import type { LocalRecord, PendingBlob, RecordStore } from './record-store.js';
import { isPlainObject } from './values.js';

/** What the engine asks `Keyring.deriveKey` for when it seals the records it keeps on the device. */
export const RECORDS_AT_REST_PURPOSE = 'conseal-sync-records-at-rest:v1';

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder('utf-8', { fatal: true });

/** A record's value as the store holds it under `sealAtRest`: the value's JSON, sealed, with its IV. Both are base64. */
export interface SealedValue
{
    sealed: 1;
    iv: string;
    ciphertext: string;
}

/** The AAD that binds a stored value to its collection and id, so a sealed value moved to another record doesn't open. */
function storedAad(collectionId: string, recordId: string): Uint8Array
{
    return ENCODER.encode(`conseal-sync-at-rest:v1:${collectionId}:${recordId}`);
}

function isSealedValue(value: object): value is SealedValue
{
    const { sealed, iv, ciphertext } = value as Partial<SealedValue>;
    return sealed === 1 && typeof iv === 'string' && typeof ciphertext === 'string';
}

/**
 * The app's `RecordStore` with every record's value sealed in it, under a key derived from the AEK: the store holds a
 * `SealedValue` where the engine means a value, and what it holds beside it (the id, the server version, whether the
 * record is pending, its rejection and its `rev`) stays as the engine wrote it. The engine reads and writes through it, so
 * the app's store never sees a plaintext value, the local-only fields of a collection included.
 *
 * The keys are derived again for every call: they are never kept, so a locked keyring opens nothing, and a call made
 * while it is locked throws what the keyring throws. A value is sealed under the first key, the one from the circle's
 * current AEK, and opens under any of them, so a value sealed before a rotation still opens and is sealed again under
 * the new key when it is next written.
 */
export class SealedRecordStore implements RecordStore
{
    /**
     * @param _inner The app's store.
     * @param _keys The keys the values are sealed under, newest first, each derived from an AEK the keyring holds
     * unlocked: the circle's current one, then the ones before it. The first seals; any opens.
     * @param _collectionId The collection's id on the wire, from its name in the store, which binds a value to it.
     */
    constructor(
        private readonly _inner: RecordStore,
        private readonly _keys: () => Promise<readonly CryptoKey[]>,
        private readonly _collectionId: (collection: string) => string,
    ) {}

    public async get(collection: string, id: string): Promise<LocalRecord | undefined>
    {
        const stored = await this._inner.get(collection, id);
        if (stored?.value === undefined) return stored;
        return this._open(await this._keys(), collection, stored);
    }

    public async put(collection: string, id: string, record: LocalRecord | undefined, expectedRev: number | undefined): Promise<boolean>
    {
        if (record?.value === undefined) return this._inner.put(collection, id, record, expectedRev);
        return this._inner.put(collection, id, await this._seal(await this._keys(), collection, record), expectedRev);
    }

    public async pending(collection: string): Promise<LocalRecord[]>
    {
        return this._openAll(collection, await this._inner.pending(collection));
    }

    public async list(collection: string, after: string | undefined, limit: number): Promise<LocalRecord[]>
    {
        return this._openAll(collection, await this._inner.list(collection, after, limit));
    }

    public getCursor(collection: string): Promise<string | undefined>
    {
        return this._inner.getCursor(collection);
    }

    public setCursor(collection: string, cursor: string | undefined): Promise<void>
    {
        return this._inner.setCursor(collection, cursor);
    }

    public getBlob(collection: string, recordId: string, blobId: string): Promise<PendingBlob | undefined>
    {
        return this._inner.getBlob(collection, recordId, blobId);
    }

    public putBlob(collection: string, blob: PendingBlob): Promise<void>
    {
        return this._inner.putBlob(collection, blob);
    }

    public removeBlob(collection: string, recordId: string, blobId: string): Promise<void>
    {
        return this._inner.removeBlob(collection, recordId, blobId);
    }

    public pendingBlobs(collection: string): Promise<{ recordId: string; blobId: string }[]>
    {
        return this._inner.pendingBlobs(collection);
    }

    private async _openAll(collection: string, stored: LocalRecord[]): Promise<LocalRecord[]>
    {
        if (stored.every(record => record.value === undefined)) return stored;
        const keys = await this._keys();
        return Promise.all(stored.map(record => (record.value === undefined ? record : this._open(keys, collection, record))));
    }

    private async _seal(keys: readonly CryptoKey[], collection: string, record: LocalRecord): Promise<LocalRecord>
    {
        const key = keys[0];
        if (key === undefined) throw new UnreadableRecordError('No key to seal the record with on this device.');
        const aad = storedAad(this._collectionId(collection), record.id);
        const { ciphertext, iv } = await seal(key, toArrayBuffer(ENCODER.encode(JSON.stringify(record.value))), aad);
        const value: SealedValue = { sealed: 1, iv: toBase64(iv), ciphertext: toBase64(ciphertext) };
        return { ...record, value };
    }

    /** @throws UnreadableRecordError when the stored value isn't sealed, was altered, or was sealed under another key or for another record. */
    private async _open(keys: readonly CryptoKey[], collection: string, record: LocalRecord): Promise<LocalRecord>
    {
        const stored = record.value;
        if (stored === undefined) return record;
        if (!isSealedValue(stored)) throw new UnreadableRecordError(`Record ${record.id} is stored without being sealed.`);

        let value: unknown;
        let failure: unknown;
        const aad = storedAad(this._collectionId(collection), record.id);
        for (const key of keys)
        {
            try
            {
                const plaintext = await unseal(key, toArrayBuffer(fromBase64(stored.ciphertext)), fromBase64(stored.iv), aad);
                value = JSON.parse(DECODER.decode(plaintext));
                failure = undefined;
                break;
            }
            catch (error)
            {
                failure ??= error;
            }
        }
        if (value === undefined)
        {
            throw new UnreadableRecordError(`Record ${record.id} doesn't open as stored on this device.`, { cause: failure });
        }
        if (!isPlainObject(value)) throw new UnreadableRecordError(`Record ${record.id} doesn't hold a JSON object as stored on this device.`);
        return { ...record, value };
    }
}
