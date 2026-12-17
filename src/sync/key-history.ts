// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { fromBase64, seal, toBase64, unseal } from '../core/index.js';
import { toArrayBuffer, type EncodedSealedHistory } from './encoding.js';
import { KeyHistoryError } from './errors.js';
import { isPlainObject } from './values.js';

/** What binds a sealed history to its purpose: it opens only as the circle's key history. */
const HISTORY_AAD = new TextEncoder().encode('conseal-history:v1');

const AEK_BYTES = 32;
const ENCODER = new TextEncoder();
const DECODER = new TextDecoder('utf-8', { fatal: true });

/** The AEKs to open something with, newest first: a single key, or the circle's current AEK and the ones before it. */
export function aekList(aek: CryptoKey | readonly CryptoKey[]): readonly CryptoKey[]
{
    return 'type' in aek ? [aek] : aek;
}

/** One of the circle's earlier AEKs: the generation it was current for, and its raw bytes. */
export interface HistoryEntry
{
    generation: number;
    aek: Uint8Array;
}

/**
 * Seals the AEKs the circle held before its current one under the current one, as the contract's `SealedHistory`:
 * AES-256-GCM, a fresh IV, `conseal-history:v1` as additional data, and the JSON `{ keys: [{ generation, aek }] }`,
 * newest first, each `aek` as base64 of its 32 bytes. Only a device that holds the current AEK opens it, so the server
 * and a revoked device, which holds the earlier ones only, can't.
 *
 * @param entries Every earlier generation, newest first, counting down to 0 with no gap.
 */
export async function sealHistory(aek: CryptoKey, entries: readonly HistoryEntry[]): Promise<EncodedSealedHistory>
{
    checkContiguous(entries);
    const keys = entries.map(entry => ({ generation: entry.generation, aek: toBase64(entry.aek) }));
    const { ciphertext, iv } = await seal(aek, toArrayBuffer(ENCODER.encode(JSON.stringify({ keys }))), HISTORY_AAD);
    return { ciphertext: toBase64(ciphertext), iv: toBase64(iv) };
}

/**
 * Opens a sealed history with the circle's current AEK.
 *
 * @throws KeyHistoryError when it doesn't open under this AEK, isn't the shape the contract gives, or its generations
 * aren't a run from the newest earlier one down to 0.
 */
export async function openHistory(aek: CryptoKey, sealed: EncodedSealedHistory): Promise<HistoryEntry[]>
{
    let value: unknown;
    try
    {
        const plaintext = await unseal(aek, toArrayBuffer(fromBase64(sealed.ciphertext)), fromBase64(sealed.iv), HISTORY_AAD);
        value = JSON.parse(DECODER.decode(plaintext));
    }
    catch
    {
        throw new KeyHistoryError('The circle\'s key history doesn\'t open under its AEK.');
    }

    const keys = isPlainObject(value) ? (value as Record<string, unknown>)['keys'] : undefined;
    if (!Array.isArray(keys)) throw new KeyHistoryError('The circle\'s key history holds no list of keys.');
    const entries = keys.map((key: unknown): HistoryEntry => {
        const fields = isPlainObject(key) ? key as Record<string, unknown> : {};
        const { generation, aek: raw } = fields;
        if (typeof generation !== 'number' || typeof raw !== 'string')
        {
            throw new KeyHistoryError('An entry of the circle\'s key history has no generation or key.');
        }
        return { generation, aek: fromBase64(raw) };
    });
    checkContiguous(entries);
    return entries;
}

function checkContiguous(entries: readonly HistoryEntry[]): void
{
    for (const [index, entry] of entries.entries())
    {
        if (entry.generation !== entries.length - 1 - index || entry.aek.byteLength !== AEK_BYTES)
        {
            throw new KeyHistoryError('The circle\'s key history isn\'t every earlier generation, newest first, with a 32-byte key each.');
        }
    }
}
