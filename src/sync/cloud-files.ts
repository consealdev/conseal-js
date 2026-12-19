// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { fromBase64 } from '../core/index.js';
import { isRecordId } from './collections.js';
import { SyncConfigError } from './errors.js';
import { ENGINE_COLLECTION_PREFIX } from './identity.js';
import type { SyncRecord } from './sync-transport.js';

/**
 * What the cloud transports share, which keep the sealed records as JSON files in the user's own storage: a value as a
 * file's bytes and back, the collection ids and record files, and a wait that a signal can cut short.
 */

const COLLECTION_ID = /^[A-Za-z0-9_-]{1,64}$/;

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

/**
 * The name a rotation's key history file takes from the commitment of the AEK it was sealed under: the hex of the
 * commitment's 32 bytes. Each rotation attempt has a file of its own, so one that doesn't take can't write over the
 * history of the one that did. Undefined when the commitment isn't the base64 of 32 bytes.
 */
export function historyFileStem(aekCommitment: string): string | undefined
{
    let bytes: Uint8Array;
    try
    {
        bytes = fromBase64(aekCommitment);
    }
    catch
    {
        return undefined;
    }
    return bytes.byteLength === 32 ? [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('') : undefined;
}

/** Whether a value is a JSON object, not an array or null. */
export function isRecord(value: unknown): value is Record<string, unknown>
{
    return typeof value === 'object' && value !== null && !Array.isArray(value);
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

/**
 * Checks the app's collection ids, which name folders: `paths` says whose, for the error. None can clash with the
 * keyring's, since an id that starts with `_` is refused.
 */
export function checkCollectionIds(ids: string[], paths: string): void
{
    const seen = new Map<string, string>();
    for (const id of ids)
    {
        if (!COLLECTION_ID.test(id)) throw new SyncConfigError(`Collection id "${id}" isn't 1 to 64 of A-Z, a-z, 0-9, _ and -.`);
        if (id.startsWith(ENGINE_COLLECTION_PREFIX))
        {
            throw new SyncConfigError(`Collection id "${id}" starts with ${ENGINE_COLLECTION_PREFIX}, which marks the engine's own collections.`);
        }
        const other = seen.get(id.toLowerCase());
        if (other !== undefined) throw new SyncConfigError(`Collection ids ${other} and ${id} differ only in case, and ${paths} paths don't tell them apart.`);
        seen.set(id.toLowerCase(), id);
    }
}

/** The record id a file's name gives, or undefined for a file that isn't a record's. */
export function recordIdOf(name: string): string | undefined
{
    const id = name.endsWith('.json') ? name.slice(0, -'.json'.length) : undefined;
    return id !== undefined && isRecordId(id) ? id : undefined;
}

/**
 * A record's file as the contract's record. A file that holds neither a sealed record nor a tombstone comes back live
 * with no ciphertext, which the engine reports as unreadable. `seq` is 0: nothing in `/sync` reads it.
 */
export function recordOf(id: string, version: string, content: unknown): SyncRecord
{
    const { ciphertext, iv, wrappedDek, deletedAt } = isRecord(content) ? content : {};
    if (typeof deletedAt === 'string') return { id, ciphertext: null, iv: null, wrappedDek: null, version, seq: 0, deletedAt };
    const sealed = typeof ciphertext === 'string' && typeof iv === 'string' && typeof wrappedDek === 'string';
    return {
        id,
        ciphertext: sealed ? ciphertext : null,
        iv: sealed ? iv : null,
        wrappedDek: sealed ? wrappedDek : null,
        version,
        seq: 0,
        deletedAt: null,
    };
}
