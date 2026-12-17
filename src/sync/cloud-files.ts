// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { fromBase64 } from '../core/index.js';

/**
 * What the cloud transports share, which keep the sealed records as JSON files in the user's own storage: a value as a
 * file's bytes and back, and a wait that a signal can cut short.
 */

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
