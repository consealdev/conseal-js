// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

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
