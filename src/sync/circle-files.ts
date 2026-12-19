// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { SyncProtocolError, SyncTransportError } from './errors.js';
import type { EncodedSealedHistory, EncodedSealedMeta, EncodedWrappedAek } from './encoding.js';
import { isRecord } from './cloud-files.js';

/**
 * The circle's files, as the cloud transports keep them in the user's own storage: what each holds, how one is read
 * back, and the refusals they share.
 */

/** A device id: a random (version 4) UUID in lowercase. */
export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** A device's file: its wrapped AEK, its name and platform sealed under the AEK, and when it joined. */
export interface DeviceFile
{
    wrappedAek: EncodedWrappedAek;
    sealedMeta?: EncodedSealedMeta | undefined;
    registeredAt?: string | undefined;
}

/** The commitment file: the circle's AEK commitment, and how many times a rotation has replaced the AEK. */
export interface CommitmentFile
{
    aekCommitment: string;
    generation: number;
}

/** A history file: the sealed earlier AEKs, and the generation of the circle they were written for. */
export interface HistoryFile
{
    generation: number;
    sealedHistory: EncodedSealedHistory;
}

export function unknownDevice(): SyncTransportError
{
    return new SyncTransportError(403, { code: 'unknown_device', message: 'The circle has no such device.' });
}

export function staleRotation(): SyncTransportError
{
    return new SyncTransportError(409, { code: 'stale_rotation', message: 'The circle was rotated since this device read it.' });
}

/** What a file read gives, or undefined for a file that doesn't parse, so one bad file leaves a listing whole. */
export async function passOver<T>(read: Promise<T | undefined>): Promise<T | undefined>
{
    try
    {
        return await read;
    }
    catch (error)
    {
        if (error instanceof SyncProtocolError) return undefined;
        throw error;
    }
}

/** The id a file's name gives, `<id>.json`, or undefined for a file that isn't the circle's. */
export function idOf(name: string, pattern: RegExp): string | undefined
{
    const id = name.endsWith('.json') ? name.slice(0, -'.json'.length) : '';
    return pattern.test(id) ? id : undefined;
}

export function commitmentOf(value: unknown): CommitmentFile | undefined
{
    if (!isRecord(value)) return undefined;
    const { aekCommitment, generation } = value;
    if (typeof aekCommitment !== 'string' || typeof generation !== 'number' || !Number.isInteger(generation) || generation < 0) return undefined;
    return { aekCommitment, generation };
}

export function historyOf(value: unknown): HistoryFile | undefined
{
    if (!isRecord(value) || !isRecord(value['sealedHistory'])) return undefined;
    const { generation } = value;
    const { ciphertext, iv } = value['sealedHistory'];
    if (typeof generation !== 'number' || !Number.isInteger(generation) || typeof ciphertext !== 'string' || typeof iv !== 'string') return undefined;
    return { generation, sealedHistory: { ciphertext, iv } };
}

export function deviceFile(wrappedAek: EncodedWrappedAek, sealedMeta: EncodedSealedMeta | undefined, registeredAt: string | undefined): DeviceFile
{
    return { wrappedAek, sealedMeta, registeredAt: registeredAt ?? new Date().toISOString() };
}

export function deviceOf(value: unknown): DeviceFile | undefined
{
    if (!isRecord(value) || !isRecord(value['wrappedAek'])) return undefined;
    const { wrappedKey, salt } = value['wrappedAek'];
    if (typeof wrappedKey !== 'string' || typeof salt !== 'string') return undefined;
    const registeredAt = typeof value['registeredAt'] === 'string' ? value['registeredAt'] : undefined;
    return { wrappedAek: { wrappedKey, salt }, sealedMeta: sealedMetaOf(value['sealedMeta']), registeredAt };
}

/** A device file's sealed name and platform, or undefined when it has none, or one that isn't shaped like one. */
export function sealedMetaOf(value: unknown): EncodedSealedMeta | undefined
{
    if (!isRecord(value)) return undefined;
    const { ciphertext, iv } = value;
    return typeof ciphertext === 'string' && typeof iv === 'string' ? { ciphertext, iv } : undefined;
}
