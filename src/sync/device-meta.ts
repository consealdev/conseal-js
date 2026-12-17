// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { fromBase64, seal, toBase64, unseal } from '../core/index.js';
import type { DeviceMeta } from './circle-transport.js';
import { toArrayBuffer, type EncodedSealedMeta } from './encoding.js';
import { aekList } from './key-history.js';

/** The longest name and platform a device may give. The server can't read them, so the client keeps the limits. */
const MAX_NAME_LENGTH = 256;
const MAX_PLATFORM_LENGTH = 64;

/**
 * The size of every sealed name and platform, padded with spaces after the JSON, so that a sealed value's size tells
 * one name from another to nobody. The longest the limits allow fits, with every character escaped to six bytes.
 */
const PADDED_BYTES = 2048;
const SPACE = 0x20;

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder();

/** Throws `TypeError` for a name over 256 characters or a platform over 64, so nothing is sent with them. */
export function checkDeviceMeta(meta: DeviceMeta): void
{
    if (meta.name !== undefined && meta.name.length > MAX_NAME_LENGTH)
    {
        throw new TypeError(`A device's name can be at most ${MAX_NAME_LENGTH} characters.`);
    }
    if (meta.platform !== undefined && meta.platform.length > MAX_PLATFORM_LENGTH)
    {
        throw new TypeError(`A device's platform can be at most ${MAX_PLATFORM_LENGTH} characters.`);
    }
}

/**
 * Seals a device's name and platform under the AEK, padded to one size and bound to the device's id so they can't be
 * moved to another device. Returns undefined when the device gives neither, so a save keeps the ones stored.
 */
export async function sealDeviceMeta(aek: CryptoKey, deviceId: string, meta: DeviceMeta): Promise<EncodedSealedMeta | undefined>
{
    checkDeviceMeta(meta);
    if (meta.name === undefined && meta.platform === undefined) return undefined;
    const plaintext = new Uint8Array(PADDED_BYTES).fill(SPACE);
    plaintext.set(ENCODER.encode(JSON.stringify({ name: meta.name, platform: meta.platform })));
    const { ciphertext, iv } = await seal(aek, toArrayBuffer(plaintext), additionalData(deviceId));
    return { ciphertext: toBase64(ciphertext), iv: toBase64(iv) };
}

/**
 * Opens a device's sealed name and platform, under the AEK or the first of the circle's AEKs that opens it. A value
 * that doesn't open gives neither: one written without the AEK, moved from another device or altered.
 */
export async function openDeviceMeta(
    aek: CryptoKey | readonly CryptoKey[],
    deviceId: string,
    sealed: EncodedSealedMeta | undefined,
): Promise<DeviceMeta>
{
    if (sealed === undefined) return {};
    let value: unknown;
    for (const key of aekList(aek))
    {
        try
        {
            const plaintext = await unseal(key, toArrayBuffer(fromBase64(sealed.ciphertext)), fromBase64(sealed.iv), additionalData(deviceId));
            value = JSON.parse(DECODER.decode(plaintext));
            break;
        }
        catch
        {
            // Sealed under another AEK of the circle's, or not by the circle at all: try the next.
        }
    }
    if (value === undefined) return {};
    if (typeof value !== 'object' || value === null) return {};
    const { name, platform } = value as Record<string, unknown>;
    return {
        name: typeof name === 'string' ? name : undefined,
        platform: typeof platform === 'string' ? platform : undefined,
    };
}

function additionalData(deviceId: string): Uint8Array
{
    return ENCODER.encode(`conseal-device:v1:${deviceId}`);
}
