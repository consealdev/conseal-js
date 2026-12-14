import { fromBase64, generateAesKey, unseal } from '../../src/core/index.js';
import { describe, expect, it } from 'vitest';
import { openDeviceMeta, sealDeviceMeta } from '../../src/sync/device-meta.js';
import { toArrayBuffer, type EncodedSealedMeta } from '../../src/sync/encoding.js';

const DEVICE_ID = '7d0b2f9e-4c1a-4b8e-9f3d-2a6c5e1b8d40';

async function sealed(aek: CryptoKey, name: string, platform: string): Promise<EncodedSealedMeta>
{
    const value = await sealDeviceMeta(aek, DEVICE_ID, { name, platform });
    if (value === undefined) throw new Error('Nothing was sealed.');
    return value;
}

describe('sealDeviceMeta', () => {
    it('seals every name and platform to one size, so the size tells one device from another to nobody', async () => {
        const aek = await generateAesKey();
        const longest = { name: '\u0001'.repeat(256), platform: '\u0001'.repeat(64) };

        const sizes = await Promise.all([
            sealed(aek, 'Mac', 'macOS'),
            sealed(aek, 'iPhone', 'iOS'),
            sealed(aek, 'Windows PC', 'Windows'),
            sealed(aek, longest.name, longest.platform),
        ].map(async value => fromBase64((await value).ciphertext).byteLength));

        expect(new Set(sizes)).toEqual(new Set([2048 + 16]));
        expect(await openDeviceMeta(aek, DEVICE_ID, await sealed(aek, longest.name, longest.platform))).toEqual(longest);
    });

    it('pads the JSON with spaces, which any JSON reader skips', async () => {
        const aek = await generateAesKey();
        const value = await sealed(aek, 'Mac', 'macOS');

        const plaintext = new TextDecoder().decode(await unseal(
            aek,
            toArrayBuffer(fromBase64(value.ciphertext)),
            fromBase64(value.iv),
            new TextEncoder().encode(`conseal-device:v1:${DEVICE_ID}`),
        ));

        expect(plaintext).toMatch(/^\{"name":"Mac","platform":"macOS"\} +$/);
        expect(JSON.parse(plaintext)).toEqual({ name: 'Mac', platform: 'macOS' });
        expect(await openDeviceMeta(aek, DEVICE_ID, value)).toEqual({ name: 'Mac', platform: 'macOS' });
    });
});
