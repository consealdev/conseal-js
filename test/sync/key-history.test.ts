import { fromBase64, generateAesKey, importAesKey, seal, toBase64 } from '../../src/core/index.js';
import { describe, expect, it } from 'vitest';
import { toArrayBuffer } from '../../src/sync/encoding.js';
import { KeyHistoryError } from '../../src/sync/errors.js';
import { openHistory, sealHistory, type HistoryEntry } from '../../src/sync/key-history.js';

function entries(count: number): HistoryEntry[]
{
    // Newest first: the generation just before the current one, down to 0.
    return Array.from({ length: count }, (_, index) => ({
        generation: count - 1 - index,
        aek: crypto.getRandomValues(new Uint8Array(32)),
    }));
}

/** A history sealed by hand to the contract, so the shape checks can be shown a shape that `sealHistory` never makes. */
async function sealedBy(aek: CryptoKey, value: unknown, aad = 'conseal-history:v1')
{
    const sealed = await seal(aek, toArrayBuffer(new TextEncoder().encode(JSON.stringify(value))), new TextEncoder().encode(aad));
    return { ciphertext: toBase64(sealed.ciphertext), iv: toBase64(sealed.iv) };
}

describe('key history', () => {
    it('opens what it seals, newest generation first', async () => {
        const aek = await generateAesKey(false);
        const earlier = entries(3);

        const opened = await openHistory(aek, await sealHistory(aek, earlier));

        expect(opened.map(entry => entry.generation)).toEqual([2, 1, 0]);
        expect(opened.map(entry => toBase64(entry.aek))).toEqual(earlier.map(entry => toBase64(entry.aek)));
    });

    it('is the contract\'s JSON under AES-GCM with conseal-history:v1 as additional data', async () => {
        const aek = await generateAesKey(false);
        const [only] = entries(1);
        if (!only) throw new Error('No entry.');

        const sealed = await sealHistory(aek, [only]);
        const plaintext = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: toArrayBuffer(fromBase64(sealed.iv)), additionalData: new TextEncoder().encode('conseal-history:v1') },
            aek,
            toArrayBuffer(fromBase64(sealed.ciphertext)),
        );

        expect(JSON.parse(new TextDecoder().decode(plaintext))).toEqual({ keys: [{ generation: 0, aek: toBase64(only.aek) }] });
    });

    it('seals with a fresh IV each time', async () => {
        const aek = await generateAesKey(false);
        const earlier = entries(1);

        expect((await sealHistory(aek, earlier)).iv).not.toBe((await sealHistory(aek, earlier)).iv);
    });

    it('doesn\'t open under another key: a revoked device, which holds the earlier AEKs only, reads nothing', async () => {
        const current = await generateAesKey(false);
        const earlier = entries(2);
        const sealed = await sealHistory(current, earlier);
        const old = await importAesKey(earlier[0]!.aek, false);

        await expect(openHistory(old, sealed)).rejects.toBeInstanceOf(KeyHistoryError);
    });

    it('doesn\'t open as anything but a history: another purpose\'s additional data is refused', async () => {
        const aek = await generateAesKey(false);
        const sealed = await sealedBy(aek, { keys: [] }, 'conseal-something-else:v1');

        await expect(openHistory(aek, sealed)).rejects.toBeInstanceOf(KeyHistoryError);
    });

    it('refuses a history that isn\'t every generation down to 0 with no gap', async () => {
        const aek = await generateAesKey(false);
        const key = toBase64(crypto.getRandomValues(new Uint8Array(32)));

        for (const keys of [
            [{ generation: 0, aek: key }, { generation: 1, aek: key }], // oldest first
            [{ generation: 2, aek: key }, { generation: 0, aek: key }], // a gap
            [{ generation: 1, aek: key }], // doesn't reach 0
        ])
        {
            await expect(openHistory(aek, await sealedBy(aek, { keys }))).rejects.toBeInstanceOf(KeyHistoryError);
        }
    });

    it('refuses a key that isn\'t 32 bytes, and a value that isn\'t the contract\'s shape', async () => {
        const aek = await generateAesKey(false);

        for (const value of [
            { keys: [{ generation: 0, aek: toBase64(new Uint8Array(16)) }] },
            { keys: [{ generation: 0 }] },
            { keys: [{ generation: '0', aek: toBase64(new Uint8Array(32)) }] },
            { keys: 'none' },
            [],
            null,
        ])
        {
            await expect(openHistory(aek, await sealedBy(aek, value))).rejects.toBeInstanceOf(KeyHistoryError);
        }
    });

    it('refuses to seal entries that aren\'t every generation down to 0', async () => {
        const aek = await generateAesKey(false);
        const [first] = entries(2);
        if (!first) throw new Error('No entry.');

        await expect(sealHistory(aek, [first])).rejects.toBeInstanceOf(KeyHistoryError);
    });

    it('seals and opens an empty history', async () => {
        const aek = await generateAesKey(false);

        expect(await openHistory(aek, await sealHistory(aek, []))).toEqual([]);
    });
});
