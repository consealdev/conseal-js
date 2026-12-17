import { digest, fromBase64, generateAesKey, toBase64 } from '../../src/core/index.js';
import { describe, expect, it } from 'vitest';
import { rotationProof, rotationVerifier } from '../../src/sync/rotation-proof.js';

describe('rotationProof', () => {
    it('is 32 bytes that the same AEK always gives, and another AEK never does', async () => {
        const aek = await generateAesKey(true);
        const other = await generateAesKey(true);

        const proof = await rotationProof(aek);

        expect(fromBase64(proof)).toHaveLength(32);
        expect(await rotationProof(aek)).toBe(proof);
        expect(await rotationProof(other)).not.toBe(proof);
    });

    it('is not the AEK, its commitment or the verifier, so a server holding the commitment can\'t make it', async () => {
        const aek = await generateAesKey(true);
        const raw = new Uint8Array(await crypto.subtle.exportKey('raw', aek));

        const proof = await rotationProof(aek);

        expect(proof).not.toBe(toBase64(raw));
        expect(proof).not.toBe(toBase64(new Uint8Array(await digest(raw))));
        expect(proof).not.toBe(await rotationVerifier(proof));
    });
});

describe('rotationVerifier', () => {
    it('is SHA-256 of the proof, as base64', async () => {
        const proof = await rotationProof(await generateAesKey(true));

        expect(await rotationVerifier(proof)).toBe(toBase64(new Uint8Array(await digest(fromBase64(proof)))));
    });
});
