// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { digest, fromBase64, toBase64 } from '../core/index.js';
import { toArrayBuffer } from './encoding.js';

/** What binds a proof to its purpose, apart from every key `deriveKey` gives, whose labels start `conseal-derived-key-v1:`. */
const PROOF_INFO = new TextEncoder().encode('conseal-rotation-proof:v1');

const PROOF_BITS = 256;

/**
 * What only a device that holds the circle's AEK can make, which a rotation hands the server to be taken for one: 32
 * bytes from HKDF-SHA-256 over the AEK with the label `conseal-rotation-proof:v1`, as base64. It reveals nothing of
 * the AEK, and the server can't make it from the commitment, which is a hash of the AEK. The circle keeps its
 * `rotationVerifier`, and a rotation shows the proof the verifier is the hash of.
 *
 * @param aek The circle's AEK, extractable.
 */
export async function rotationProof(aek: CryptoKey): Promise<string>
{
    const material = await crypto.subtle.importKey('raw', await crypto.subtle.exportKey('raw', aek), 'HKDF', false, ['deriveBits']);
    const bits = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: PROOF_INFO }, material, PROOF_BITS);
    return toBase64(new Uint8Array(bits));
}

/** What the circle keeps to check a rotation's proof against: SHA-256 of the proof, as base64. */
export async function rotationVerifier(proof: string): Promise<string>
{
    return toBase64(new Uint8Array(await digest(toArrayBuffer(fromBase64(proof)))));
}
