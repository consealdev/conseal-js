import { describe, it, expect } from 'vitest';
import { generateAesKey } from '../../src/core/aes.js';
import { fromBase64Url, toBase64Url } from '../../src/core/base64.js';
import { digest } from '../../src/core/digest.js';
import { exportPublicKeyAsJwk, importPublicKeyFromJwk } from '../../src/core/jwk.js';
import {
    createPairingOffer,
    encodePairingOffer,
    decodePairingOffer,
    acceptPairingOffer,
    completePairing,
    confirmPairing,
    openPairingAcceptance,
    sealPairingItem,
    openPairingItem,
    hashPairingToken,
    type PairingAcceptance,
    type PairingOffer,
    type PairingSession,
} from '../../src/core/pairing.js';
import * as conseal from '../../src/core/index.js';

// ---------- helpers ----------

const CODE = /^[0-9]{6}$/;

/**
 * Whether this engine refuses a P-256 point that is off the curve when it imports it. Chromium, Firefox, Safari and
 * Node do. WebKit's Linux build, which CI runs, doesn't, and its user agent names macOS, so ask the engine itself.
 */
async function importChecksPoints(): Promise<boolean>
{
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
    const point = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
    point[20] = point[20]! ^ 0x01;
    try
    {
        await crypto.subtle.importKey('raw', point, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
        return false;
    }
    catch
    {
        return true;
    }
}

function text(value: string): ArrayBuffer
{
    return new TextEncoder().encode(value).buffer as ArrayBuffer;
}

async function openText(session: PairingSession, itemId: string, sealed: ArrayBuffer): Promise<string>
{
    return new TextDecoder().decode(await openPairingItem(session, itemId, sealed));
}

function flipByte(buffer: ArrayBuffer, index: number): ArrayBuffer
{
    const bytes = new Uint8Array(buffer.slice(0));
    bytes[index] = bytes[index]! ^ 0xff;
    return bytes.buffer;
}

function randomBytes(length: number): Uint8Array
{
    return crypto.getRandomValues(new Uint8Array(length));
}

/** A full pairing: the offer through the QR code's text, the answer, the outside device's session and proof, and the confirmed session. */
async function pair(): Promise<{
    offer: PairingOffer;
    circleAEK: CryptoKey;
    acceptance: PairingAcceptance;
    sealedAcceptance: ArrayBuffer;
    proof: ArrayBuffer;
    offerer: PairingSession;
    accepter: PairingSession;
}>
{
    const circleAEK = await generateAesKey();
    const { offer, pending } = await createPairingOffer();
    const scanned = await decodePairingOffer(await encodePairingOffer(offer));
    const { publicKey, acceptance, sealedAcceptance } = await acceptPairingOffer(scanned, circleAEK);
    const { session: offerer, proof } = await completePairing(pending, publicKey);
    const accepter = await confirmPairing(acceptance, proof);
    return { offer, circleAEK, acceptance, sealedAcceptance, proof, offerer, accepter };
}

/**
 * A session as someone who runs the derivation themselves would make it, as the module documents it: HKDF-SHA-256 over
 * the ECDH secret, salted with what they take for the offer's secret, with the labels and the context of pairing.ts.
 */
async function deriveAsDocumented(
    privateKey: CryptoKey,
    offer: PairingOffer,
    accepterPublicKey: JsonWebKey,
    salt: Uint8Array
): Promise<PairingSession>
{
    const point = async (jwk: JsonWebKey): Promise<Uint8Array> =>
        new Uint8Array(await crypto.subtle.exportKey('raw', await importPublicKeyFromJwk(jwk, 'ECDH')));
    const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: await importPublicKeyFromJwk(offer.publicKey, 'ECDH') }, privateKey, 256);
    const material = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
    const context = [...fromBase64Url(offer.requestId), ...await point(offer.publicKey), ...await point(accepterPublicKey)];
    const key = (label: string): Promise<CryptoKey> => crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: new Uint8Array([...new TextEncoder().encode(label), ...context]) },
        material,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
    return {
        requestId: offer.requestId,
        role: 'accepter',
        code: '',
        sendKey: await key('conseal-pairing:v1:key:accepter'),
        receiveKey: await key('conseal-pairing:v1:key:offerer'),
    };
}

/** A key pair of the relay's own, put in place of the accepting device's. */
async function relayKeyPair(): Promise<{ privateKey: CryptoKey; publicKey: JsonWebKey }>
{
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    return { privateKey: pair.privateKey, publicKey: await exportPublicKeyAsJwk(pair.publicKey) };
}

// ---------- the offer ----------

describe('createPairingOffer', () => {
    it('makes a request id, a secret and a token hash of their fixed lengths', async () => {
        const { offer, token } = await createPairingOffer();
        expect(fromBase64Url(offer.requestId).byteLength).toBe(16);
        expect(fromBase64Url(offer.secret).byteLength).toBe(32);
        expect(fromBase64Url(offer.tokenHash).byteLength).toBe(32);
        expect(fromBase64Url(token).byteLength).toBe(32);
    });

    it('carries the hash of the token, never the token', async () => {
        const { offer, token } = await createPairingOffer();
        expect(offer.tokenHash).toBe(toBase64Url(await digest(fromBase64Url(token))));
        expect(await hashPairingToken(token)).toBe(offer.tokenHash);
        expect(JSON.stringify(offer)).not.toContain(token);
    });

    it('keeps a private key that is not extractable', async () => {
        const { pending } = await createPairingOffer();
        expect(pending.privateKey.extractable).toBe(false);
        expect(pending.privateKey.algorithm.name).toBe('ECDH');
    });

    it('makes a new request id, secret and key for every offer', async () => {
        const first = (await createPairingOffer()).offer;
        const second = (await createPairingOffer()).offer;
        expect(second.requestId).not.toBe(first.requestId);
        expect(second.secret).not.toBe(first.secret);
        expect(second.publicKey.x).not.toBe(first.publicKey.x);
    });
});

describe('encodePairingOffer and decodePairingOffer', () => {
    it('round-trips an offer through the text of a QR code', async () => {
        const { offer } = await createPairingOffer();
        const encoded = await encodePairingOffer(offer);
        expect(encoded.startsWith('conseal-pairing:v1:')).toBe(true);
        const decoded = await decodePairingOffer(encoded);
        expect(decoded.requestId).toBe(offer.requestId);
        expect(decoded.secret).toBe(offer.secret);
        expect(decoded.tokenHash).toBe(offer.tokenHash);
        expect(decoded.publicKey.x).toBe(offer.publicKey.x);
        expect(decoded.publicKey.y).toBe(offer.publicKey.y);
    });

    it('fits the offer in 145 bytes after the prefix', async () => {
        const encoded = await encodePairingOffer((await createPairingOffer()).offer);
        expect(fromBase64Url(encoded.slice('conseal-pairing:v1:'.length)).byteLength).toBe(145);
    });

    it('rejects text without the prefix', async () => {
        await expect(decodePairingOffer('https://example.com/')).rejects.toThrow(TypeError);
    });

    it('rejects an offer of the wrong length', async () => {
        const encoded = await encodePairingOffer((await createPairingOffer()).offer);
        await expect(decodePairingOffer(encoded.slice(0, -4))).rejects.toThrow(/145 bytes/);
    });

    it('rejects a point that is not on P-256, where the engine checks it', async (context) => {
        if (!await importChecksPoints()) context.skip();
        const encoded = await encodePairingOffer((await createPairingOffer()).offer);
        const bytes = fromBase64Url(encoded.slice('conseal-pairing:v1:'.length));
        bytes[16 + 20] = bytes[16 + 20]! ^ 0x01; // a byte of x: the point leaves the curve
        await expect(decodePairingOffer('conseal-pairing:v1:' + toBase64Url(bytes))).rejects.toThrow(/P-256/);
    });

    it('rejects encoding an offer whose public key is not ECDH P-256', async () => {
        const { offer } = await createPairingOffer();
        await expect(encodePairingOffer({ ...offer, publicKey: { kty: 'oct', k: 'AAAA' } })).rejects.toThrow(TypeError);
    });
});

// ---------- the session ----------

describe('a paired session', () => {
    it('shows the same six-digit code on both devices', async () => {
        const { offerer, accepter } = await pair();
        expect(offerer.code).toMatch(CODE);
        expect(accepter.code).toBe(offerer.code);
    });

    it('names its request id and each side its role', async () => {
        const { offer, offerer, accepter } = await pair();
        expect(offerer.requestId).toBe(offer.requestId);
        expect(accepter.requestId).toBe(offer.requestId);
        expect(offerer.role).toBe('offerer');
        expect(accepter.role).toBe('accepter');
    });

    it('holds keys that are not extractable', async () => {
        const { offerer, accepter } = await pair();
        for (const key of [offerer.sendKey, offerer.receiveKey, accepter.sendKey, accepter.receiveKey])
        {
            expect(key.extractable).toBe(false);
        }
    });

    it('carries an item from the outside device to the accepting device', async () => {
        const { offerer, accepter } = await pair();
        const sealed = await sealPairingItem(offerer, 'item-1', text('a link'));
        expect(await openText(accepter, 'item-1', sealed)).toBe('a link');
    });

    it('carries an item from the accepting device to the outside device', async () => {
        const { offerer, accepter } = await pair();
        const sealed = await sealPairingItem(accepter, 'item-2', text('an image'));
        expect(await openText(offerer, 'item-2', sealed)).toBe('an image');
    });

    it('accepts a Uint8Array as an item', async () => {
        const { offerer, accepter } = await pair();
        const sealed = await sealPairingItem(accepter, 'item-3', new Uint8Array([1, 2, 3]));
        expect(new Uint8Array(await openPairingItem(offerer, 'item-3', sealed))).toEqual(new Uint8Array([1, 2, 3]));
    });
});

describe('the proof', () => {
    it('is 28 bytes: an IV and the tag of an empty item', async () => {
        const { proof } = await pair();
        expect(proof.byteLength).toBe(28);
    });

    it('leaves the code out of the acceptance until confirmPairing', async () => {
        const circleAEK = await generateAesKey();
        const { offer } = await createPairingOffer();
        const { acceptance } = await acceptPairingOffer(offer, circleAEK);
        expect(Object.keys(acceptance)).toEqual(['requestId']);
    });

    it('doesn\'t confirm an acceptance of another session', async () => {
        const first = await pair();
        const second = await pair();
        await expect(confirmPairing(first.acceptance, second.proof)).rejects.toThrow();
    });

    it('doesn\'t confirm once changed on the way', async () => {
        const { acceptance, proof } = await pair();
        await expect(confirmPairing(acceptance, flipByte(proof, 20))).rejects.toThrow();
        await expect(confirmPairing(acceptance, flipByte(proof, 0))).rejects.toThrow();
    });

    it('doesn\'t pass for an item, nor an item for a proof', async () => {
        const { acceptance, accepter, offerer, proof } = await pair();
        await expect(openPairingItem(accepter, 'item-1', proof)).rejects.toThrow();
        await expect(confirmPairing(acceptance, await sealPairingItem(offerer, 'item-1', new Uint8Array(0)))).rejects.toThrow();
    });

    it('rejects a proof of the wrong length', async () => {
        const { acceptance } = await pair();
        await expect(confirmPairing(acceptance, new Uint8Array(29))).rejects.toThrow(/28 bytes/);
    });

    it('rejects an acceptance confirmPairing\'s module didn\'t make', async () => {
        const { offer, proof } = await pair();
        await expect(confirmPairing({ requestId: offer.requestId }, proof)).rejects.toThrow(TypeError);
    });
});

describe('the sealed acceptance', () => {
    it('opens again, after a reload, to the same session', async () => {
        const { offer, circleAEK, sealedAcceptance, proof, offerer } = await pair();
        const reopened = await openPairingAcceptance(offer.requestId, sealedAcceptance, circleAEK);
        const accepter = await confirmPairing(reopened, proof);
        expect(accepter.code).toBe(offerer.code);
        expect(await openText(accepter, 'item-1', await sealPairingItem(offerer, 'item-1', text('after the reload')))).toBe('after the reload');
        expect(await openText(offerer, 'item-2', await sealPairingItem(accepter, 'item-2', text('and back')))).toBe('and back');
        for (const key of [accepter.sendKey, accepter.receiveKey])
        {
            expect(key.extractable).toBe(false);
        }
    });

    it('is 100 bytes: an IV, the two keys, the code\'s 64 bits and a tag', async () => {
        const { sealedAcceptance } = await pair();
        expect(sealedAcceptance.byteLength).toBe(100);
    });

    it('doesn\'t open under another circle AEK', async () => {
        const { offer, sealedAcceptance } = await pair();
        await expect(openPairingAcceptance(offer.requestId, sealedAcceptance, await generateAesKey())).rejects.toThrow();
    });

    it('doesn\'t open under another request id', async () => {
        const { circleAEK, sealedAcceptance } = await pair();
        await expect(openPairingAcceptance(toBase64Url(randomBytes(16)), sealedAcceptance, circleAEK)).rejects.toThrow();
    });

    it('doesn\'t open once changed', async () => {
        const { offer, circleAEK, sealedAcceptance } = await pair();
        await expect(openPairingAcceptance(offer.requestId, flipByte(sealedAcceptance, 40), circleAEK)).rejects.toThrow();
    });

    it('rejects a sealed acceptance of the wrong length', async () => {
        const { offer, circleAEK } = await pair();
        await expect(openPairingAcceptance(offer.requestId, new Uint8Array(99), circleAEK)).rejects.toThrow(/100 bytes/);
    });
});

describe('an item opens only where it was sealed for', () => {
    it('does not open on the side that sealed it', async () => {
        const { accepter } = await pair();
        const sealed = await sealPairingItem(accepter, 'item-1', text('mine'));
        await expect(openPairingItem(accepter, 'item-1', sealed)).rejects.toThrow();
    });

    it('does not open under another item id', async () => {
        const { offerer, accepter } = await pair();
        const sealed = await sealPairingItem(offerer, 'item-1', text('first'));
        await expect(openPairingItem(accepter, 'item-2', sealed)).rejects.toThrow();
    });

    it('does not open in another session', async () => {
        const first = await pair();
        const second = await pair();
        const sealed = await sealPairingItem(first.offerer, 'item-1', text('first session'));
        await expect(openPairingItem(second.accepter, 'item-1', sealed)).rejects.toThrow();
    });

    it('does not open once changed on the way', async () => {
        const { offerer, accepter } = await pair();
        const sealed = await sealPairingItem(offerer, 'item-1', text('intact'));
        await expect(openPairingItem(accepter, 'item-1', flipByte(sealed, 20))).rejects.toThrow();
        await expect(openPairingItem(accepter, 'item-1', flipByte(sealed, 0))).rejects.toThrow();
    });

    it('rejects an item too short to hold an IV and a tag', async () => {
        const { accepter } = await pair();
        await expect(openPairingItem(accepter, 'item-1', new Uint8Array(27))).rejects.toThrow(/28 bytes/);
    });

    it('rejects an empty item id', async () => {
        const { offerer } = await pair();
        await expect(sealPairingItem(offerer, '', text('x'))).rejects.toThrow(TypeError);
    });
});

// ---------- the attacks the proof and the code are there for ----------

describe('a relay that swaps the accepting device\'s public key', () => {
    it('leaves the user\'s device with no code: the outside device\'s proof doesn\'t open there', async () => {
        const { offer, pending } = await createPairingOffer();
        const real = await acceptPairingOffer(offer, await generateAesKey());
        const relay = await relayKeyPair();
        const { proof } = await completePairing(pending, relay.publicKey);
        await expect(confirmPairing(real.acceptance, proof)).rejects.toThrow();
    });

    it('derives, without the offer\'s secret, keys that open nothing the outside device sends', async () => {
        const { offer, pending } = await createPairingOffer();
        const relay = await relayKeyPair();
        const { session: offerer } = await completePairing(pending, relay.publicKey);
        for (const guess of [new Uint8Array(32), randomBytes(32)])
        {
            const session = await deriveAsDocumented(relay.privateKey, offer, relay.publicKey, guess);
            const sealed = await sealPairingItem(offerer, 'item-1', text('for the phone'));
            await expect(openPairingItem(session, 'item-1', sealed)).rejects.toThrow();
        }
    });

    it('can\'t seal, without the offer\'s secret, an item that opens on the outside device', async () => {
        const { offer, pending } = await createPairingOffer();
        const relay = await relayKeyPair();
        const { session: offerer } = await completePairing(pending, relay.publicKey);
        for (const guess of [new Uint8Array(32), randomBytes(32)])
        {
            const session = await deriveAsDocumented(relay.privateKey, offer, relay.publicKey, guess);
            const sealed = await sealPairingItem(session, 'item-1', text('from the relay'));
            await expect(openPairingItem(offerer, 'item-1', sealed)).rejects.toThrow();
        }
    });

    it('derives as documented: with the offer\'s secret, as an onlooker working with it, it talks to the outside device', async () => {
        // What the proof is for: whoever has the secret and a key the outside device took has a session with it
        const { offer, pending } = await createPairingOffer();
        const relay = await relayKeyPair();
        const { session: offerer } = await completePairing(pending, relay.publicKey);
        const session = await deriveAsDocumented(relay.privateKey, offer, relay.publicKey, fromBase64Url(offer.secret));
        expect(await openText(session, 'item-1', await sealPairingItem(offerer, 'item-1', text('for the phone')))).toBe('for the phone');
        expect(await openText(offerer, 'item-2', await sealPairingItem(session, 'item-2', text('from the relay')))).toBe('from the relay');
    });
});

describe('an onlooker who accepts the offer first', () => {
    it('confirms their own session, while the user\'s device gets no code', async () => {
        const { offer, pending } = await createPairingOffer();
        const onlooker = await acceptPairingOffer(await decodePairingOffer(await encodePairingOffer(offer)), await generateAesKey());
        const { session: offerer, proof } = await completePairing(pending, onlooker.publicKey);
        const real = await acceptPairingOffer(offer, await generateAesKey());
        expect((await confirmPairing(onlooker.acceptance, proof)).code).toBe(offerer.code);
        await expect(confirmPairing(real.acceptance, proof)).rejects.toThrow();
    });
});

describe('completePairing takes one public key for a pending pairing', () => {
    it('refuses a second key, so a relay can\'t hand over one chosen to match the code the user\'s device shows', async () => {
        const { offer, pending } = await createPairingOffer();
        const real = await acceptPairingOffer(offer, await generateAesKey());
        const { session: offerer, proof } = await completePairing(pending, real.publicKey);
        const relay = await relayKeyPair();
        await expect(completePairing(pending, relay.publicKey)).rejects.toThrow(/already called/);
        await expect(completePairing(pending, real.publicKey)).rejects.toThrow(/already called/);
        expect((await confirmPairing(real.acceptance, proof)).code).toBe(offerer.code);
    });

    it('takes the key of only one of two calls at once', async () => {
        const { offer, pending } = await createPairingOffer();
        const real = await acceptPairingOffer(offer, await generateAesKey());
        const relay = await relayKeyPair();
        const results = await Promise.allSettled([
            completePairing(pending, real.publicKey),
            completePairing(pending, relay.publicKey),
        ]);
        expect(results.filter(result => result.status === 'fulfilled')).toHaveLength(1);
        expect(results.filter(result => result.status === 'rejected')).toHaveLength(1);
    });

    it('is spent by a call whose key was refused', async () => {
        const { offer, pending } = await createPairingOffer();
        const real = await acceptPairingOffer(offer, await generateAesKey());
        await expect(completePairing(pending, { kty: 'oct', k: 'AAAA' })).rejects.toThrow(TypeError);
        await expect(completePairing(pending, real.publicKey)).rejects.toThrow(/already called/);
    });
});

describe('acceptPairingOffer and completePairing', () => {
    it('reject an offer whose secret has the wrong length', async () => {
        const { offer } = await createPairingOffer();
        await expect(acceptPairingOffer({ ...offer, secret: toBase64Url(new Uint8Array(16)) }, await generateAesKey())).rejects.toThrow(/secret must be 32 bytes/);
    });

    it('reject a public key that is not ECDH P-256', async () => {
        const { pending } = await createPairingOffer();
        await expect(completePairing(pending, { kty: 'oct', k: 'AAAA' })).rejects.toThrow(TypeError);
    });

    it('acceptPairingOffer rejects a circle AEK that is not an AES-GCM key', async () => {
        const { offer, pending } = await createPairingOffer();
        await expect(acceptPairingOffer(offer, pending.privateKey)).rejects.toThrow(TypeError);
    });
});

describe('hashPairingToken', () => {
    it('rejects a token that is not 32 bytes', async () => {
        await expect(hashPairingToken(toBase64Url(new Uint8Array(8)))).rejects.toThrow(/token must be 32 bytes/);
    });
});

describe('pairing exports from main index', () => {
    it('exports every pairing function', () => {
        expect(conseal.createPairingOffer).toBe(createPairingOffer);
        expect(conseal.encodePairingOffer).toBe(encodePairingOffer);
        expect(conseal.decodePairingOffer).toBe(decodePairingOffer);
        expect(conseal.acceptPairingOffer).toBe(acceptPairingOffer);
        expect(conseal.completePairing).toBe(completePairing);
        expect(conseal.confirmPairing).toBe(confirmPairing);
        expect(conseal.openPairingAcceptance).toBe(openPairingAcceptance);
        expect(conseal.sealPairingItem).toBe(sealPairingItem);
        expect(conseal.openPairingItem).toBe(openPairingItem);
        expect(conseal.hashPairingToken).toBe(hashPairingToken);
    });
});
