import { describe, it, expect } from 'vitest';
import { fromBase64Url, toBase64Url } from '../../src/core/base64.js';
import { digest } from '../../src/core/digest.js';
import {
    createPairingOffer,
    encodePairingOffer,
    decodePairingOffer,
    acceptPairingOffer,
    completePairing,
    sealPairingItem,
    openPairingItem,
    hashPairingToken,
    type PairingOffer,
    type PairingSession,
} from '../../src/core/pairing.js';
import * as conseal from '../../src/core/index.js';

// ---------- helpers ----------

const CODE = /^[0-9]{6}$/;

function text(value: string): ArrayBuffer
{
    return new TextEncoder().encode(value).buffer as ArrayBuffer;
}

async function openText(session: PairingSession, itemId: string, sealed: ArrayBuffer): Promise<string>
{
    return new TextDecoder().decode(await openPairingItem(session, itemId, sealed));
}

/** A full pairing: the outside device's offer, the accepting device's answer, and the outside device's session. */
async function pair(): Promise<{ offer: PairingOffer; offerer: PairingSession; accepter: PairingSession }>
{
    const { offer, pending } = await createPairingOffer();
    const { publicKey, session: accepter } = await acceptPairingOffer(await decodePairingOffer(await encodePairingOffer(offer)));
    const offerer = await completePairing(pending, publicKey);
    return { offer, offerer, accepter };
}

function flipByte(buffer: ArrayBuffer, index: number): ArrayBuffer
{
    const bytes = new Uint8Array(buffer.slice(0));
    bytes[index] = bytes[index]! ^ 0xff;
    return bytes.buffer;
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

    it('rejects a point that is not on P-256', async () => {
        const encoded = await encodePairingOffer((await createPairingOffer()).offer);
        const bytes = fromBase64Url(encoded.slice('conseal-pairing:v1:'.length));
        bytes[16 + 20] = bytes[16 + 20]! ^ 0x01; // a byte of x: the point leaves the curve
        await expect(decodePairingOffer('conseal-pairing:v1:' + toBase64Url(bytes))).rejects.toThrow(/P-256/);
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

// ---------- the attacks the code is there for ----------

describe('a relay that swaps the accepting device\'s public key', () => {
    it('gives the outside device keys that open nothing the relay can read', async () => {
        const { offer, pending } = await createPairingOffer();
        const real = await acceptPairingOffer(offer);
        // The relay never sees the QR code, so it pairs with a secret of its own
        const relay = await acceptPairingOffer({ ...offer, secret: toBase64Url(crypto.getRandomValues(new Uint8Array(32))) });
        const offerer = await completePairing(pending, relay.publicKey);

        const sealed = await sealPairingItem(offerer, 'item-1', text('for the phone'));
        await expect(openPairingItem(relay.session, 'item-1', sealed)).rejects.toThrow();
        await expect(openPairingItem(real.session, 'item-1', sealed)).rejects.toThrow();
    });

    it('shows a code on the outside device that differs from the accepting device\'s', async () => {
        const { offer, pending } = await createPairingOffer();
        const real = await acceptPairingOffer(offer);
        const relay = await acceptPairingOffer({ ...offer, secret: toBase64Url(crypto.getRandomValues(new Uint8Array(32))) });
        const offerer = await completePairing(pending, relay.publicKey);
        // One chance in a million that two codes from different secrets match
        expect(offerer.code).not.toBe(real.session.code);
    });
});

describe('an onlooker who accepts the offer first', () => {
    it('shows a code on the outside device that differs from the accepting device\'s', async () => {
        const { offer, pending } = await createPairingOffer();
        const onlooker = await acceptPairingOffer(await decodePairingOffer(await encodePairingOffer(offer)));
        const offerer = await completePairing(pending, onlooker.publicKey);
        const real = await acceptPairingOffer(offer);
        // The onlooker shares the outside device's code, but the user's device shows its own
        expect(onlooker.session.code).toBe(offerer.code);
        expect(real.session.code).not.toBe(offerer.code);
    });

    it('can\'t seal for the outside device in the user\'s device\'s session', async () => {
        const { offer, pending } = await createPairingOffer();
        const onlooker = await acceptPairingOffer(offer);
        const offerer = await completePairing(pending, onlooker.publicKey);
        const real = await acceptPairingOffer(offer);
        const sealed = await sealPairingItem(real.session, 'item-1', text('from the phone'));
        await expect(openPairingItem(offerer, 'item-1', sealed)).rejects.toThrow();
    });
});

describe('acceptPairingOffer and completePairing', () => {
    it('reject an offer whose secret has the wrong length', async () => {
        const { offer } = await createPairingOffer();
        await expect(acceptPairingOffer({ ...offer, secret: toBase64Url(new Uint8Array(16)) })).rejects.toThrow(/secret must be 32 bytes/);
    });

    it('reject a public key that is not ECDH P-256', async () => {
        const { pending } = await createPairingOffer();
        await expect(completePairing(pending, { kty: 'oct', k: 'AAAA' })).rejects.toThrow(TypeError);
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
        expect(conseal.sealPairingItem).toBe(sealPairingItem);
        expect(conseal.openPairingItem).toBe(openPairingItem);
        expect(conseal.hashPairingToken).toBe(hashPairingToken);
    });
});
