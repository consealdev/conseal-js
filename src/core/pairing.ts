// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial
// Copyright (c) 2026 Codesense

/**
 * conseal/pairing — One sealed session with a device outside the circle.
 *
 * A device that isn't in the user's circle, such as a library computer, pairs
 * with one device of the circle for a short session. The two pass items through
 * a relay the app runs, each item sealed under a key only the two of them
 * derive. The outside device never gets the circle's AEK, and sees only what is
 * sent to it during the session.
 *
 * The functions, in the order a session uses them:
 *
 *   createPairingOffer()  — the outside device makes a key pair, a secret, a
 *                           request id and a token, and the offer its QR code shows
 *   encodePairingOffer()  — the offer as the text of the QR code
 *   decodePairingOffer()  — the accepting device reads it back from the scan
 *   acceptPairingOffer()  — the accepting device makes its own key pair and derives
 *                           the session; it sends its public key through the relay
 *   completePairing()     — the outside device derives the session from that key
 *   sealPairingItem()     — either side seals an item for the other
 *   openPairingItem()     — the other side opens it
 *   hashPairingToken()    — the token's hash, as the offer carries it
 *
 * Both sides derive, with HKDF-SHA-256 over the ECDH secret of the two key
 * pairs, salted with the offer's secret, a key for each direction and a
 * six-digit code. The HKDF info binds each output to the request id and both
 * public keys.
 *
 * The offer travels only through the camera, so the accepting device always
 * holds the outside device's real public key. The accepting device's public key
 * travels through the relay, which could put a key of its own in its place, but
 * without the offer's secret it derives keys that open nothing. Someone who saw
 * the QR code has the secret and can accept the offer first, with a key pair of
 * their own: the outside device then pairs with them. The code catches both. It
 * comes from the ECDH secret, which neither the relay nor an onlooker can work
 * out, so they can only guess the code the user's device shows: one chance in a
 * million. The user must confirm on the outside device that both devices show
 * the same code before it shows or sends anything.
 *
 * The token never leaves the outside device but in its requests to the relay.
 * The offer carries only its SHA-256, so someone who saw the QR code can't act
 * as the outside device on the relay.
 *
 * An item is IV (12 bytes) ‖ AES-GCM(direction key, plaintext), with AAD =
 * UTF-8("conseal-pairing-item:v1:" + requestId + ":" + itemId). One key for
 * each direction means an item can't be handed back to its sender as one from
 * the other side, and the AAD means it opens only in its session and under its
 * id.
 *
 * Composes: jwk.ts, base64.ts, digest.ts, aes.ts
 * No custom cryptography — correct composition of audited primitives only.
 */

import { seal, unseal } from './aes.js';
import { toBase64Url, fromBase64Url } from './base64.js';
import { digest } from './digest.js';
import { exportPublicKeyAsJwk, importPublicKeyFromJwk } from './jwk.js';

const OFFER_PREFIX = 'conseal-pairing:v1:';
const REQUEST_ID_LENGTH = 16;
const PUBLIC_KEY_LENGTH = 65; // an uncompressed P-256 point: 0x04 ‖ x ‖ y
const SECRET_LENGTH = 32;
const TOKEN_LENGTH = 32;
const TOKEN_HASH_LENGTH = 32;
const OFFER_LENGTH = REQUEST_ID_LENGTH + PUBLIC_KEY_LENGTH + SECRET_LENGTH + TOKEN_HASH_LENGTH;
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const KEY_LABEL = 'conseal-pairing:v1:key:';
const CODE_LABEL = 'conseal-pairing:v1:code';
const ITEM_LABEL = 'conseal-pairing-item:v1:';
const CODE_DIGITS = 6;

// ---------- Types ----------

/** What the outside device's QR code carries. Every field is public to whoever sees the code. */
export interface PairingOffer
{
    /** Names the session to the relay: 16 random bytes as base64url. */
    requestId: string;
    /** The outside device's ECDH P-256 public key. */
    publicKey: JsonWebKey;
    /** Salts the session's keys: 32 random bytes as base64url. Travels only in the QR code. */
    secret: string;
    /** The SHA-256 of the outside device's token, as base64url: the relay checks the token against it. */
    tokenHash: string;
}

/** What the outside device keeps, in memory only, until the accepting device answers. */
export interface PendingPairing
{
    offer: PairingOffer;
    /** Non-extractable. */
    privateKey: CryptoKey;
}

/** Which side of a pairing a session belongs to. */
export type PairingRole = 'offerer' | 'accepter';

/** One side of a paired session. Its keys are non-extractable. */
export interface PairingSession
{
    requestId: string;
    role: PairingRole;
    /** Six digits. The user compares it on both devices before the outside device shows or sends anything. */
    code: string;
    /** Seals what this side sends. */
    sendKey: CryptoKey;
    /** Opens what the other side sends. */
    receiveKey: CryptoKey;
}

// ---------- The outside device ----------

/**
 * Called by the outside device to start a pairing.
 *
 * Makes an ECDH P-256 key pair whose private key is non-extractable, a 32-byte
 * secret, a 16-byte request id and a 32-byte token. Show the offer as a QR code
 * (encodePairingOffer), and keep the pending pairing and the token in memory
 * only. The token authenticates the outside device to the relay: send it with
 * its requests, never show it.
 */
export async function createPairingOffer(): Promise<{ offer: PairingOffer; token: string; pending: PendingPairing }>
{
    const { publicKey, privateKey } = await generatePairingKeyPair();
    const token = toBase64Url(randomBytes(TOKEN_LENGTH));
    const offer: PairingOffer = {
        requestId: toBase64Url(randomBytes(REQUEST_ID_LENGTH)),
        publicKey: await exportPublicKeyAsJwk(publicKey),
        secret: toBase64Url(randomBytes(SECRET_LENGTH)),
        tokenHash: await hashPairingToken(token),
    };
    return { offer, token, pending: { offer, privateKey } };
}

/**
 * Called by the outside device once the relay has the accepting device's public key.
 *
 * Derives the session from its own private key and that public key. Show the
 * session's code and ask the user to confirm that the accepting device shows the
 * same: until they do, show nothing the session brings and send nothing. Codes
 * that differ mean the outside device paired with someone else; drop the
 * session then.
 *
 * @throws TypeError when the public key isn't an ECDH P-256 key
 */
export async function completePairing(pending: PendingPairing, accepterPublicKey: JsonWebKey): Promise<PairingSession>
{
    return deriveSession('offerer', pending.offer, pending.privateKey, accepterPublicKey);
}

// ---------- The accepting device ----------

/**
 * Called by the accepting device after it scanned the offer.
 *
 * Makes a key pair of its own and derives the session. Send the returned public
 * key to the relay, and show the session's code for the user to compare with
 * the outside device's.
 *
 * @throws TypeError when the offer's fields have the wrong form or its public key isn't an ECDH P-256 key
 */
export async function acceptPairingOffer(offer: PairingOffer): Promise<{ publicKey: JsonWebKey; session: PairingSession }>
{
    requireOffer('acceptPairingOffer', offer);
    const { publicKey, privateKey } = await generatePairingKeyPair();
    const accepterPublicKey = await exportPublicKeyAsJwk(publicKey);
    const session = await deriveSession('accepter', offer, privateKey, accepterPublicKey);
    return { publicKey: accepterPublicKey, session };
}

// ---------- The QR code ----------

/**
 * Encodes an offer as the text of a QR code: "conseal-pairing:v1:" and the
 * base64url of the request id, the public key's point, the secret and the token
 * hash, 145 bytes in all.
 */
export async function encodePairingOffer(offer: PairingOffer): Promise<string>
{
    requireOffer('encodePairingOffer', offer);
    const point = new Uint8Array(await rawPublicKey(offer.publicKey));
    return OFFER_PREFIX + toBase64Url(concat([
        fromBase64Url(offer.requestId),
        point,
        fromBase64Url(offer.secret),
        fromBase64Url(offer.tokenHash),
    ]));
}

/**
 * Decodes the text of a scanned QR code back to an offer.
 *
 * @throws TypeError when the text isn't an offer, has the wrong length, or holds a point that isn't on P-256
 */
export async function decodePairingOffer(text: string): Promise<PairingOffer>
{
    if (typeof text !== 'string' || !text.startsWith(OFFER_PREFIX))
    {
        throw new TypeError(`decodePairingOffer: not a pairing offer (expected the prefix "${OFFER_PREFIX}")`);
    }
    let bytes: Uint8Array;
    try
    {
        bytes = fromBase64Url(text.slice(OFFER_PREFIX.length));
    }
    catch
    {
        throw new TypeError('decodePairingOffer: the offer is not base64url');
    }
    if (bytes.byteLength !== OFFER_LENGTH)
    {
        throw new TypeError(`decodePairingOffer: an offer is ${OFFER_LENGTH} bytes, got ${bytes.byteLength}`);
    }
    const pointStart = REQUEST_ID_LENGTH;
    const secretStart = pointStart + PUBLIC_KEY_LENGTH;
    const hashStart = secretStart + SECRET_LENGTH;
    const requestId = toBase64Url(bytes.slice(0, pointStart));
    const point = bytes.slice(pointStart, secretStart);
    const secret = toBase64Url(bytes.slice(secretStart, hashStart));
    const tokenHash = toBase64Url(bytes.slice(hashStart));
    let publicKey: JsonWebKey;
    try
    {
        const key = await crypto.subtle.importKey('raw', point as BufferSource, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
        publicKey = await exportPublicKeyAsJwk(key);
    }
    catch
    {
        throw new TypeError('decodePairingOffer: the public key is not a P-256 point');
    }
    return { requestId, publicKey, secret, tokenHash };
}

/**
 * The SHA-256 of a token from createPairingOffer, over its 32 bytes, as
 * base64url: what the offer's tokenHash holds. A relay checks a token it is
 * sent the same way.
 *
 * @throws TypeError when the token isn't 32 bytes as base64url
 */
export async function hashPairingToken(token: string): Promise<string>
{
    const bytes = decodeField('hashPairingToken', 'token', token, TOKEN_LENGTH);
    return toBase64Url(await digest(bytes));
}

// ---------- Items ----------

/**
 * Seals an item for the other side of the session, under this side's send key.
 *
 * The item id is the app's own, such as the relay's id for the item; the other
 * side opens it under the same id. Returns IV ‖ ciphertext.
 *
 * @throws TypeError when the item id is empty
 */
export async function sealPairingItem(
    session: PairingSession,
    itemId: string,
    plaintext: ArrayBuffer | Uint8Array
): Promise<ArrayBuffer>
{
    requireItemId('sealPairingItem', itemId);
    const { ciphertext, iv } = await seal(session.sendKey, bytesOf(plaintext).slice().buffer, itemAad(session.requestId, itemId));
    return concat([iv, new Uint8Array(ciphertext)]).buffer as ArrayBuffer;
}

/**
 * Opens an item the other side of the session sealed, under this side's receive key.
 *
 * Throws, and returns nothing, for an item this side sealed itself, one sealed
 * in another session or under another id, and one changed on the way.
 *
 * @throws TypeError when the item id is empty or the item is too short to hold an IV and a tag
 */
export async function openPairingItem(
    session: PairingSession,
    itemId: string,
    sealed: ArrayBuffer | Uint8Array
): Promise<ArrayBuffer>
{
    requireItemId('openPairingItem', itemId);
    const bytes = bytesOf(sealed);
    if (bytes.byteLength < IV_LENGTH + TAG_LENGTH)
    {
        throw new TypeError(`openPairingItem: a sealed item is at least ${IV_LENGTH + TAG_LENGTH} bytes, got ${bytes.byteLength}`);
    }
    return unseal(session.receiveKey, bytes.slice(IV_LENGTH).buffer, bytes.slice(0, IV_LENGTH), itemAad(session.requestId, itemId));
}

// ---------- Internal ----------

async function generatePairingKeyPair(): Promise<CryptoKeyPair>
{
    // extractable: false applies to the private key; a public key can always be exported
    return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
}

/**
 * Derives a session for one side. The ECDH secret goes through HKDF-SHA-256,
 * salted with the offer's secret, once for each direction's key and once for
 * the code. Each info is a label of its own, then the request id and both
 * public keys' points, which have fixed lengths, so it splits only one way.
 */
async function deriveSession(
    role: PairingRole,
    offer: PairingOffer,
    privateKey: CryptoKey,
    accepterPublicKey: JsonWebKey
): Promise<PairingSession>
{
    const caller = role === 'offerer' ? 'completePairing' : 'acceptPairingOffer';
    requireOffer(caller, offer);
    const peerPublicKey = role === 'offerer' ? accepterPublicKey : offer.publicKey;
    const peer = await importPublicKeyFromJwk(peerPublicKey, 'ECDH').catch(() =>
    {
        throw new TypeError(`${caller}: the other side's public key is not an ECDH P-256 key`);
    });
    const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256);
    // The ECDH secret lives briefly in memory here; JavaScript provides no reliable
    // way to zero it, but it is consumed at once as HKDF key material and never returned.
    const material = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey', 'deriveBits']);
    const salt = fromBase64Url(offer.secret);
    const context = concat([
        fromBase64Url(offer.requestId),
        new Uint8Array(await rawPublicKey(offer.publicKey)),
        new Uint8Array(await rawPublicKey(accepterPublicKey)),
    ]);
    const info = (label: string): Uint8Array => concat([new TextEncoder().encode(label), context]);
    const directionKey = (from: PairingRole): Promise<CryptoKey> => crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: info(KEY_LABEL + from) as BufferSource },
        material,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
    const offererKey = await directionKey('offerer');
    const accepterKey = await directionKey('accepter');
    const codeBits = await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: info(CODE_LABEL) as BufferSource },
        material,
        64
    );
    return {
        requestId: offer.requestId,
        role,
        code: formatCode(codeBits),
        sendKey: role === 'offerer' ? offererKey : accepterKey,
        receiveKey: role === 'offerer' ? accepterKey : offererKey,
    };
}

/** 64 bits as six decimal digits. Reducing 64 bits mod 10⁶ leaves a bias far below one in a billion. */
function formatCode(bits: ArrayBuffer): string
{
    const value = new DataView(bits).getBigUint64(0) % BigInt(10 ** CODE_DIGITS);
    return value.toString().padStart(CODE_DIGITS, '0');
}

async function rawPublicKey(publicKey: JsonWebKey): Promise<ArrayBuffer>
{
    const key = await importPublicKeyFromJwk(publicKey, 'ECDH');
    return crypto.subtle.exportKey('raw', key);
}

function itemAad(requestId: string, itemId: string): Uint8Array
{
    // The request id has a fixed length, so the AAD splits only one way
    return new TextEncoder().encode(`${ITEM_LABEL}${requestId}:${itemId}`);
}

function requireOffer(caller: string, offer: PairingOffer): void
{
    decodeField(caller, 'requestId', offer.requestId, REQUEST_ID_LENGTH);
    decodeField(caller, 'secret', offer.secret, SECRET_LENGTH);
    decodeField(caller, 'tokenHash', offer.tokenHash, TOKEN_HASH_LENGTH);
}

function decodeField(caller: string, name: string, value: string, length: number): Uint8Array
{
    let bytes: Uint8Array;
    try
    {
        bytes = fromBase64Url(value);
    }
    catch
    {
        throw new TypeError(`${caller}: ${name} must be base64url`);
    }
    if (bytes.byteLength !== length)
    {
        throw new TypeError(`${caller}: ${name} must be ${length} bytes, got ${bytes.byteLength}`);
    }
    return bytes;
}

function requireItemId(caller: string, itemId: string): void
{
    if (typeof itemId !== 'string' || itemId.length === 0)
    {
        throw new TypeError(`${caller}: itemId must be a non-empty string`);
    }
}

function randomBytes(length: number): Uint8Array
{
    return crypto.getRandomValues(new Uint8Array(length));
}

function concat(parts: Uint8Array[]): Uint8Array
{
    const out = new Uint8Array(parts.reduce((length, part) => length + part.byteLength, 0));
    let offset = 0;
    for (const part of parts)
    {
        out.set(part, offset);
        offset += part.byteLength;
    }
    return out;
}

function bytesOf(data: ArrayBuffer | Uint8Array): Uint8Array
{
    return data instanceof Uint8Array ? data : new Uint8Array(data);
}
