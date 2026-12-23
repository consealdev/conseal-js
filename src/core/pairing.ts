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
 *   createPairingOffer()     — the outside device makes a key pair, a secret, a
 *                              request id and a token, and the offer its QR code shows
 *   encodePairingOffer()     — the offer as the text of the QR code
 *   decodePairingOffer()     — the accepting device reads it back from the scan
 *   acceptPairingOffer()     — the accepting device makes its own key pair and derives
 *                              its side, sealed too under its circle AEK; it sends its
 *                              public key through the relay
 *   completePairing()        — the outside device derives the session from that key,
 *                              and a proof that it took it: its first item
 *   confirmPairing()         — the accepting device opens the proof, and only then
 *                              gets its session and the code
 *   openPairingAcceptance()  — the accepting device opens its sealed side again, after
 *                              a reload or a lock
 *   sealPairingItem()        — either side seals an item for the other
 *   openPairingItem()        — the other side opens it
 *   hashPairingToken()       — the token's hash, as the offer carries it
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
 * the QR code has the secret, and can pair with the outside device by accepting
 * the offer first, or with a relay that puts their key in place of the user's.
 *
 * The proof and the code catch that. The accepting device gets its code only
 * once the outside device's proof opens under its session, which it does only
 * when the outside device took this device's public key. An outside device that
 * paired with someone else sends a proof that doesn't open there, and the user's
 * device shows no code at all. So the user's device shows its code only after
 * the outside device has taken its one key, and completePairing takes no second
 * key for the same pending pairing: no one can choose a key to match a code they
 * saw. The user must confirm on the outside device that their device shows the
 * same code before it shows or sends anything else.
 *
 * The token never leaves the outside device but in its requests to the relay.
 * The offer carries only its SHA-256, so someone who saw the QR code can't act
 * as the outside device on the relay.
 *
 * An item is IV (12 bytes) ‖ AES-GCM(direction key, plaintext), with AAD =
 * UTF-8("conseal-pairing-item:v1:" + requestId + ":" + itemId). One key for
 * each direction means an item can't be handed back to its sender as one from
 * the other side, and the AAD means it opens only in its session and under its
 * id. The proof is an empty item under the outside device's key, with AAD =
 * UTF-8("conseal-pairing-proof:v1:" + requestId). The sealed acceptance is
 * IV ‖ AES-GCM(circle AEK, the two direction keys and the code's 64 bits), with
 * AAD = UTF-8("conseal-pairing-acceptance:v1:" + requestId).
 *
 * Composes: jwk.ts, base64.ts, digest.ts, aes.ts
 * No custom cryptography — correct composition of audited primitives only.
 */

import { seal, unseal, importAesKey } from './aes.js';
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
const KEY_LENGTH = 32;
const CODE_BITS_LENGTH = 8;
const ACCEPTANCE_LENGTH = IV_LENGTH + KEY_LENGTH + KEY_LENGTH + CODE_BITS_LENGTH + TAG_LENGTH;
const PROOF_LENGTH = IV_LENGTH + TAG_LENGTH;
const KEY_LABEL = 'conseal-pairing:v1:key:';
const CODE_LABEL = 'conseal-pairing:v1:code';
const ITEM_LABEL = 'conseal-pairing-item:v1:';
const PROOF_LABEL = 'conseal-pairing-proof:v1:';
const ACCEPTANCE_LABEL = 'conseal-pairing-acceptance:v1:';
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

/**
 * The accepting device's side of a pairing until the outside device's proof
 * opens. Its keys and its code stay inside this module: confirmPairing gives
 * them, as a session, once the proof opens.
 */
export interface PairingAcceptance
{
    readonly requestId: string;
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

interface AcceptanceKeys
{
    sendKey: CryptoKey;
    receiveKey: CryptoKey;
    code: string;
}

// Each acceptance's keys and code, out of the app's reach until confirmPairing
const acceptances = new WeakMap<PairingAcceptance, AcceptanceKeys>();

// Each pending pairing completePairing was called for: it takes no other key
const completed = new WeakSet<PendingPairing>();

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
 * Derives the session from its own private key and that public key, and seals
 * the proof: an empty item that opens on the accepting device only if this is
 * its public key. Send the proof through the relay as the session's first item,
 * and show the session's code. Pass the first public key the relay gives. A
 * pending pairing takes one key: a second call throws, with the same key too,
 * and so does a call after one that threw. Keep the session and proof the first
 * call gave.
 *
 * Until the user confirms that the accepting device shows the same code, show
 * nothing the session brings and send nothing else. A device that shows no
 * code, or another one, means the outside device paired with someone else;
 * drop the session then.
 *
 * @throws TypeError when the public key isn't an ECDH P-256 key, or completePairing was called for this pending pairing before
 */
export async function completePairing(
    pending: PendingPairing,
    accepterPublicKey: JsonWebKey
): Promise<{ session: PairingSession; proof: ArrayBuffer }>
{
    const { offer } = pending;
    // Marked before the first await, so two calls at once can't both take a key
    if (completed.has(pending))
    {
        throw new TypeError('completePairing: already called for this pending pairing, which takes one public key');
    }
    completed.add(pending);
    const secrets = await deriveSecrets('completePairing', offer, pending.privateKey, accepterPublicKey);
    const session: PairingSession = {
        requestId: offer.requestId,
        role: 'offerer',
        code: formatCode(secrets.codeBits),
        sendKey: await importAesKey(secrets.offererKey),
        receiveKey: await importAesKey(secrets.accepterKey),
    };
    const proof = await sealBytes(session.sendKey, new Uint8Array(0), proofAad(offer.requestId));
    return { session, proof };
}

// ---------- The accepting device ----------

/**
 * Called by the accepting device after it scanned the offer.
 *
 * Makes a key pair of its own and derives its side of the session. Send the
 * returned public key to the relay, and keep the sealed acceptance, which holds
 * the session's keys under the circle AEK, for openPairingAcceptance after a
 * reload or a lock. Show no code yet: confirmPairing gives it once the outside
 * device's proof opens.
 *
 * `circleAEK` is the user's circle AEK as their device holds it, unwrapped:
 * non-extractable is fine.
 *
 * @throws TypeError when the offer's fields have the wrong form, its public key isn't an ECDH P-256 key, or circleAEK isn't an AES-GCM key
 */
export async function acceptPairingOffer(
    offer: PairingOffer,
    circleAEK: CryptoKey
): Promise<{ publicKey: JsonWebKey; acceptance: PairingAcceptance; sealedAcceptance: ArrayBuffer }>
{
    requireOffer('acceptPairingOffer', offer);
    const { publicKey, privateKey } = await generatePairingKeyPair();
    const accepterPublicKey = await exportPublicKeyAsJwk(publicKey);
    const secrets = await deriveSecrets('acceptPairingOffer', offer, privateKey, accepterPublicKey);
    // The keys' bytes live briefly in memory here, as in any wrap: sealed at once and never returned
    const plain = concat([secrets.accepterKey, secrets.offererKey, secrets.codeBits]);
    const sealedAcceptance = await sealBytes(circleAEK, plain, acceptanceAad(offer.requestId));
    const acceptance = await makeAcceptance(offer.requestId, plain);
    return { publicKey: accepterPublicKey, acceptance, sealedAcceptance };
}

/**
 * Called by the accepting device to open its sealed acceptance again, after a
 * reload or a lock, with the circle AEK it was sealed under. Then confirm it
 * with the outside device's proof, which the relay keeps as the session's first
 * item.
 *
 * @throws TypeError when the request id has the wrong form or the sealed acceptance the wrong length
 * @throws when it doesn't open: another circle AEK, another request id, or changed bytes
 */
export async function openPairingAcceptance(
    requestId: string,
    sealedAcceptance: ArrayBuffer | Uint8Array,
    circleAEK: CryptoKey
): Promise<PairingAcceptance>
{
    decodeField('openPairingAcceptance', 'requestId', requestId, REQUEST_ID_LENGTH);
    const bytes = bytesOf(sealedAcceptance);
    if (bytes.byteLength !== ACCEPTANCE_LENGTH)
    {
        throw new TypeError(`openPairingAcceptance: a sealed acceptance is ${ACCEPTANCE_LENGTH} bytes, got ${bytes.byteLength}`);
    }
    const plain = await openBytes(circleAEK, bytes, acceptanceAad(requestId));
    return makeAcceptance(requestId, new Uint8Array(plain));
}

/**
 * Called by the accepting device when the outside device's first item arrives.
 *
 * Opens the proof, and returns the session with its code to show: the proof
 * opens only when the outside device took this device's public key. A proof
 * that doesn't open means the outside device paired with someone else: show no
 * code, and tell the user not to confirm on the outside device.
 *
 * @throws TypeError when the acceptance isn't one from acceptPairingOffer or openPairingAcceptance, or the proof has the wrong length
 * @throws when the proof doesn't open
 */
export async function confirmPairing(acceptance: PairingAcceptance, proof: ArrayBuffer | Uint8Array): Promise<PairingSession>
{
    const keys = acceptances.get(acceptance);
    if (!keys)
    {
        throw new TypeError('confirmPairing: not an acceptance from acceptPairingOffer or openPairingAcceptance');
    }
    const bytes = bytesOf(proof);
    if (bytes.byteLength !== PROOF_LENGTH)
    {
        throw new TypeError(`confirmPairing: a proof is ${PROOF_LENGTH} bytes, got ${bytes.byteLength}`);
    }
    await openBytes(keys.receiveKey, bytes, proofAad(acceptance.requestId));
    return { requestId: acceptance.requestId, role: 'accepter', ...keys };
}

// ---------- The QR code ----------

/**
 * Encodes an offer as the text of a QR code: "conseal-pairing:v1:" and the
 * base64url of the request id, the public key's point, the secret and the token
 * hash, 145 bytes in all.
 *
 * @throws TypeError when the offer's fields have the wrong form or its public key isn't an ECDH P-256 key
 */
export async function encodePairingOffer(offer: PairingOffer): Promise<string>
{
    requireOffer('encodePairingOffer', offer);
    const point = new Uint8Array(await rawPublicKey(offer.publicKey).catch(() =>
    {
        throw new TypeError('encodePairingOffer: the public key is not an ECDH P-256 key');
    }));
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
 * The browser checks the public key when it imports it: Chromium, Firefox,
 * Safari and Node refuse a point that isn't on P-256.
 *
 * @throws TypeError when the text isn't an offer, has the wrong length, or holds a point the browser refuses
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
    return sealBytes(session.sendKey, bytesOf(plaintext), itemAad(session.requestId, itemId));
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
    return openBytes(session.receiveKey, bytes, itemAad(session.requestId, itemId));
}

// ---------- Internal ----------

async function generatePairingKeyPair(): Promise<CryptoKeyPair>
{
    // extractable: false applies to the private key; a public key can always be exported
    return crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
}

/**
 * The session's secrets, the same on both sides. The ECDH secret goes through
 * HKDF-SHA-256, salted with the offer's secret, once for each direction's key
 * and once for the code. Each info is a label of its own, then the request id
 * and both public keys' points, which have fixed lengths, so it splits only one
 * way. The bytes are imported as non-extractable keys, or sealed, at once.
 */
async function deriveSecrets(
    caller: 'completePairing' | 'acceptPairingOffer',
    offer: PairingOffer,
    privateKey: CryptoKey,
    accepterPublicKey: JsonWebKey
): Promise<{ offererKey: Uint8Array; accepterKey: Uint8Array; codeBits: Uint8Array }>
{
    requireOffer(caller, offer);
    const peerPublicKey = caller === 'completePairing' ? accepterPublicKey : offer.publicKey;
    const peer = await importPublicKeyFromJwk(peerPublicKey, 'ECDH').catch(() =>
    {
        throw new TypeError(`${caller}: the other side's public key is not an ECDH P-256 key`);
    });
    const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, privateKey, 256);
    // The ECDH secret lives briefly in memory here; JavaScript provides no reliable
    // way to zero it, but it is consumed at once as HKDF key material and never returned.
    const material = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveBits']);
    const salt = fromBase64Url(offer.secret);
    const context = concat([
        fromBase64Url(offer.requestId),
        new Uint8Array(await rawPublicKey(offer.publicKey)),
        new Uint8Array(await rawPublicKey(accepterPublicKey)),
    ]);
    const derive = async (label: string, length: number): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.deriveBits(
        { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: concat([new TextEncoder().encode(label), context]) as BufferSource },
        material,
        length * 8
    ));
    return {
        offererKey: await derive(KEY_LABEL + 'offerer', KEY_LENGTH),
        accepterKey: await derive(KEY_LABEL + 'accepter', KEY_LENGTH),
        codeBits: await derive(CODE_LABEL, CODE_BITS_LENGTH),
    };
}

/** An acceptance from its send key, receive key and code bits, in that order. */
async function makeAcceptance(requestId: string, plain: Uint8Array): Promise<PairingAcceptance>
{
    const receiveStart = KEY_LENGTH;
    const codeStart = receiveStart + KEY_LENGTH;
    const acceptance: PairingAcceptance = { requestId };
    acceptances.set(acceptance, {
        sendKey: await importAesKey(plain.slice(0, receiveStart)),
        receiveKey: await importAesKey(plain.slice(receiveStart, codeStart)),
        code: formatCode(plain.slice(codeStart)),
    });
    return acceptance;
}

/** 64 bits as six decimal digits. Reducing 64 bits mod 10⁶ leaves a bias far below one in a billion. */
function formatCode(bits: Uint8Array): string
{
    const value = new DataView(bits.buffer, bits.byteOffset, bits.byteLength).getBigUint64(0) % BigInt(10 ** CODE_DIGITS);
    return value.toString().padStart(CODE_DIGITS, '0');
}

/** IV ‖ AES-GCM(key, plaintext), with the AAD given. */
async function sealBytes(key: CryptoKey, plaintext: Uint8Array, aad: Uint8Array): Promise<ArrayBuffer>
{
    const { ciphertext, iv } = await seal(key, plaintext.slice().buffer, aad);
    return concat([iv, new Uint8Array(ciphertext)]).buffer as ArrayBuffer;
}

async function openBytes(key: CryptoKey, bytes: Uint8Array, aad: Uint8Array): Promise<ArrayBuffer>
{
    return unseal(key, bytes.slice(IV_LENGTH).buffer, bytes.slice(0, IV_LENGTH), aad);
}

async function rawPublicKey(publicKey: JsonWebKey): Promise<ArrayBuffer>
{
    const key = await importPublicKeyFromJwk(publicKey, 'ECDH');
    return crypto.subtle.exportKey('raw', key);
}

// The request id has a fixed length, so each AAD splits only one way
function itemAad(requestId: string, itemId: string): Uint8Array
{
    return new TextEncoder().encode(`${ITEM_LABEL}${requestId}:${itemId}`);
}

function proofAad(requestId: string): Uint8Array
{
    return new TextEncoder().encode(PROOF_LABEL + requestId);
}

function acceptanceAad(requestId: string): Uint8Array
{
    return new TextEncoder().encode(ACCEPTANCE_LABEL + requestId);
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
