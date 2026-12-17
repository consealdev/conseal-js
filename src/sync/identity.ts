// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { generateECDHKeyPair, generateECDSAKeyPair, importPublicKeyFromJwk } from '../core/index.js';
import { KeyringError } from './errors.js';
import { isPlainObject } from './values.js';

/**
 * The collection the contract reserves for the user's identity, and the engine's own: it holds one record for each
 * generation of the circle's key, the keyring, which carries the identity's key pairs to every device in the circle.
 * It is both the collection's name on the device and its id on the wire. Its leading `_` is the mark of the engine's
 * collections, which no app collection may use in either.
 */
export const KEYRING_COLLECTION = '_keyring';

/** What starts the name and the id of every collection that is the engine's own, and of no app collection. */
export const ENGINE_COLLECTION_PREFIX = '_';

/** The generation 0 keyring's fixed id: two devices that create it at once write the same record, so one push conflicts. */
export const KEYRING_RECORD_ID = '00000000-0000-4000-8000-000000000000';

/**
 * The id of the keyring for a generation of the circle's key: generation 0 has `KEYRING_RECORD_ID`, and generation n
 * the same id with n as 12 hex digits in its last group. It is fixed for the generation, so two devices that create it
 * at once write the same record. Each is written once: a rotation makes a new one, and the earlier ones stay.
 */
export function keyringRecordId(generation: number): string
{
    if (!Number.isInteger(generation) || generation < 0 || generation > 0xffffffffffff)
    {
        throw new RangeError('keyringRecordId: the generation isn\'t a whole number from 0 to 2^48 - 1.');
    }
    return `${KEYRING_RECORD_ID.slice(0, 24)}${generation.toString(16).padStart(12, '0')}`;
}

/** The generation a keyring record's id is for, or undefined for an id that `keyringRecordId` doesn't make. */
export function keyringGeneration(id: string): number | undefined
{
    const group = id.slice(KEYRING_RECORD_ID.length - 12);
    if (id.length !== KEYRING_RECORD_ID.length || !/^[0-9a-f]{12}$/.test(group)) return undefined;
    const generation = Number.parseInt(group, 16);
    return keyringRecordId(generation) === id ? generation : undefined;
}

export const KEYRING_SCHEMA_VERSION = 1;

/** The user's identity: the same key pairs on every device in their circle. The private keys can't be exported. */
export interface Identity extends IdentityPairs
{
    /** The generation of the circle's key this identity belongs to: 0 for a circle never rotated. */
    generation: number;
    /**
     * The identities of the earlier generations, newest first: a rotation of the circle's key gives a new identity,
     * and the old pairs stay, so a message sealed to an old public key still opens, and a signature made with an
     * old one still checks. Only those this device holds are listed.
     */
    past: PastIdentity[];
}

/** An identity of an earlier generation. */
export interface PastIdentity extends IdentityPairs
{
    generation: number;
}

/** The two key pairs of an identity. */
export interface IdentityPairs
{
    /** Messages to the user are sealed to `publicKey` with conseal's `sealMessage`, and opened with `unsealMessage`. */
    ecdh: CryptoKeyPair;
    /** Signs as the user with conseal's `sign`; `publicKey` checks a signature with `verify`. */
    ecdsa: CryptoKeyPair;
}

/** The keyring record's value: each key pair as its private JWK, which carries the public key too. */
export interface KeyringValue
{
    ecdh: JsonWebKey;
    ecdsa: JsonWebKey;
}

/** A new identity, as the keyring record's value. */
export async function newKeyring(): Promise<KeyringValue>
{
    const [ecdh, ecdsa] = await Promise.all([generateECDHKeyPair(), generateECDSAKeyPair()]);
    return { ecdh: await privateJwk(ecdh.privateKey), ecdsa: await privateJwk(ecdsa.privateKey) };
}

/**
 * The identity a keyring record's value holds.
 *
 * @throws KeyringError when the value doesn't hold a P-256 key pair for each.
 */
export async function openKeyring(value: object): Promise<IdentityPairs>
{
    const { ecdh, ecdsa } = value as Partial<KeyringValue>;
    try
    {
        return { ecdh: await keyPair(ecdh, 'ECDH', ['deriveKey']), ecdsa: await keyPair(ecdsa, 'ECDSA', ['sign']) };
    }
    catch (error)
    {
        throw new KeyringError('The keyring doesn\'t hold the identity\'s key pairs.', { cause: error });
    }
}

/** A private key as the contract's JWK: the curve, the public point and the private scalar, nothing else. */
async function privateJwk(key: CryptoKey): Promise<JsonWebKey>
{
    const { kty, crv, x, y, d } = await crypto.subtle.exportKey('jwk', key);
    return { kty, crv, x, y, d };
}

async function keyPair(jwk: JsonWebKey | undefined, algorithm: 'ECDH' | 'ECDSA', usages: KeyUsage[]): Promise<CryptoKeyPair>
{
    if (!isPlainObject(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.d !== 'string')
    {
        throw new TypeError(`The keyring's ${algorithm} key isn't a P-256 private key.`);
    }
    const { kty, crv, x, y, d } = jwk;
    return {
        privateKey: await crypto.subtle.importKey('jwk', { kty, crv, x, y, d }, { name: algorithm, namedCurve: 'P-256' }, false, usages),
        publicKey: await importPublicKeyFromJwk({ kty, crv, x, y }, algorithm),
    };
}
