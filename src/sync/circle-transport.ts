// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { JoinRequest } from '../core/index.js';
import type { EncodedSealed, EncodedSealedHistory, EncodedSealedMeta, EncodedWrappedAek } from './encoding.js';

/**
 * What a device says about itself in the device list. `CircleClient` seals it under the AEK before any transport sees
 * it, so only the circle's devices read it.
 */
export interface DeviceMeta
{
    name?: string | undefined;
    platform?: string | undefined;
}

/** A device in the circle, its name and platform opened with the AEK. */
export interface DeviceInfo extends DeviceMeta
{
    deviceId: string;
    registeredAt?: string | undefined;
}

/** A device in the circle, as the server lists it: its name and platform sealed, and when it joined. */
export interface StoredDevice
{
    deviceId: string;
    sealedMeta?: EncodedSealedMeta | undefined;
    registeredAt?: string | undefined;
}

/** What the founding device registers when it creates the circle. */
export interface NewCircle
{
    deviceId: string;
    /** SHA-256 of the raw AEK, base64. Only a rotation changes it: a server that lets it change otherwise allows key substitution. */
    aekCommitment: string;
    wrappedAek: EncodedWrappedAek;
    /** The device's name and platform, sealed under the AEK; undefined when it gives neither. */
    sealedMeta?: EncodedSealedMeta | undefined;
}

/** What a device hands over to replace the circle's AEK. */
export interface NewRotation
{
    /** The circle's generation after the rotation: the one it has, plus one. Any other is refused as a stale rotation. */
    generation: number;
    /** SHA-256 of the new raw AEK, base64. It replaces the circle's commitment, which only a rotation changes. */
    aekCommitment: string;
    /** The new AEK wrapped under the calling device's passphrase and Secret Key. */
    wrappedAek: EncodedWrappedAek;
    /** The calling device's name and platform, sealed under the new AEK; undefined keeps the ones stored. */
    sealedMeta?: EncodedSealedMeta | undefined;
    /** The AEKs the circle held before the new one, sealed under it. */
    sealedHistory: EncodedSealedHistory;
}

/** The circle's generation, and the AEKs it held before its current one, sealed under it. */
export interface CircleHistory
{
    /** How many times the circle's AEK was replaced: 0 for a circle never rotated. */
    generation: number;
    /** Undefined while the generation is 0. */
    sealedHistory?: EncodedSealedHistory | undefined;
}

/** A join request waiting for approval, as the server holds it. */
export interface PendingJoinRequest
{
    challengeId: string;
    request: JoinRequest;
    /** When the server received the request, in Unix milliseconds: the server's clock, never the request's own `createdAt`. */
    receivedAt: number;
}

/** Where a join request stands, as the joining device polls it. */
export type JoinStatus =
    | { status: 'pending' }
    | { status: 'authorized'; sealedAek: EncodedSealed; passphraseCheck: EncodedSealed }
    | { status: 'expired' }
    | { status: 'denied' };

/**
 * The app's side of the circle: its HTTP client, sign-in and routes. `CircleClient` holds the ceremony and every
 * cryptographic step; a transport only moves the encoded values to the server and back. Every method acts for the
 * signed-in user, and throws for an answer that isn't a success, except where it says it returns undefined.
 * `FetchCircleTransport` is one, for the circle routes of conseal-sync-spec.
 *
 * The methods only a member of the circle calls take `callerId`, the id of the device that calls, which
 * `CircleClient` passes. A server refuses a device its circle doesn't have, or revoked.
 */
export interface CircleTransport
{
    /** Registers the founding device and the AEK commitment. */
    createCircle(circle: NewCircle): Promise<void>;

    /** The account's AEK commitment, base64, or undefined when the account has no circle. */
    getCommitment(): Promise<string | undefined>;

    /** A device's wrapped AEK, or undefined when the server doesn't know the device or it was revoked. */
    getWrappedAek(deviceId: string): Promise<EncodedWrappedAek | undefined>;

    /**
     * Stores a device's wrapped AEK, and its name and platform sealed under the AEK: an undefined `sealedMeta` keeps
     * the ones stored. `challengeId` is set when the device joined through the ceremony, and the server consumes the
     * challenge; it is absent after a recovery.
     */
    saveWrappedAek(
        deviceId: string,
        wrappedAek: EncodedWrappedAek,
        sealedMeta: EncodedSealedMeta | undefined,
        challengeId?: string,
    ): Promise<void>;

    /** Posts a new device's join request. Returns its challenge and the account's AEK commitment. */
    createJoin(request: JoinRequest): Promise<{ challengeId: string; aekCommitment: string }>;

    getJoinStatus(challengeId: string): Promise<JoinStatus>;

    listPendingJoins(callerId: string): Promise<PendingJoinRequest[]>;

    /** Hands the joining device its sealed AEK and the sealed check of the approver's passphrase. */
    authorizeJoin(challengeId: string, sealedAek: EncodedSealed, passphraseCheck: EncodedSealed, callerId: string): Promise<void>;

    denyJoin(challengeId: string, callerId: string): Promise<void>;

    listDevices(callerId: string): Promise<StoredDevice[]>;

    revokeDevice(deviceId: string, callerId: string): Promise<void>;

    /**
     * Replaces the circle's AEK in one step: the commitment, the generation, the key history and the caller's wrapped
     * AEK and name, with every other device revoked and the join requests waiting deleted. Throws
     * `SyncTransportError` with `409 stale_rotation` when `rotation.generation` isn't the circle's plus one.
     */
    rotateCircle(rotation: NewRotation, callerId: string): Promise<void>;

    /** The circle's generation and its key history, for a device that holds the current AEK to open. */
    getHistory(callerId: string): Promise<CircleHistory>;
}
