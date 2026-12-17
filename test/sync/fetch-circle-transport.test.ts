import type { JoinRequest } from '../../src/core/index.js';
import { describe, expect, it } from 'vitest';
import { CircleClient } from '../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../src/sync/circle-store.js';
import type { CircleTransport } from '../../src/sync/circle-transport.js';
import type { EncodedSealed, EncodedSealedHistory, EncodedSealedMeta, EncodedWrappedAek } from '../../src/sync/encoding.js';
import { DeviceNotRegisteredError, SyncProtocolError, SyncTransportError } from '../../src/sync/errors.js';
import { FetchCircleTransport } from '../../src/sync/fetch-circle-transport.js';
import { errorAnswer, stubFetch, type SentRequest, type StubAnswer, type StubFetch } from '../support/stub-fetch.js';

const BASE = 'https://api.test/circle';
const DEVICE = '6f1d2c3b-4a5e-4f60-8b7c-9d0e1f2a3b4c';
/** The device that calls the routes only a member calls. */
const CALLER = 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d';
const CHALLENGE = '4c8e1a2b3d5f47a69b0c1d2e3f4a5b6c';
const COMMITMENT = 'n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=';
const PROOF = 'cHJvb2YtcHJvb2YtcHJvb2YtcHJvb2YtcHJvb2YtMTI=';
const VERIFIER = 'dmVyaWZpZXItdmVyaWZpZXItdmVyaWZpZXItMTIzNDU=';

const WRAPPED: EncodedWrappedAek = { wrappedKey: 'd3JhcHBlZA==', salt: 'c2FsdA==' };
const PUBLIC_KEY: JsonWebKey = { kty: 'EC', crv: 'P-256', x: 'eA', y: 'eQ' };
const SEALED: EncodedSealed = { ciphertext: 'c2VhbGVk', iv: 'aXY=', ephemeralPublicKey: PUBLIC_KEY };
const SEALED_META: EncodedSealedMeta = { ciphertext: 'bmFtZQ==', iv: 'aXY=' };
const SEALED_HISTORY: EncodedSealedHistory = { ciphertext: 'aGlzdG9yeQ==', iv: 'aXY=' };
const REQUEST: JoinRequest = { deviceId: DEVICE, ephemeralPublicKey: PUBLIC_KEY, createdAt: '2026-10-14T12:00:00.000Z' };

function transport(answer: (request: SentRequest) => StubAnswer): { transport: FetchCircleTransport; stub: StubFetch }
{
    const stub = stubFetch(answer);
    return { transport: new FetchCircleTransport({ baseUrl: BASE, fetch: stub.fetch }), stub };
}

/**
 * Every method of the transport, with the request it sends and an answer the contract allows. `member` marks the
 * routes only a member calls, which name the calling device.
 */
const ROUTES: Record<string, { call: (t: CircleTransport) => Promise<unknown>; sends: string; body?: unknown; answer: StubAnswer; member?: true }> = {
    createCircle: {
        call: t => t.createCircle({ deviceId: DEVICE, aekCommitment: COMMITMENT, wrappedAek: WRAPPED, rotationVerifier: VERIFIER, sealedMeta: SEALED_META }),
        sends: `POST ${BASE}`,
        body: { deviceId: DEVICE, aekCommitment: COMMITMENT, wrappedAek: WRAPPED, rotationVerifier: VERIFIER, sealedMeta: SEALED_META },
        answer: { status: 204 },
    },
    getCommitment: {
        call: t => t.getCommitment(),
        sends: `GET ${BASE}`,
        answer: { status: 200, body: { aekCommitment: COMMITMENT } },
    },
    getWrappedAek: {
        call: t => t.getWrappedAek(DEVICE),
        sends: `GET ${BASE}/devices/${DEVICE}/wrapped-aek`,
        answer: { status: 200, body: { wrappedAek: WRAPPED } },
    },
    saveWrappedAek: {
        call: t => t.saveWrappedAek(DEVICE, WRAPPED, SEALED_META, CHALLENGE),
        sends: `PUT ${BASE}/devices/${DEVICE}/wrapped-aek`,
        body: { wrappedAek: WRAPPED, sealedMeta: SEALED_META, challengeId: CHALLENGE },
        answer: { status: 204 },
    },
    createJoin: {
        call: t => t.createJoin(REQUEST),
        sends: `POST ${BASE}/joins`,
        body: REQUEST,
        answer: { status: 201, body: { challengeId: CHALLENGE, aekCommitment: COMMITMENT, expiresAt: '2026-10-14T12:05:00Z' } },
    },
    getJoinStatus: {
        call: t => t.getJoinStatus(CHALLENGE),
        sends: `GET ${BASE}/joins/${CHALLENGE}`,
        answer: { status: 200, body: { status: 'pending' } },
    },
    listPendingJoins: {
        call: t => t.listPendingJoins(CALLER),
        sends: `GET ${BASE}/joins`,
        answer: { status: 200, body: { joins: [] } },
        member: true,
    },
    authorizeJoin: {
        call: t => t.authorizeJoin(CHALLENGE, SEALED, SEALED, CALLER),
        sends: `POST ${BASE}/joins/${CHALLENGE}/authorize`,
        body: { sealedAek: SEALED, passphraseCheck: SEALED },
        answer: { status: 204 },
        member: true,
    },
    denyJoin: {
        call: t => t.denyJoin(CHALLENGE, CALLER),
        sends: `POST ${BASE}/joins/${CHALLENGE}/deny`,
        answer: { status: 204 },
        member: true,
    },
    listDevices: {
        call: t => t.listDevices(CALLER),
        sends: `GET ${BASE}/devices`,
        answer: { status: 200, body: { devices: [] } },
        member: true,
    },
    revokeDevice: {
        call: t => t.revokeDevice(DEVICE, CALLER),
        sends: `DELETE ${BASE}/devices/${DEVICE}`,
        answer: { status: 204 },
        member: true,
    },
    rotateCircle: {
        call: t => t.rotateCircle({ generation: 1, aekCommitment: COMMITMENT, wrappedAek: WRAPPED, rotationProof: PROOF, rotationVerifier: VERIFIER, sealedMeta: SEALED_META, sealedHistory: SEALED_HISTORY }, CALLER),
        sends: `POST ${BASE}/rotation`,
        body: { generation: 1, aekCommitment: COMMITMENT, wrappedAek: WRAPPED, rotationProof: PROOF, rotationVerifier: VERIFIER, sealedMeta: SEALED_META, sealedHistory: SEALED_HISTORY },
        answer: { status: 204 },
        member: true,
    },
    getHistory: {
        call: t => t.getHistory(CALLER),
        sends: `GET ${BASE}/history`,
        answer: { status: 200, body: { generation: 1, sealedHistory: SEALED_HISTORY } },
        member: true,
    },
};

const MEMBER_ROUTES = Object.keys(ROUTES).filter(name => ROUTES[name]?.member);
const OTHER_ROUTES = Object.keys(ROUTES).filter(name => !ROUTES[name]?.member);

function route(name: string): (typeof ROUTES)[string]
{
    const found = ROUTES[name];
    if (!found) throw new Error(`No route ${name} in the test table.`);
    return found;
}

describe('FetchCircleTransport', () => {
    it.each(Object.keys(ROUTES))('sends %s to its route', async name => {
        const { call, sends, body, answer } = route(name);
        const { transport: t, stub } = transport(() => answer);

        await call(t);

        expect(stub.sent.map(r => `${r.method} ${r.url}`)).toEqual([sends]);
        expect(stub.sent[0]?.body).toEqual(body);
    });

    it.each(MEMBER_ROUTES)('names the calling device in Conseal-Device-Id on %s', async name => {
        const { call, answer } = route(name);
        const { transport: t, stub } = transport(() => answer);

        await call(t);

        expect(stub.sent[0]?.headers['Conseal-Device-Id']).toBe(CALLER);
    });

    it.each(OTHER_ROUTES)('names no device on %s, which a device calls before it is a member or names it already', async name => {
        const { call, answer } = route(name);
        const { transport: t, stub } = transport(() => answer);

        await call(t);

        expect(stub.sent[0]?.headers).not.toHaveProperty('Conseal-Device-Id');
    });

    it('reads the commitment', async () => {
        const { transport: t } = transport(() => ({ status: 200, body: { aekCommitment: COMMITMENT } }));

        expect(await t.getCommitment()).toBe(COMMITMENT);
    });

    it('reads no commitment for an account with no circle', async () => {
        const { transport: t } = transport(() => errorAnswer(404, 'no_circle'));

        expect(await t.getCommitment()).toBeUndefined();
    });

    it('throws a 404 without no_circle, such as from a wrong base URL, rather than offering setup', async () => {
        const { transport: t } = transport(() => ({ status: 404, body: 'Not Found' }));

        await expect(t.getCommitment()).rejects.toMatchObject({ status: 404, code: undefined });
    });

    it('reads the circle\'s generation and its sealed key history', async () => {
        const { transport: t } = transport(() => ({ status: 200, body: { generation: 2, sealedHistory: SEALED_HISTORY } }));

        expect(await t.getHistory(CALLER)).toEqual({ generation: 2, sealedHistory: SEALED_HISTORY });
    });

    it('reads no sealed history for a circle that was never rotated', async () => {
        const { transport: t } = transport(() => ({ status: 200, body: { generation: 0, sealedHistory: null } }));

        expect(await t.getHistory(CALLER)).toEqual({ generation: 0, sealedHistory: undefined });
    });

    it.each<[string, unknown]>([
        ['no generation', { sealedHistory: SEALED_HISTORY }],
        ['a generation that isn\'t a whole number', { generation: 1.5, sealedHistory: SEALED_HISTORY }],
        ['a negative generation', { generation: -1 }],
        ['a history that isn\'t an object', { generation: 1, sealedHistory: 'sealed' }],
    ])('throws a SyncProtocolError for a history with %s', async (_, body) => {
        const { transport: t } = transport(() => ({ status: 200, body }));

        await expect(t.getHistory(CALLER)).rejects.toThrow(SyncProtocolError);
    });

    it('leaves the sealed name out of a rotation that has none', async () => {
        const { transport: t, stub } = transport(() => ({ status: 204 }));

        await t.rotateCircle({ generation: 3, aekCommitment: COMMITMENT, wrappedAek: WRAPPED, rotationProof: PROOF, rotationVerifier: VERIFIER, sealedHistory: SEALED_HISTORY }, CALLER);

        expect(stub.sent[0]?.body).toStrictEqual({ generation: 3, aekCommitment: COMMITMENT, wrappedAek: WRAPPED, rotationProof: PROOF, rotationVerifier: VERIFIER, sealedHistory: SEALED_HISTORY });
    });

    it('reads a device\'s wrapped AEK', async () => {
        const { transport: t } = transport(() => ({ status: 200, body: { wrappedAek: WRAPPED } }));

        expect(await t.getWrappedAek(DEVICE)).toEqual(WRAPPED);
    });

    it.each<[number, string]>([
        [404, 'unknown_device'],
        [403, 'device_revoked'],
    ])('reads no wrapped AEK for a device the server answers %i %s', async (status, code) => {
        const { transport: t } = transport(() => errorAnswer(status, code));

        expect(await t.getWrappedAek(DEVICE)).toBeUndefined();
    });

    it('leaves challengeId and the sealed name out of a save that has neither', async () => {
        const { transport: t, stub } = transport(() => ({ status: 204 }));

        await t.saveWrappedAek(DEVICE, WRAPPED, undefined);

        expect(stub.sent[0]?.body).toStrictEqual({ wrappedAek: WRAPPED });
    });

    it('returns the challenge and the commitment of a new join', async () => {
        const { transport: t } = transport(() => route('createJoin').answer);

        expect(await t.createJoin(REQUEST)).toEqual({ challengeId: CHALLENGE, aekCommitment: COMMITMENT });
    });

    it('reads an authorized join with the sealed AEK and the passphrase check', async () => {
        const { transport: t } = transport(() => ({ status: 200, body: { status: 'authorized', sealedAek: SEALED, passphraseCheck: SEALED } }));

        expect(await t.getJoinStatus(CHALLENGE)).toEqual({ status: 'authorized', sealedAek: SEALED, passphraseCheck: SEALED });
    });

    it.each(['pending', 'expired', 'denied'])('reads a %s join as its status alone', async status => {
        const { transport: t } = transport(() => ({ status: 200, body: { status, sealedAek: null, passphraseCheck: null } }));

        expect(await t.getJoinStatus(CHALLENGE)).toEqual({ status });
    });

    it.each<[string, unknown]>([
        ['a status the contract doesn\'t have', { status: 'approved' }],
        ['an authorized join without its sealed AEK', { status: 'authorized' }],
        ['an authorized join without its passphrase check', { status: 'authorized', sealedAek: SEALED }],
    ])('throws a SyncProtocolError for %s', async (_, body) => {
        const { transport: t } = transport(() => ({ status: 200, body }));

        await expect(t.getJoinStatus(CHALLENGE)).rejects.toThrow(SyncProtocolError);
    });

    it('lists the waiting joins with the server\'s receipt time in Unix milliseconds', async () => {
        const join = { challengeId: CHALLENGE, request: REQUEST, receivedAt: '2026-10-14T12:00:01Z', expiresAt: '2026-10-14T12:05:01Z' };
        const { transport: t } = transport(() => ({ status: 200, body: { joins: [join] } }));

        expect(await t.listPendingJoins(CALLER)).toEqual([{ challengeId: CHALLENGE, request: REQUEST, receivedAt: Date.UTC(2026, 9, 14, 12, 0, 1) }]);
    });

    it('throws a SyncProtocolError for a join whose receipt time isn\'t a date', async () => {
        const join = { challengeId: CHALLENGE, request: REQUEST, receivedAt: 'soon' };
        const { transport: t } = transport(() => ({ status: 200, body: { joins: [join] } }));

        await expect(t.listPendingJoins(CALLER)).rejects.toThrow(SyncProtocolError);
    });

    it('lists the devices with their sealed names, leaving out a device that sealed none', async () => {
        const devices = [
            { deviceId: DEVICE, sealedMeta: SEALED_META, registeredAt: '2026-10-14T12:00:00Z' },
            { deviceId: 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d', sealedMeta: null, registeredAt: '2026-10-14T12:01:00Z' },
        ];
        const { transport: t } = transport(() => ({ status: 200, body: { devices } }));

        expect(await t.listDevices(CALLER)).toEqual([
            { deviceId: DEVICE, sealedMeta: SEALED_META, registeredAt: '2026-10-14T12:00:00Z' },
            { deviceId: 'a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d', registeredAt: '2026-10-14T12:01:00Z' },
        ]);
    });

    it.each<[string, number, string]>([
        ['createCircle', 400, 'invalid_request'],
        ['createCircle', 409, 'circle_exists'],
        ['getCommitment', 401, 'unauthenticated'],
        ['revokeDevice', 404, 'unknown_device'],
        ['revokeDevice', 409, 'last_device'],
        ['saveWrappedAek', 403, 'device_revoked'],
        ['saveWrappedAek', 403, 'join_mismatch'],
        ['saveWrappedAek', 404, 'unknown_join'],
        ['saveWrappedAek', 409, 'join_not_authorized'],
        ['saveWrappedAek', 410, 'join_expired'],
        ['createJoin', 404, 'no_circle'],
        ['createJoin', 409, 'device_registered'],
        ['getJoinStatus', 404, 'unknown_join'],
        ['authorizeJoin', 409, 'join_not_pending'],
        ['authorizeJoin', 410, 'join_expired'],
        ['denyJoin', 409, 'join_not_pending'],
        ['listDevices', 429, 'rate_limited'],
        ['listDevices', 403, 'unknown_device'],
        ['revokeDevice', 403, 'device_revoked'],
        ['authorizeJoin', 403, 'device_revoked'],
        ['rotateCircle', 409, 'stale_rotation'],
        ['rotateCircle', 400, 'invalid_request'],
        ['rotateCircle', 403, 'device_revoked'],
        ['getHistory', 403, 'device_revoked'],
        ['getHistory', 404, 'no_circle'],
    ])('throws %s answering %i %s as a SyncTransportError', async (name, status, code) => {
        const { transport: t } = transport(() => errorAnswer(status, code));

        const error = await route(name).call(t).catch((e: unknown) => e);

        expect(error).toBeInstanceOf(SyncTransportError);
        expect(error).toMatchObject({ status, code });
    });

    it.each(Object.keys(ROUTES))('throws a rate-limited %s with its Retry-After', async name => {
        const { transport: t } = transport(() => errorAnswer(429, 'rate_limited', { 'Retry-After': '5' }));

        await expect(route(name).call(t)).rejects.toMatchObject({ status: 429, code: 'rate_limited', retryAfter: 5 });
    });
});

describe('CircleClient on FetchCircleTransport', () => {
    it('finds a device the server revoked no longer registered', async () => {
        const { transport: t, stub } = transport(() => errorAnswer(403, 'device_revoked'));
        const store = new MemoryCircleStore();
        await store.put('deviceId', DEVICE);
        const circle = new CircleClient({ transport: t, store });

        expect(await circle.isRegistered()).toBe(false);
        expect(stub.sent.map(r => r.url)).toEqual([`${BASE}/devices/${DEVICE}/wrapped-aek`]);
    });

    it('rejects revoking the last device with the server\'s last_device error', async () => {
        const { transport: t } = transport(() => errorAnswer(409, 'last_device'));
        const store = new MemoryCircleStore();
        await store.put('deviceId', DEVICE);
        const circle = new CircleClient({ transport: t, store });

        await expect(circle.revokeDevice(DEVICE)).rejects.toMatchObject({ status: 409, code: 'last_device' });
    });

    it('names this device when it revokes another', async () => {
        const { transport: t, stub } = transport(() => ({ status: 204 }));
        const store = new MemoryCircleStore();
        await store.put('deviceId', CALLER);
        const circle = new CircleClient({ transport: t, store });

        await circle.revokeDevice(DEVICE);

        expect(stub.sent[0]?.headers['Conseal-Device-Id']).toBe(CALLER);
    });

    it.each<[string, (circle: CircleClient) => Promise<unknown>]>([
        ['revokeDevice', circle => circle.revokeDevice(DEVICE)],
        ['denyJoin', circle => circle.denyJoin(CHALLENGE)],
    ])('throws DeviceNotRegisteredError from %s on a device with no id, sending nothing', async (_, call) => {
        const { transport: t, stub } = transport(() => ({ status: 204 }));
        const circle = new CircleClient({ transport: t, store: new MemoryCircleStore() });

        await expect(call(circle)).rejects.toThrow(DeviceNotRegisteredError);
        expect(stub.sent).toEqual([]);
    });
});
