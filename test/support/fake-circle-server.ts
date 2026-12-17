import type { JoinRequest } from '../../src/core/index.js';
import type {
    CircleHistory,
    CircleTransport,
    JoinStatus,
    NewCircle,
    NewRotation,
    PendingJoinRequest,
    StoredDevice,
} from '../../src/sync/circle-transport.js';
import type { EncodedSealed, EncodedSealedHistory, EncodedSealedMeta, EncodedWrappedAek } from '../../src/sync/encoding.js';
import { SyncTransportError } from '../../src/sync/errors.js';
import { rotationVerifier } from '../../src/sync/rotation-proof.js';

const JOIN_TTL_MS = 5 * 60 * 1000;

interface Device extends StoredDevice
{
    wrappedAek: EncodedWrappedAek;
    revoked: boolean;
}

interface Challenge
{
    deviceId: string;
    request: JoinRequest;
    receivedAt: number;
    status: 'pending' | 'authorized' | 'completed' | 'expired' | 'denied';
    sealedAek?: EncodedSealed;
    passphraseCheck?: EncodedSealed;
}

/**
 * One user's circle as an honest server keeps it, in memory, following conseal's circle API rules: the commitment
 * is written once and changes only by a rotation, which revokes every other device and waits for no one, a challenge
 * is authorized once and consumed once, requests expire by the server's clock, the last device can't be revoked, and
 * the routes only a member calls refuse a caller that isn't one.
 */
export class FakeCircleServer
{
    public commitment: string | undefined;
    /** What a rotation's proof is checked against: set when the circle is made, and by each rotation. */
    public rotationVerifier: string | undefined;
    /** How many times a rotation replaced the commitment. */
    public generation = 0;
    /** The earlier AEKs, sealed under the current one, once a rotation has made them. */
    public sealedHistory: EncodedSealedHistory | undefined;
    public readonly devices = new Map<string, Device>();
    public readonly challenges = new Map<string, Challenge>();
    /** Moves the server's clock, to expire requests. */
    public now = (): number => Date.now();

    /** A transport for one device of this server's user. */
    public transport(): CircleTransport
    {
        return new FakeCircleTransport(this);
    }

    /** Revokes a device, as another device of the circle would. */
    public revoke(deviceId: string): void
    {
        const device = this.devices.get(deviceId);
        if (device === undefined) throw new Error(`The server has no device ${deviceId}.`);
        device.revoked = true;
    }
}

class FakeCircleTransport implements CircleTransport
{
    private readonly _server: FakeCircleServer;

    constructor(server: FakeCircleServer)
    {
        this._server = server;
    }

    public async createCircle(circle: NewCircle): Promise<void>
    {
        if (this._server.commitment !== undefined) throw new Error('409: the circle exists.');
        this._server.commitment = circle.aekCommitment;
        this._server.rotationVerifier = circle.rotationVerifier;
        this._register(circle.deviceId, circle.wrappedAek, circle.sealedMeta);
    }

    public async getCommitment(): Promise<string | undefined>
    {
        return this._server.commitment;
    }

    public async getWrappedAek(deviceId: string): Promise<EncodedWrappedAek | undefined>
    {
        const device = this._server.devices.get(deviceId);
        return device && !device.revoked ? device.wrappedAek : undefined;
    }

    public async saveWrappedAek(
        deviceId: string,
        wrappedAek: EncodedWrappedAek,
        sealedMeta: EncodedSealedMeta | undefined,
        challengeId?: string,
    ): Promise<void>
    {
        if (challengeId !== undefined)
        {
            const challenge = this._server.challenges.get(challengeId);
            if (!challenge || challenge.status !== 'authorized' || challenge.deviceId !== deviceId)
            {
                throw new Error('403: the challenge doesn\'t authorize this device.');
            }
            challenge.status = 'completed';
            this._server.challenges.delete(challengeId);
        }
        if (this._server.devices.get(deviceId)?.revoked) throw new Error('403: the device is revoked.');
        this._register(deviceId, wrappedAek, sealedMeta);
    }

    public async createJoin(request: JoinRequest): Promise<{ challengeId: string; aekCommitment: string }>
    {
        if (this._server.commitment === undefined) throw new Error('400: the account has no circle.');
        const challengeId = crypto.randomUUID();
        this._server.challenges.set(challengeId, {
            deviceId: request.deviceId,
            request,
            receivedAt: this._server.now(),
            status: 'pending',
        });
        return { challengeId, aekCommitment: this._server.commitment };
    }

    public async getJoinStatus(challengeId: string): Promise<JoinStatus>
    {
        const challenge = this._challenge(challengeId);
        this._expire(challenge);
        switch (challenge.status)
        {
            case 'authorized':
                return {
                    status: 'authorized',
                    // authorizeJoin sets both in the same step that makes a challenge authorized.
                    sealedAek: challenge.sealedAek!,
                    passphraseCheck: challenge.passphraseCheck!,
                };
            case 'expired':
            case 'denied':
                return { status: challenge.status };
            default:
                return { status: 'pending' };
        }
    }

    public async listPendingJoins(callerId: string): Promise<PendingJoinRequest[]>
    {
        this._member(callerId);
        const pending: PendingJoinRequest[] = [];
        for (const [challengeId, challenge] of this._server.challenges)
        {
            this._expire(challenge);
            if (challenge.status === 'pending')
            {
                pending.push({ challengeId, request: challenge.request, receivedAt: challenge.receivedAt });
            }
        }
        return pending;
    }

    public async authorizeJoin(challengeId: string, sealedAek: EncodedSealed, passphraseCheck: EncodedSealed, callerId: string): Promise<void>
    {
        this._member(callerId);
        const challenge = this._challenge(challengeId);
        this._expire(challenge);
        if (challenge.status !== 'pending') throw new Error(`410: the challenge is ${challenge.status}.`);
        challenge.status = 'authorized';
        challenge.sealedAek = sealedAek;
        challenge.passphraseCheck = passphraseCheck;
    }

    public async denyJoin(challengeId: string, callerId: string): Promise<void>
    {
        this._member(callerId);
        const challenge = this._challenge(challengeId);
        if (challenge.status === 'pending') challenge.status = 'denied';
    }

    public async listDevices(callerId: string): Promise<StoredDevice[]>
    {
        this._member(callerId);
        return [...this._server.devices.values()]
            .filter(device => !device.revoked)
            .map(({ deviceId, sealedMeta, registeredAt }) => ({ deviceId, sealedMeta, registeredAt }));
    }

    public async revokeDevice(deviceId: string, callerId: string): Promise<void>
    {
        this._member(callerId);
        const device = this._server.devices.get(deviceId);
        if (!device) throw new Error('404: no such device.');
        const active = [...this._server.devices.values()].filter(candidate => !candidate.revoked);
        if (active.length === 1 && !device.revoked) throw new Error('400: the last active device can\'t be revoked.');
        device.revoked = true;
    }

    public async rotateCircle(rotation: NewRotation, callerId: string): Promise<void>
    {
        this._member(callerId);
        if (rotation.generation !== this._server.generation + 1)
        {
            throw new SyncTransportError(409, { code: 'stale_rotation' });
        }
        // Only a device that holds the current AEK makes the proof: being a member shows nothing about the key.
        if (await rotationVerifier(rotation.rotationProof) !== this._server.rotationVerifier)
        {
            throw new SyncTransportError(403, { code: 'invalid_rotation_proof' });
        }
        this._server.rotationVerifier = rotation.rotationVerifier;
        this._server.commitment = rotation.aekCommitment;
        this._server.generation = rotation.generation;
        this._server.sealedHistory = rotation.sealedHistory;
        this._register(callerId, rotation.wrappedAek, rotation.sealedMeta);
        for (const device of this._server.devices.values())
        {
            if (device.deviceId !== callerId) device.revoked = true;
        }
        this._server.challenges.clear();
    }

    public async getHistory(callerId: string): Promise<CircleHistory>
    {
        this._member(callerId);
        return { generation: this._server.generation, sealedHistory: this._server.sealedHistory };
    }

    /** Stores a device as the contract says: a save without a sealed name and platform keeps the ones stored. */
    private _register(deviceId: string, wrappedAek: EncodedWrappedAek, sealedMeta: EncodedSealedMeta | undefined): void
    {
        const existing = this._server.devices.get(deviceId);
        this._server.devices.set(deviceId, {
            deviceId,
            sealedMeta: sealedMeta ?? existing?.sealedMeta,
            registeredAt: existing?.registeredAt ?? new Date(this._server.now()).toISOString(),
            wrappedAek,
            revoked: false,
        });
    }

    /** Refuses a caller the circle doesn't have, or revoked, as a server does on the routes only a member calls. */
    private _member(callerId: string): void
    {
        const caller = this._server.devices.get(callerId);
        if (!caller) throw new SyncTransportError(403, { code: 'unknown_device' });
        if (caller.revoked) throw new SyncTransportError(403, { code: 'device_revoked' });
    }

    private _challenge(challengeId: string): Challenge
    {
        const challenge = this._server.challenges.get(challengeId);
        if (!challenge) throw new Error('404: no such challenge.');
        return challenge;
    }

    private _expire(challenge: Challenge): void
    {
        if (challenge.status === 'pending' && this._server.now() - challenge.receivedAt > JOIN_TTL_MS)
        {
            challenge.status = 'expired';
        }
    }
}
