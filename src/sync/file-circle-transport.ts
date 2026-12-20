// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { JoinRequest } from '../core/index.js';
import {
    commitmentOf,
    deviceFile,
    deviceOf,
    historyOf,
    idOf,
    passOver,
    staleRotation,
    unknownDevice,
    UUID,
    type CommitmentFile,
    type DeviceFile,
    type HistoryFile,
} from './circle-files.js';
import type {
    CircleHistory,
    CircleTransport,
    JoinStatus,
    NewCircle,
    NewRotation,
    PendingJoinRequest,
    StoredDevice,
} from './circle-transport.js';
import { historyFileStem, isRecord, jsonBytes, parseJsonBytes } from './cloud-files.js';
import type { EncodedSealed, EncodedSealedMeta, EncodedWrappedAek } from './encoding.js';
import { SyncProtocolError, SyncTransportError } from './errors.js';
import type { FileStore, StoredFile } from './file-store.js';

/** How long a join request waits for its answer: the ceremony's limit, as core's `authorizeJoin` keeps it. */
const JOIN_TTL_MS = 5 * 60 * 1000;

/** How long a join request's files stay after their last write, answered or not, before a device listing joins deletes them. */
const STALE_JOIN_MS = 2 * JOIN_TTL_MS;

const CHALLENGE_ID = /^[0-9a-f]{32}$/;
const REQUEST_FILE = /^([0-9a-f]{32})\.json$/;
const ANSWER_FILE = /^([0-9a-f]{32})\.answer\.json$/;

/** A commitment file's name: `commitment.json` for generation 0, and `commitment.<generation>.json` after a rotation. */
const COMMITMENT_FILE = /^commitment(?:\.([1-9][0-9]*))?\.json$/;

const ROOT = 'circle';

/** A join request's answer: the approval, with the AEK sealed for the joining device, or a denial. */
type JoinAnswer =
    | { status: 'denied' }
    | { status: 'authorized'; sealedAek: EncodedSealed; passphraseCheck: EncodedSealed };

/** A join request as the files hold it: the request, and its answer once one device has given it. */
interface JoinRead
{
    request: JoinRequest;
    requestFile: StoredFile;
    answer?: { value: JoinAnswer; file: StoredFile } | undefined;
}

/**
 * The part of a `CircleTransport` on the user's own storage that is the same on every storage: the circle is files in
 * `circle/`, which the devices read and write themselves.
 *
 * - `circle/commitment.json`: the AEK commitment, written once, as a new file. A rotation adds
 *   `circle/commitment.<generation>.json` the same way, and the circle's commitment is the file with the highest
 *   generation. The earlier ones stay: a rotation that is late can't make its file again.
 * - `circle/history/<commitment>.json`: the AEKs the circle held before the AEK with that commitment, sealed under it,
 *   with the generation it was written for. Each rotation attempt has a file of its own, named from its commitment, so
 *   an attempt that doesn't take can't write over the history of the one that did. A device that joins or recovers
 *   reads the one the circle's commitment names, and a rotation that took deletes the others.
 * - `circle/devices/<deviceId>.json`: a device's wrapped AEK, its name and platform sealed under the AEK, and when it
 *   joined. Revoking deletes it, and so does a rotation, for every device but the one that rotates.
 * - `circle/joins/<challengeId>.json`: a join request, written once. Its time is the storage's clock, the
 *   `serverReceivedAt` the ceremony takes, and it expires 5 minutes after it.
 * - `circle/joins/<challengeId>.answer.json`: the answer, written once, as a new file, so only one device answers a
 *   request. An approval starts a fresh 5 minutes for the joining device to finish. The joining device deletes both
 *   files once it has saved its key; a device listing joins deletes the ones left over.
 *
 * Nothing here is written over a file another device may have written meanwhile. A device file is replaced, and only by
 * the device it belongs to, and so is a history file, which only the rotation that names it writes.
 *
 * A device or join file that doesn't parse, such as one edited by hand, is left out of the listings, as the sync
 * transport passes over a record file that isn't a record's.
 *
 * A server keeps the circle's rules even against someone who has the user's sign-in; here the devices keep them, and
 * anyone who can write to the storage can rewrite the files. The verification codes cover the commitment, so a rewritten
 * commitment or join makes the join fail and hands out no key.
 *
 * Every method throws `SyncTransportError` for a request the circle's rules refuse, with the contract's status and code:
 * `409 circle_exists`, `404 no_circle`, `404 unknown_join`, `409 join_not_pending`, `410 join_expired`,
 * `409 join_not_authorized`, `403 join_mismatch`, `409 last_device`, `403 unknown_device` for a device whose file isn't
 * there when it rotates or reads the history, and `409 stale_rotation`. Revoking a device that is gone already succeeds,
 * so a retry is safe.
 */
export class FileCircleTransport implements CircleTransport
{
    private readonly _store: FileStore;

    protected constructor(store: FileStore)
    {
        this._store = store;
    }

    public async createCircle(circle: NewCircle): Promise<void>
    {
        const devicePath = this._devicePath(circle.deviceId);
        await this._store.put(devicePath, jsonBytes(deviceFile(circle.wrappedAek, circle.sealedMeta, undefined)));
        if (!await this._store.create(commitmentPath(0), jsonBytes(commitmentFile(circle.aekCommitment, 0))))
        {
            await this._store.delete(devicePath);
            throw new SyncTransportError(409, { code: 'circle_exists', message: 'The account has a circle already.' });
        }
    }

    public async getCommitment(): Promise<string | undefined>
    {
        return (await this._readCommitment())?.aekCommitment;
    }

    public async getWrappedAek(deviceId: string): Promise<EncodedWrappedAek | undefined>
    {
        return (await this._readDevice(deviceId))?.wrappedAek;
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
            const read = await this._readJoin(challengeId);
            if (read === undefined) throw new SyncTransportError(404, { code: 'unknown_join', message: 'There is no such join request.' });
            if (read.answer?.value.status !== 'authorized') throw new SyncTransportError(409, { code: 'join_not_authorized', message: 'The join request isn\'t approved.' });
            if (read.request.deviceId !== deviceId) throw new SyncTransportError(403, { code: 'join_mismatch', message: 'The join request is another device\'s.' });
            if (isExpired(read.answer.file)) throw joinExpired();
        }

        const existing = await this._readDevice(deviceId);
        const file = deviceFile(wrappedAek, sealedMeta ?? existing?.sealedMeta, existing?.registeredAt);
        await this._store.put(this._devicePath(deviceId), jsonBytes(file));
        if (challengeId !== undefined) await this._deleteJoin(challengeId);
    }

    public async createJoin(request: JoinRequest): Promise<{ challengeId: string; aekCommitment: string }>
    {
        const aekCommitment = (await this._readCommitment())?.aekCommitment;
        if (aekCommitment === undefined) throw noCircle();

        const challengeId = newChallengeId();
        await this._store.create(requestPath(challengeId), jsonBytes({ request }));
        return { challengeId, aekCommitment };
    }

    /** A request whose file is gone, deleted as left over or by someone else, reads as expired: there is nothing to answer. */
    public async getJoinStatus(challengeId: string): Promise<JoinStatus>
    {
        const read = await this._readJoin(challengeId);
        if (read === undefined) return { status: 'expired' };
        const { answer } = read;
        if (answer === undefined) return isExpired(read.requestFile) ? { status: 'expired' } : { status: 'pending' };
        if (answer.value.status === 'denied') return { status: 'denied' };
        // The approval wrote the answer, so its time is the approval's: the fresh 5 minutes to finish.
        if (isExpired(answer.file)) return { status: 'expired' };
        return { status: 'authorized', sealedAek: answer.value.sealedAek, passphraseCheck: answer.value.passphraseCheck };
    }

    public async listPendingJoins(): Promise<PendingJoinRequest[]>
    {
        const requests = new Map<string, StoredFile>();
        const answers = new Map<string, StoredFile>();
        for (const file of await this._store.list(`${ROOT}/joins`))
        {
            const requestId = REQUEST_FILE.exec(file.name)?.[1];
            if (requestId !== undefined) requests.set(requestId, file);
            const answerId = ANSWER_FILE.exec(file.name)?.[1];
            if (answerId !== undefined) answers.set(answerId, file);
        }

        const pending: PendingJoinRequest[] = [];
        for (const [challengeId, file] of requests)
        {
            const answer = answers.get(challengeId);
            if (ageOf(file) > STALE_JOIN_MS || (answer !== undefined && ageOf(answer) > STALE_JOIN_MS))
            {
                await this._deleteJoin(challengeId);
                continue;
            }
            if (answer !== undefined || isExpired(file)) continue;

            const request = await passOver(this._readRequest(challengeId));
            if (request !== undefined) pending.push({ challengeId, request, receivedAt: file.modified });
        }
        return pending.sort((a, b) => a.receivedAt - b.receivedAt);
    }

    public async authorizeJoin(challengeId: string, sealedAek: EncodedSealed, passphraseCheck: EncodedSealed): Promise<void>
    {
        await this._answer(challengeId, { status: 'authorized', sealedAek, passphraseCheck });
    }

    /** Denying a request that is answered already, or gone, changes nothing. */
    public async denyJoin(challengeId: string): Promise<void>
    {
        try
        {
            await this._answer(challengeId, { status: 'denied' });
        }
        catch (error)
        {
            if (!(error instanceof SyncTransportError) || !['unknown_join', 'join_not_pending', 'join_expired'].includes(error.code ?? '')) throw error;
        }
    }

    public async listDevices(): Promise<StoredDevice[]>
    {
        return this._devices();
    }

    /** Revoking a device that is gone already succeeds: with no server, a revoked device and one never seen look alike. */
    public async revokeDevice(deviceId: string): Promise<void>
    {
        const devices = await this._devices();
        if (devices.length === 1 && devices[0]?.deviceId === deviceId)
        {
            throw new SyncTransportError(409, { code: 'last_device', message: 'The circle\'s last device can\'t be revoked.' });
        }
        await this._store.delete(this._devicePath(deviceId));
    }

    /**
     * Replaces the circle's AEK. The files go in an order that a rotation cut short leaves safe to run again: the
     * history, then the commitment, which is the step that counts, then the caller's own device file, then the other
     * devices' files and the waiting joins, which go last, so no device is revoked by a rotation that didn't take. The
     * history has a file of its own for each attempt, so one that stops there writes over nothing. The commitment is a
     * new file for the generation, which is refused when another rotation made it first: that one is a
     * `409 stale_rotation`. A rotation sent again after it took, with the same commitment and generation, goes on from
     * the commitment.
     */
    public async rotateCircle(rotation: NewRotation, callerId: string): Promise<void>
    {
        const devicePath = this._devicePath(callerId);
        const own = await this._readDevice(callerId);
        if (own === undefined) throw unknownDevice();

        const commitment = await this._readCommitment();
        if (commitment === undefined) throw noCircle();

        const done = commitment.generation === rotation.generation && commitment.aekCommitment === rotation.aekCommitment;
        if (!done && commitment.generation + 1 !== rotation.generation) throw staleRotation();

        const history: HistoryFile = { generation: rotation.generation, sealedHistory: rotation.sealedHistory };
        const historyPath = this._historyPath(rotation.aekCommitment);
        await this._store.put(historyPath, jsonBytes(history));
        const next = jsonBytes(commitmentFile(rotation.aekCommitment, rotation.generation));
        if (!done && !await this._store.create(commitmentPath(rotation.generation), next)) throw staleRotation();
        await this._store.put(devicePath, jsonBytes(deviceFile(rotation.wrappedAek, rotation.sealedMeta ?? own.sealedMeta, own.registeredAt)));

        for (const device of await this._store.list(`${ROOT}/devices`))
        {
            const deviceId = idOf(device.name, UUID);
            if (deviceId !== undefined && deviceId !== callerId) await this._store.delete(this._devicePath(deviceId));
        }
        const joins = new Set<string>();
        for (const join of await this._store.list(`${ROOT}/joins`))
        {
            const challengeId = REQUEST_FILE.exec(join.name)?.[1] ?? ANSWER_FILE.exec(join.name)?.[1];
            if (challengeId !== undefined) joins.add(challengeId);
        }
        for (const challengeId of joins) await this._deleteJoin(challengeId);
        for (const earlier of await this._store.list(`${ROOT}/history`))
        {
            if (`${ROOT}/history/${earlier.name}` !== historyPath) await this._store.delete(`${ROOT}/history/${earlier.name}`);
        }
    }

    /**
     * The circle's generation, from its commitment file, and the history written for its commitment. Undefined when
     * there is none, as for a circle that was never rotated.
     */
    public async getHistory(callerId: string): Promise<CircleHistory>
    {
        if (await this._readDevice(callerId) === undefined) throw unknownDevice();
        const commitment = await this._readCommitment();
        if (commitment === undefined) throw noCircle();
        const { generation } = commitment;

        const bytes = await this._store.read(this._historyPath(commitment.aekCommitment));
        if (bytes === undefined) return { generation, sealedHistory: undefined };
        const history = historyOf(parseJsonBytes(bytes));
        if (history === undefined) throw new SyncProtocolError('The circle\'s history file holds no history.');
        return { generation, sealedHistory: history.generation === generation ? history.sealedHistory : undefined };
    }

    /**
     * Answers a pending request by creating its answer file, which is refused when it is there: a request another device
     * answered meanwhile isn't answered twice.
     */
    private async _answer(challengeId: string, answer: JoinAnswer): Promise<void>
    {
        const read = await this._readJoin(challengeId);
        if (read === undefined) throw new SyncTransportError(404, { code: 'unknown_join', message: 'There is no such join request.' });
        if (read.answer !== undefined) throw notPending();
        if (isExpired(read.requestFile)) throw joinExpired();

        if (!await this._store.create(answerPath(challengeId), jsonBytes(answer))) throw notPending();
    }

    /** The circle's devices. A device file that doesn't parse is left out. */
    private async _devices(): Promise<StoredDevice[]>
    {
        const devices: StoredDevice[] = [];
        for (const file of await this._store.list(`${ROOT}/devices`))
        {
            const deviceId = idOf(file.name, UUID);
            if (deviceId === undefined) continue;
            const device = await passOver(this._readDevice(deviceId));
            if (device !== undefined) devices.push({ deviceId, sealedMeta: device.sealedMeta, registeredAt: device.registeredAt });
        }
        return devices;
    }

    /** The circle's commitment: the file of the highest generation, or undefined when the circle has none. */
    private async _readCommitment(): Promise<CommitmentFile | undefined>
    {
        let newest: number | undefined;
        for (const file of await this._store.list(ROOT))
        {
            const match = COMMITMENT_FILE.exec(file.name);
            if (match === null) continue;
            const generation = match[1] === undefined ? 0 : Number(match[1]);
            if (Number.isSafeInteger(generation) && (newest === undefined || generation > newest)) newest = generation;
        }
        if (newest === undefined) return undefined;

        const bytes = await this._store.read(commitmentPath(newest));
        if (bytes === undefined) return undefined;
        const commitment = commitmentOf(parseJsonBytes(bytes));
        if (commitment?.generation !== newest) throw new SyncProtocolError('The circle\'s commitment file holds no commitment for its generation.');
        return commitment;
    }

    /** A join request and its answer, or undefined when the request's file is gone. */
    private async _readJoin(challengeId: string): Promise<JoinRead | undefined>
    {
        const requestFile = await this._store.stat(requestPath(challengeId));
        if (requestFile === undefined) return undefined;
        const request = await this._readRequest(challengeId);
        if (request === undefined) return undefined;

        const answerFile = await this._store.stat(answerPath(challengeId));
        if (answerFile === undefined) return { request, requestFile };
        const bytes = await this._store.read(answerPath(challengeId));
        if (bytes === undefined) return { request, requestFile };
        const value = answerOf(parseJsonBytes(bytes));
        if (value === undefined) throw new SyncProtocolError('A join request\'s answer file holds no answer.');
        return { request, requestFile, answer: { value, file: answerFile } };
    }

    /** A join request's file, or undefined when there is none. */
    private async _readRequest(challengeId: string): Promise<JoinRequest | undefined>
    {
        const bytes = await this._store.read(requestPath(challengeId));
        if (bytes === undefined) return undefined;
        const file = parseJsonBytes(bytes);
        if (!isRecord(file) || !isRecord(file['request'])) throw new SyncProtocolError('A join request\'s file holds no request.');
        return file['request'] as unknown as JoinRequest;
    }

    /** A device's file, or undefined when there is none. */
    private async _readDevice(deviceId: string): Promise<DeviceFile | undefined>
    {
        const bytes = await this._store.read(this._devicePath(deviceId));
        if (bytes === undefined) return undefined;
        const device = deviceOf(parseJsonBytes(bytes));
        if (device === undefined) throw new SyncProtocolError(`Device ${deviceId}'s file holds no wrapped AEK.`);
        return device;
    }

    /** Deletes a join request's files. */
    private async _deleteJoin(challengeId: string): Promise<void>
    {
        await this._store.delete(requestPath(challengeId));
        await this._store.delete(answerPath(challengeId));
    }

    private _historyPath(aekCommitment: string): string
    {
        const stem = historyFileStem(aekCommitment);
        if (stem === undefined) throw new SyncProtocolError('The circle\'s commitment isn\'t the base64 of 32 bytes.');
        return `${ROOT}/history/${stem}.json`;
    }

    private _devicePath(deviceId: string): string
    {
        if (!UUID.test(deviceId)) throw new SyncTransportError(400, { code: 'invalid_request', message: 'A device id is a UUID in lowercase.' });
        return `${ROOT}/devices/${deviceId}.json`;
    }
}

function commitmentPath(generation: number): string
{
    return `${ROOT}/${generation === 0 ? 'commitment.json' : `commitment.${generation}.json`}`;
}

function requestPath(challengeId: string): string
{
    return `${ROOT}/joins/${checkedChallengeId(challengeId)}.json`;
}

function answerPath(challengeId: string): string
{
    return `${ROOT}/joins/${checkedChallengeId(challengeId)}.answer.json`;
}

function checkedChallengeId(challengeId: string): string
{
    if (!CHALLENGE_ID.test(challengeId)) throw new SyncTransportError(400, { code: 'invalid_request', message: 'A challenge id is 32 hex digits.' });
    return challengeId;
}

/** A challenge id as the contract has it: 128 random bits in lowercase hex. */
function newChallengeId(): string
{
    return [...crypto.getRandomValues(new Uint8Array(16))].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

function noCircle(): SyncTransportError
{
    return new SyncTransportError(404, { code: 'no_circle', message: 'The account has no circle.' });
}

function joinExpired(): SyncTransportError
{
    return new SyncTransportError(410, { code: 'join_expired', message: 'The join request has expired.' });
}

function notPending(): SyncTransportError
{
    return new SyncTransportError(409, { code: 'join_not_pending', message: 'The join request is answered already.' });
}

/** How long ago the storage received the file's last write, by this device's clock. */
function ageOf(file: StoredFile): number
{
    return Date.now() - file.modified;
}

function isExpired(file: StoredFile): boolean
{
    return ageOf(file) > JOIN_TTL_MS;
}

function commitmentFile(aekCommitment: string, generation: number): CommitmentFile
{
    return { aekCommitment, generation };
}

function answerOf(value: unknown): JoinAnswer | undefined
{
    if (!isRecord(value)) return undefined;
    if (value['status'] === 'denied') return { status: 'denied' };
    if (value['status'] !== 'authorized' || !isRecord(value['sealedAek']) || !isRecord(value['passphraseCheck'])) return undefined;
    return {
        status: 'authorized',
        sealedAek: value['sealedAek'] as unknown as EncodedSealed,
        passphraseCheck: value['passphraseCheck'] as unknown as EncodedSealed,
    };
}
