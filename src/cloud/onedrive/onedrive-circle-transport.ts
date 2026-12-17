// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { JoinRequest } from '../../core/index.js';
import { historyFileStem, isRecord, jsonBytes, parseJsonBytes } from '../../sync/cloud-files.js';
import type {
    CircleHistory,
    CircleTransport,
    JoinStatus,
    NewCircle,
    NewRotation,
    PendingJoinRequest,
    StoredDevice,
} from '../../sync/circle-transport.js';
import type { EncodedSealed, EncodedSealedHistory, EncodedSealedMeta, EncodedWrappedAek } from '../../sync/encoding.js';
import { SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import { checkedFolder, isConflict, OneDriveClient, type OneDriveFile } from './onedrive-client.js';
import type { OneDriveTransportOptions } from './onedrive-sync-transport.js';

/** How long a join request waits for its answer: the ceremony's limit, as core's `authorizeJoin` keeps it. */
const JOIN_TTL_MS = 5 * 60 * 1000;

/** How long a join request's files stay after their last write, answered or not, before a device listing joins deletes them. */
const STALE_JOIN_MS = 2 * JOIN_TTL_MS;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const CHALLENGE_ID = /^[0-9a-f]{32}$/;
const REQUEST_FILE = /^([0-9a-f]{32})\.json$/;
const ANSWER_FILE = /^([0-9a-f]{32})\.answer\.json$/;

/** A commitment file's name: `commitment.json` for generation 0, and `commitment.<generation>.json` after a rotation. */
const COMMITMENT_FILE = /^commitment(?:\.([1-9][0-9]*))?\.json$/;

/** A device's file: its wrapped AEK, its name and platform sealed under the AEK, and when it joined. */
interface DeviceFile
{
    wrappedAek: EncodedWrappedAek;
    sealedMeta?: EncodedSealedMeta | undefined;
    registeredAt?: string | undefined;
}

/** A commitment file: the circle's AEK commitment, and its generation, which the file's name gives too. */
interface CommitmentFile
{
    aekCommitment: string;
    generation: number;
}

/** A history file: the sealed earlier AEKs, and the generation of the circle they were written for. */
interface HistoryFile
{
    generation: number;
    sealedHistory: EncodedSealedHistory;
}

/** A join request's answer: the approval, with the AEK sealed for the joining device, or a denial. */
type JoinAnswer =
    | { status: 'denied' }
    | { status: 'authorized'; sealedAek: EncodedSealed; passphraseCheck: EncodedSealed };

/** A join request as the files hold it: the request, and its answer once one device has given it. */
interface JoinRead
{
    request: JoinRequest;
    requestFile: OneDriveFile;
    answer?: { value: JoinAnswer; file: OneDriveFile } | undefined;
}

/**
 * A `CircleTransport` on the user's own OneDrive, with no server: the circle is files in `circle/` in the app's folder,
 * which the devices read and write with the user's own access token.
 *
 * - `circle/commitment.json`: the AEK commitment, written once, as a new file that OneDrive refuses to write over. A
 *   rotation adds `circle/commitment.<generation>.json` the same way, and the circle's commitment is the file with the
 *   highest generation. The earlier ones stay: a rotation that is late can't make its file again.
 * - `circle/history/<commitment>.json`: the AEKs the circle held before the AEK with that commitment, sealed under it,
 *   with the generation it was written for. Each rotation attempt has a file of its own, named from its commitment, so
 *   an attempt that doesn't take can't write over the history of the one that did. A device that joins or recovers
 *   reads the one the circle's commitment names, and a rotation that took deletes the others.
 * - `circle/devices/<deviceId>.json`: a device's wrapped AEK, its name and platform sealed under the AEK, and when it
 *   joined. Revoking deletes it, and so does a rotation, for every device but the one that rotates.
 * - `circle/joins/<challengeId>.json`: a join request, written once. Its time is OneDrive's clock, the
 *   `serverReceivedAt` the ceremony takes, and it expires 5 minutes after it.
 * - `circle/joins/<challengeId>.answer.json`: the answer, written once, as a new file OneDrive refuses to write over,
 *   so only one device answers a request. An approval starts a fresh 5 minutes for the joining device to finish. The
 *   joining device deletes both files once it has saved its key; a device listing joins deletes the ones left over.
 *
 * Nothing here is written over a file another device may have written meanwhile: OneDrive's check on a file's version
 * isn't all-or-nothing, and a refusal to create a file that is there is. A device file is replaced, and only by the device
 * it belongs to, and so is a history file, which only the rotation that names it writes.
 *
 * A device or join file that doesn't parse, such as one edited by hand, is left out of the listings, as the sync
 * transport passes over a record file that isn't a record's.
 *
 * A server keeps the circle's rules even against someone who has the user's sign-in; here the devices keep them, and
 * anyone with the Microsoft login can rewrite the files. The verification codes cover the commitment, so a rewritten
 * commitment or join makes the join fail and hands out no key. Nothing refuses a revoked device: it keeps the access
 * its sign-ins to Microsoft give it, and the AEK it holds, until the user cuts every one of them.
 *
 * Every method throws `SyncTransportError` for an answer that isn't a success, and for a request the circle's rules
 * refuse, with the contract's status and code: `409 circle_exists`, `404 no_circle`, `404 unknown_join`,
 * `409 join_not_pending`, `410 join_expired`, `409 join_not_authorized`, `403 join_mismatch`, `409 last_device`,
 * `403 unknown_device` for a device whose file isn't there when it rotates or reads the history, and
 * `409 stale_rotation`.
 * Revoking a device that is gone already succeeds, so a retry is safe. A `401` means the user has to sign in again. A
 * call OneDrive doesn't answer in time throws a `DOMException` named `TimeoutError`: a minute, plus a second for each
 * 10 kB it moves.
 */
export class OneDriveCircleTransport implements CircleTransport
{
    private readonly _client: OneDriveClient;
    private readonly _folder: string;

    /** @throws TypeError when the folder isn't one OneDrive takes. */
    constructor(options: OneDriveTransportOptions)
    {
        this._client = new OneDriveClient(options.accessToken, options.fetch);
        this._folder = [checkedFolder(options.folder), 'circle'].filter(part => part !== '').join('/');
    }

    public async createCircle(circle: NewCircle): Promise<void>
    {
        const devicePath = this._devicePath(circle.deviceId);
        await this._client.put(devicePath, jsonBytes(deviceFile(circle.wrappedAek, circle.sealedMeta, undefined)), false);
        try
        {
            await this._client.put(this._commitmentPath(0), jsonBytes(commitmentFile(circle.aekCommitment, 0)), true);
        }
        catch (error)
        {
            if (!isConflict(error)) throw error;
            await this._client.delete(devicePath);
            throw new SyncTransportError(409, { code: 'circle_exists', message: 'The account has a circle already.' });
        }
    }

    public async getCommitment(): Promise<string | undefined>
    {
        return (await this._readCommitment())?.aekCommitment;
    }

    public async getWrappedAek(deviceId: string): Promise<EncodedWrappedAek | undefined>
    {
        return (await this._readDevice(this._devicePath(deviceId), deviceId))?.wrappedAek;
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

        const existing = await this._readDevice(this._devicePath(deviceId), deviceId);
        const file = deviceFile(wrappedAek, sealedMeta ?? existing?.sealedMeta, existing?.registeredAt);
        await this._client.put(this._devicePath(deviceId), jsonBytes(file), false);
        if (challengeId !== undefined) await this._deleteJoin(challengeId);
    }

    public async createJoin(request: JoinRequest): Promise<{ challengeId: string; aekCommitment: string }>
    {
        const aekCommitment = await this.getCommitment();
        if (aekCommitment === undefined) throw new SyncTransportError(404, { code: 'no_circle', message: 'The account has no circle.' });

        const challengeId = newChallengeId();
        await this._client.put(this._requestPath(challengeId), jsonBytes({ request }), true);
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
        const requests = new Map<string, OneDriveFile>();
        const answers = new Map<string, OneDriveFile>();
        for (const file of await this._client.list(`${this._folder}/joins`))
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
            if (request !== undefined) pending.push({ challengeId, request, receivedAt: Date.parse(file.lastModified) });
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
        const devices: StoredDevice[] = [];
        for (const file of await this._client.list(`${this._folder}/devices`))
        {
            const deviceId = idOf(file.name, UUID);
            if (deviceId === undefined) continue;
            const device = await passOver(this._readDevice(this._devicePath(deviceId), deviceId));
            if (device !== undefined) devices.push({ deviceId, sealedMeta: device.sealedMeta, registeredAt: device.registeredAt });
        }
        return devices;
    }

    /** Revoking a device that is gone already succeeds: with no server, a revoked device and one never seen look alike. */
    public async revokeDevice(deviceId: string): Promise<void>
    {
        const devices = await this.listDevices();
        if (devices.length === 1 && devices[0]?.deviceId === deviceId)
        {
            throw new SyncTransportError(409, { code: 'last_device', message: 'The circle\'s last device can\'t be revoked.' });
        }
        await this._client.delete(this._devicePath(deviceId));
    }

    /**
     * Replaces the circle's AEK. The files go in an order that a rotation cut short leaves safe to run again: the
     * history, then the commitment, which is the step that counts, then the caller's own device file, then the other
     * devices' files and the waiting joins, which go last, so no device is revoked by a rotation that didn't take. The
     * history has a file of its own for each attempt, so one that stops there writes over nothing. The commitment is a
     * new file for the generation, which OneDrive refuses when another rotation made it first: that one is a
     * `409 stale_rotation`. A rotation sent again after it took, with the same commitment and generation, goes on from
     * the commitment.
     */
    public async rotateCircle(rotation: NewRotation, callerId: string): Promise<void>
    {
        const devicePath = this._devicePath(callerId);
        const own = await this._readDevice(devicePath, callerId);
        if (own === undefined) throw unknownDevice();

        const commitment = await this._readCommitment();
        if (commitment === undefined) throw new SyncTransportError(404, { code: 'no_circle', message: 'The account has no circle.' });

        const done = commitment.generation === rotation.generation && commitment.aekCommitment === rotation.aekCommitment;
        if (!done && commitment.generation + 1 !== rotation.generation) throw staleRotation();

        const history: HistoryFile = { generation: rotation.generation, sealedHistory: rotation.sealedHistory };
        const historyPath = this._historyPath(rotation.aekCommitment);
        await this._client.put(historyPath, jsonBytes(history), false);
        if (!done)
        {
            try
            {
                await this._client.put(this._commitmentPath(rotation.generation), jsonBytes(commitmentFile(rotation.aekCommitment, rotation.generation)), true);
            }
            catch (error)
            {
                if (isConflict(error)) throw staleRotation();
                throw error;
            }
        }
        await this._client.put(devicePath, jsonBytes(deviceFile(rotation.wrappedAek, rotation.sealedMeta ?? own.sealedMeta, own.registeredAt)), false);

        for (const device of await this._client.list(`${this._folder}/devices`))
        {
            const deviceId = idOf(device.name, UUID);
            if (deviceId !== undefined && deviceId !== callerId) await this._client.delete(this._devicePath(deviceId));
        }
        const joins = new Set<string>();
        for (const join of await this._client.list(`${this._folder}/joins`))
        {
            const challengeId = REQUEST_FILE.exec(join.name)?.[1] ?? ANSWER_FILE.exec(join.name)?.[1];
            if (challengeId !== undefined) joins.add(challengeId);
        }
        for (const challengeId of joins) await this._deleteJoin(challengeId);
        for (const earlier of await this._client.list(`${this._folder}/history`))
        {
            if (`${this._folder}/history/${earlier.name}` !== historyPath) await this._client.delete(`${this._folder}/history/${earlier.name}`);
        }
    }

    /**
     * The circle's generation, from its commitment file, and the history written for its commitment. Undefined when
     * there is none, as for a circle that was never rotated.
     */
    public async getHistory(callerId: string): Promise<CircleHistory>
    {
        if (await this._readDevice(this._devicePath(callerId), callerId) === undefined) throw unknownDevice();
        const commitment = await this._readCommitment();
        if (commitment === undefined) throw new SyncTransportError(404, { code: 'no_circle', message: 'The account has no circle.' });
        const { generation } = commitment;

        const bytes = await this._client.download(this._historyPath(commitment.aekCommitment));
        if (bytes === undefined) return { generation, sealedHistory: undefined };
        const history = historyOf(parseJsonBytes(bytes));
        if (history === undefined) throw new SyncProtocolError('The circle\'s history file holds no history.');
        return { generation, sealedHistory: history.generation === generation ? history.sealedHistory : undefined };
    }

    /**
     * Answers a pending request by creating its answer file, which OneDrive refuses when it is there: a request another
     * device answered meanwhile isn't answered twice.
     */
    private async _answer(challengeId: string, answer: JoinAnswer): Promise<void>
    {
        const read = await this._readJoin(challengeId);
        if (read === undefined) throw new SyncTransportError(404, { code: 'unknown_join', message: 'There is no such join request.' });
        if (read.answer !== undefined) throw notPending();
        if (isExpired(read.requestFile)) throw joinExpired();

        try
        {
            await this._client.put(this._answerPath(challengeId), jsonBytes(answer), true);
        }
        catch (error)
        {
            if (isConflict(error)) throw notPending();
            throw error;
        }
    }

    /** The circle's commitment: the file of the highest generation, or undefined when the circle has none. */
    private async _readCommitment(): Promise<CommitmentFile | undefined>
    {
        let newest: { generation: number; path: string } | undefined;
        for (const file of await this._client.list(this._folder))
        {
            const match = COMMITMENT_FILE.exec(file.name);
            if (match === null) continue;
            const generation = match[1] === undefined ? 0 : Number(match[1]);
            if (Number.isSafeInteger(generation) && (newest === undefined || generation > newest.generation))
            {
                newest = { generation, path: this._commitmentPath(generation) };
            }
        }
        if (newest === undefined) return undefined;

        const bytes = await this._client.download(newest.path);
        if (bytes === undefined) return undefined;
        const commitment = commitmentOf(parseJsonBytes(bytes));
        if (commitment?.generation !== newest.generation)
        {
            throw new SyncProtocolError('The circle\'s commitment file holds no commitment for its generation.');
        }
        return commitment;
    }

    /** A join request and its answer, or undefined when the request's file is gone. */
    private async _readJoin(challengeId: string): Promise<JoinRead | undefined>
    {
        const requestFile = await this._client.stat(this._requestPath(challengeId));
        if (requestFile === undefined) return undefined;
        const request = await this._readRequest(challengeId);
        if (request === undefined) return undefined;

        const answerFile = await this._client.stat(this._answerPath(challengeId));
        if (answerFile === undefined) return { request, requestFile };
        const bytes = await this._client.download(this._answerPath(challengeId));
        if (bytes === undefined) return { request, requestFile };
        const value = answerOf(parseJsonBytes(bytes));
        if (value === undefined) throw new SyncProtocolError('A join request\'s answer file holds no answer.');
        return { request, requestFile, answer: { value, file: answerFile } };
    }

    /** A join request's file, or undefined when there is none. */
    private async _readRequest(challengeId: string): Promise<JoinRequest | undefined>
    {
        const bytes = await this._client.download(this._requestPath(challengeId));
        if (bytes === undefined) return undefined;
        const file = parseJsonBytes(bytes);
        if (!isRecord(file) || !isRecord(file['request'])) throw new SyncProtocolError('A join request\'s file holds no request.');
        return file['request'] as unknown as JoinRequest;
    }

    /** A device's file, or undefined when there is none. */
    private async _readDevice(path: string, deviceId: string): Promise<DeviceFile | undefined>
    {
        const bytes = await this._client.download(path);
        if (bytes === undefined) return undefined;
        const device = deviceOf(parseJsonBytes(bytes));
        if (device === undefined) throw new SyncProtocolError(`Device ${deviceId}'s file holds no wrapped AEK.`);
        return device;
    }

    /** Deletes a join request's files. */
    private async _deleteJoin(challengeId: string): Promise<void>
    {
        await this._client.delete(this._requestPath(challengeId));
        await this._client.delete(this._answerPath(challengeId));
    }

    private _commitmentPath(generation: number): string
    {
        return `${this._folder}/${generation === 0 ? 'commitment.json' : `commitment.${generation}.json`}`;
    }

    private _historyPath(aekCommitment: string): string
    {
        const stem = historyFileStem(aekCommitment);
        if (stem === undefined) throw new SyncProtocolError('The circle\'s commitment isn\'t the base64 of 32 bytes.');
        return `${this._folder}/history/${stem}.json`;
    }

    private _devicePath(deviceId: string): string
    {
        if (!UUID.test(deviceId)) throw new SyncTransportError(400, { code: 'invalid_request', message: 'A device id is a UUID in lowercase.' });
        return `${this._folder}/devices/${deviceId}.json`;
    }

    private _requestPath(challengeId: string): string
    {
        return `${this._folder}/joins/${checkedChallengeId(challengeId)}.json`;
    }

    private _answerPath(challengeId: string): string
    {
        return `${this._folder}/joins/${checkedChallengeId(challengeId)}.answer.json`;
    }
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

function unknownDevice(): SyncTransportError
{
    return new SyncTransportError(403, { code: 'unknown_device', message: 'The circle has no such device.' });
}

function staleRotation(): SyncTransportError
{
    return new SyncTransportError(409, { code: 'stale_rotation', message: 'The circle was rotated since this device read it.' });
}

function joinExpired(): SyncTransportError
{
    return new SyncTransportError(410, { code: 'join_expired', message: 'The join request has expired.' });
}

function notPending(): SyncTransportError
{
    return new SyncTransportError(409, { code: 'join_not_pending', message: 'The join request is answered already.' });
}

/** What a file read gives, or undefined for a file that doesn't parse, so one bad file leaves a listing whole. */
async function passOver<T>(read: Promise<T | undefined>): Promise<T | undefined>
{
    try
    {
        return await read;
    }
    catch (error)
    {
        if (error instanceof SyncProtocolError) return undefined;
        throw error;
    }
}

/** How long ago OneDrive received the file's last write, by this device's clock. */
function ageOf(file: OneDriveFile): number
{
    return Date.now() - Date.parse(file.lastModified);
}

function isExpired(file: OneDriveFile): boolean
{
    return ageOf(file) > JOIN_TTL_MS;
}

/** The id a file's name gives, `<id>.json`, or undefined for a file that isn't the circle's. */
function idOf(name: string, pattern: RegExp): string | undefined
{
    const id = name.endsWith('.json') ? name.slice(0, -'.json'.length) : '';
    return pattern.test(id) ? id : undefined;
}

function commitmentFile(aekCommitment: string, generation: number): CommitmentFile
{
    return { aekCommitment, generation };
}

function commitmentOf(value: unknown): CommitmentFile | undefined
{
    if (!isRecord(value)) return undefined;
    const { aekCommitment, generation } = value;
    if (typeof aekCommitment !== 'string' || typeof generation !== 'number' || !Number.isInteger(generation) || generation < 0) return undefined;
    return { aekCommitment, generation };
}

function historyOf(value: unknown): HistoryFile | undefined
{
    if (!isRecord(value) || !isRecord(value['sealedHistory'])) return undefined;
    const { generation } = value;
    const { ciphertext, iv } = value['sealedHistory'];
    if (typeof generation !== 'number' || !Number.isInteger(generation) || typeof ciphertext !== 'string' || typeof iv !== 'string') return undefined;
    return { generation, sealedHistory: { ciphertext, iv } };
}

function deviceFile(wrappedAek: EncodedWrappedAek, sealedMeta: EncodedSealedMeta | undefined, registeredAt: string | undefined): DeviceFile
{
    return { wrappedAek, sealedMeta, registeredAt: registeredAt ?? new Date().toISOString() };
}

function deviceOf(value: unknown): DeviceFile | undefined
{
    if (!isRecord(value) || !isRecord(value['wrappedAek'])) return undefined;
    const { wrappedKey, salt } = value['wrappedAek'];
    if (typeof wrappedKey !== 'string' || typeof salt !== 'string') return undefined;
    const registeredAt = typeof value['registeredAt'] === 'string' ? value['registeredAt'] : undefined;
    return { wrappedAek: { wrappedKey, salt }, sealedMeta: sealedMetaOf(value['sealedMeta']), registeredAt };
}

/** A device file's sealed name and platform, or undefined when it has none, or one that isn't shaped like one. */
function sealedMetaOf(value: unknown): EncodedSealedMeta | undefined
{
    if (!isRecord(value)) return undefined;
    const { ciphertext, iv } = value;
    return typeof ciphertext === 'string' && typeof iv === 'string' ? { ciphertext, iv } : undefined;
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
