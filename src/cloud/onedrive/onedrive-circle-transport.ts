// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { JoinRequest } from '../../core/index.js';
import { isRecord, jsonBytes, parseJsonBytes } from '../../sync/cloud-files.js';
import type {
    CircleTransport,
    JoinStatus,
    NewCircle,
    PendingJoinRequest,
    StoredDevice,
} from '../../sync/circle-transport.js';
import type { EncodedSealed, EncodedSealedMeta, EncodedWrappedAek } from '../../sync/encoding.js';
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

/** A device's file: its wrapped AEK, its name and platform sealed under the AEK, and when it joined. */
interface DeviceFile
{
    wrappedAek: EncodedWrappedAek;
    sealedMeta?: EncodedSealedMeta | undefined;
    registeredAt?: string | undefined;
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
 * - `circle/commitment.json`: the AEK commitment, written once, as a new file that OneDrive refuses to write over.
 * - `circle/devices/<deviceId>.json`: a device's wrapped AEK, its name and platform sealed under the AEK, and when it
 *   joined. Revoking deletes it.
 * - `circle/joins/<challengeId>.json`: a join request, written once. Its time is OneDrive's clock, the
 *   `serverReceivedAt` the ceremony takes, and it expires 5 minutes after it.
 * - `circle/joins/<challengeId>.answer.json`: the answer, written once, as a new file OneDrive refuses to write over,
 *   so only one device answers a request. An approval starts a fresh 5 minutes for the joining device to finish. The
 *   joining device deletes both files once it has saved its key; a device listing joins deletes the ones left over.
 *
 * Nothing here is written over a file another device may have written meanwhile: OneDrive's check on a file's version
 * isn't all-or-nothing, and a refusal to create a file that is there is. A device file is the one case that is replaced,
 * and only by the device it belongs to.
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
 * `409 join_not_pending`, `410 join_expired`, `409 join_not_authorized`, `403 join_mismatch` and `409 last_device`.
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
            await this._client.put(this._commitmentPath(), jsonBytes({ aekCommitment: circle.aekCommitment }), true);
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
        const bytes = await this._client.download(this._commitmentPath());
        if (bytes === undefined) return undefined;
        const file = parseJsonBytes(bytes);
        const commitment = isRecord(file) ? file['aekCommitment'] : undefined;
        if (typeof commitment !== 'string') throw new SyncProtocolError('The circle\'s commitment file holds no commitment.');
        return commitment;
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

    private _commitmentPath(): string
    {
        return `${this._folder}/commitment.json`;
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
