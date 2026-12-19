// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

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
} from '../../sync/circle-files.js';
import type {
    CircleHistory,
    CircleTransport,
    JoinStatus,
    NewCircle,
    NewRotation,
    PendingJoinRequest,
    StoredDevice,
} from '../../sync/circle-transport.js';
import { historyFileStem, jsonBytes, parseJsonBytes } from '../../sync/cloud-files.js';
import type { EncodedSealedMeta, EncodedWrappedAek } from '../../sync/encoding.js';
import { SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import { FolderFiles } from './folder-files.js';
import type { FolderTransportOptions } from './folder-sync-transport.js';

const COMMITMENT_PATH = 'circle/commitment.json';
const DEVICES_PATH = 'circle/devices';
const HISTORY_PATH = 'circle/history';
const JOINS_PATH = 'circle/joins';

/**
 * A `CircleTransport` on a folder of the user's computer, with no server: the circle is files in `circle/` in the
 * directory, as `DropboxCircleTransport` keeps them: `commitment.json`, `devices/<deviceId>.json` and
 * `history/<commitment>.json`.
 *
 * A folder is one browser's on one computer, so no device is ever there to approve another: it has no join ceremony.
 * `createJoin` is refused with `403 join_unsupported`, no join is ever pending, and a browser that opens a folder
 * another one set up, such as on a new computer, recovers with the mnemonic.
 *
 * A device keeps the circle's rules here, as on Dropbox, and whoever can write to the folder can rewrite the files. A
 * rewritten commitment makes unlocking or recovering fail and hands out no key.
 *
 * Every method throws `SyncTransportError` for a request the circle's rules refuse, with the contract's status and
 * code: `409 circle_exists`, `404 no_circle`, `404 unknown_join`, `409 last_device`, `403 unknown_device` for a device
 * whose file isn't there when it rotates or reads the history, and `409 stale_rotation`. Revoking a device that is gone
 * already succeeds. A call that can't reach the files throws the `DOMException` the browser threw, as
 * `FolderSyncTransport` does.
 */
export class FolderCircleTransport implements CircleTransport
{
    private readonly _files: FolderFiles;

    constructor(options: FolderTransportOptions)
    {
        this._files = new FolderFiles(options.directory);
    }

    public createCircle(circle: NewCircle): Promise<void>
    {
        return this._files.writing(async () => {
            if (await this._readCommitment() !== undefined)
            {
                throw new SyncTransportError(409, { code: 'circle_exists', message: 'The account has a circle already.' });
            }
            await this._writeJson(this._devicePath(circle.deviceId), deviceFile(circle.wrappedAek, circle.sealedMeta, undefined));
            await this._writeJson(COMMITMENT_PATH, { aekCommitment: circle.aekCommitment, generation: 0 });
        });
    }

    public getCommitment(): Promise<string | undefined>
    {
        return this._files.reading(async () => (await this._readCommitment())?.aekCommitment);
    }

    public getWrappedAek(deviceId: string): Promise<EncodedWrappedAek | undefined>
    {
        return this._files.reading(async () => (await this._readDevice(deviceId))?.wrappedAek);
    }

    public async saveWrappedAek(
        deviceId: string,
        wrappedAek: EncodedWrappedAek,
        sealedMeta: EncodedSealedMeta | undefined,
        challengeId?: string,
    ): Promise<void>
    {
        if (challengeId !== undefined) throw unknownJoin();
        await this._files.writing(async () => {
            const existing = await this._readDevice(deviceId);
            const file = deviceFile(wrappedAek, sealedMeta ?? existing?.sealedMeta, existing?.registeredAt);
            await this._writeJson(this._devicePath(deviceId), file);
        });
    }

    /** Refused: a folder has no join ceremony. Recover with the mnemonic instead. */
    public async createJoin(): Promise<{ challengeId: string; aekCommitment: string }>
    {
        throw new SyncTransportError(403, { code: 'join_unsupported', message: 'A folder has no join: recover with the mnemonic.' });
    }

    public async getJoinStatus(): Promise<JoinStatus>
    {
        return { status: 'expired' };
    }

    public async listPendingJoins(): Promise<PendingJoinRequest[]>
    {
        return [];
    }

    public async authorizeJoin(): Promise<void>
    {
        throw unknownJoin();
    }

    public async denyJoin(): Promise<void>
    {
    }

    public listDevices(): Promise<StoredDevice[]>
    {
        return this._files.reading(() => this._devices());
    }

    public async revokeDevice(deviceId: string): Promise<void>
    {
        const path = this._devicePath(deviceId);
        await this._files.writing(async () => {
            const devices = await this._devices();
            if (devices.length === 1 && devices[0]?.deviceId === deviceId)
            {
                throw new SyncTransportError(409, { code: 'last_device', message: 'The circle\'s last device can\'t be revoked.' });
            }
            await this._files.delete(path);
        });
    }

    /**
     * Replaces the circle's AEK. The files go in the order `DropboxCircleTransport` writes them, so a rotation cut short
     * is safe to run again: the history, then the commitment, which is the step that counts, then the caller's own
     * device file, then the other devices' files. A rotation sent again after it took, with the same commitment and
     * generation, goes on from the commitment.
     */
    public async rotateCircle(rotation: NewRotation, callerId: string): Promise<void>
    {
        const devicePath = this._devicePath(callerId);
        await this._files.writing(async () => {
            const own = await this._readDevice(callerId);
            if (own === undefined) throw unknownDevice();

            const commitment = await this._readCommitment();
            if (commitment === undefined) throw noCircle();

            const done = commitment.generation === rotation.generation && commitment.aekCommitment === rotation.aekCommitment;
            if (!done && commitment.generation + 1 !== rotation.generation) throw staleRotation();

            const history: HistoryFile = { generation: rotation.generation, sealedHistory: rotation.sealedHistory };
            const historyPath = this._historyPath(rotation.aekCommitment);
            await this._writeJson(historyPath, history);
            if (!done)
            {
                const next: CommitmentFile = { aekCommitment: rotation.aekCommitment, generation: rotation.generation };
                await this._writeJson(COMMITMENT_PATH, next);
            }
            await this._writeJson(devicePath, deviceFile(rotation.wrappedAek, rotation.sealedMeta ?? own.sealedMeta, own.registeredAt));

            for (const file of await this._files.list(DEVICES_PATH))
            {
                const deviceId = idOf(file.name, UUID);
                if (deviceId !== undefined && deviceId !== callerId) await this._files.delete(this._devicePath(deviceId));
            }
            for (const file of await this._files.list(HISTORY_PATH))
            {
                if (`${HISTORY_PATH}/${file.name}` !== historyPath) await this._files.delete(`${HISTORY_PATH}/${file.name}`);
            }
            // A folder copied from Dropbox may hold join requests, which answered the old key.
            await this._files.delete(JOINS_PATH);
        });
    }

    /**
     * The circle's generation, from the commitment file, and the history written for its commitment. Undefined when
     * there is none, as for a circle that was never rotated.
     */
    public getHistory(callerId: string): Promise<CircleHistory>
    {
        return this._files.reading(async () => {
            if (await this._readDevice(callerId) === undefined) throw unknownDevice();
            const commitment = await this._readCommitment();
            if (commitment === undefined) throw noCircle();
            const { generation, aekCommitment } = commitment;

            const bytes = await this._files.read(this._historyPath(aekCommitment));
            if (bytes === undefined) return { generation, sealedHistory: undefined };
            const history = historyOf(parseJsonBytes(bytes));
            if (history === undefined) throw new SyncProtocolError('The circle\'s history file holds no history.');
            return { generation, sealedHistory: history.generation === generation ? history.sealedHistory : undefined };
        });
    }

    /** The circle's devices, under a lock the caller holds. A device file that doesn't parse is left out. */
    private async _devices(): Promise<StoredDevice[]>
    {
        const devices: StoredDevice[] = [];
        for (const file of await this._files.list(DEVICES_PATH))
        {
            const deviceId = idOf(file.name, UUID);
            if (deviceId === undefined) continue;
            const device = await passOver(this._readDevice(deviceId));
            if (device !== undefined) devices.push({ deviceId, sealedMeta: device.sealedMeta, registeredAt: device.registeredAt });
        }
        return devices;
    }

    /** A device's file, or undefined when there is none. */
    private async _readDevice(deviceId: string): Promise<DeviceFile | undefined>
    {
        const bytes = await this._files.read(this._devicePath(deviceId));
        if (bytes === undefined) return undefined;
        const device = deviceOf(parseJsonBytes(bytes));
        if (device === undefined) throw new SyncProtocolError(`Device ${deviceId}'s file holds no wrapped AEK.`);
        return device;
    }

    /** The commitment file, or undefined when the circle has none. */
    private async _readCommitment(): Promise<CommitmentFile | undefined>
    {
        const bytes = await this._files.read(COMMITMENT_PATH);
        if (bytes === undefined) return undefined;
        const commitment = commitmentOf(parseJsonBytes(bytes));
        if (commitment === undefined) throw new SyncProtocolError('The circle\'s commitment file holds no commitment.');
        return commitment;
    }

    private _writeJson(path: string, value: unknown): Promise<void>
    {
        return this._files.write(path, jsonBytes(value));
    }

    private _historyPath(aekCommitment: string): string
    {
        const stem = historyFileStem(aekCommitment);
        if (stem === undefined) throw new SyncProtocolError('The circle\'s commitment isn\'t the base64 of 32 bytes.');
        return `${HISTORY_PATH}/${stem}.json`;
    }

    private _devicePath(deviceId: string): string
    {
        if (!UUID.test(deviceId)) throw new SyncTransportError(400, { code: 'invalid_request', message: 'A device id is a UUID in lowercase.' });
        return `${DEVICES_PATH}/${deviceId}.json`;
    }
}

function noCircle(): SyncTransportError
{
    return new SyncTransportError(404, { code: 'no_circle', message: 'The account has no circle.' });
}

function unknownJoin(): SyncTransportError
{
    return new SyncTransportError(404, { code: 'unknown_join', message: 'There is no such join request.' });
}
