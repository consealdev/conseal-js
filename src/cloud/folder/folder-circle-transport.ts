// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import type { CircleHistory, JoinStatus, NewCircle, NewRotation, PendingJoinRequest, StoredDevice } from '../../sync/circle-transport.js';
import type { EncodedSealedMeta, EncodedWrappedAek } from '../../sync/encoding.js';
import { SyncTransportError } from '../../sync/errors.js';
import { FileCircleTransport } from '../../sync/file-circle-transport.js';
import { FolderFiles } from './folder-files.js';
import type { FolderTransportOptions } from './folder-sync-transport.js';

/**
 * A `CircleTransport` on a folder of the user's computer, with no server: the circle is files in `circle/` in the
 * directory.
 *
 * The files and the circle's rules are `FileCircleTransport`'s, the same on every storage, so a folder that holds a
 * copy of a Dropbox's or a OneDrive's data recovers with that circle's mnemonic. A folder is one browser's on one
 * computer, so no device is ever there to approve another: it has no join ceremony. `createJoin` is refused with
 * `403 join_unsupported`, no join is ever pending, and a browser that opens a folder another one set up, such as on a
 * new computer, recovers with the mnemonic. Its tabs take turns through Web Locks.
 *
 * A call that can't reach the files throws the `DOMException` the browser threw, as `FolderSyncTransport` does.
 */
export class FolderCircleTransport extends FileCircleTransport
{
    private readonly _files: FolderFiles;

    constructor(options: FolderTransportOptions)
    {
        const files = new FolderFiles(options.directory);
        super(files);
        this._files = files;
    }

    public override createCircle(circle: NewCircle): Promise<void>
    {
        return this._files.writing(() => super.createCircle(circle));
    }

    public override getCommitment(): Promise<string | undefined>
    {
        return this._files.reading(() => super.getCommitment());
    }

    public override getWrappedAek(deviceId: string): Promise<EncodedWrappedAek | undefined>
    {
        return this._files.reading(() => super.getWrappedAek(deviceId));
    }

    public override async saveWrappedAek(
        deviceId: string,
        wrappedAek: EncodedWrappedAek,
        sealedMeta: EncodedSealedMeta | undefined,
        challengeId?: string,
    ): Promise<void>
    {
        if (challengeId !== undefined) throw unknownJoin();
        await this._files.writing(() => super.saveWrappedAek(deviceId, wrappedAek, sealedMeta));
    }

    /** Refused: a folder has no join ceremony. Recover with the mnemonic instead. */
    public override async createJoin(): Promise<{ challengeId: string; aekCommitment: string }>
    {
        throw new SyncTransportError(403, { code: 'join_unsupported', message: 'A folder has no join: recover with the mnemonic.' });
    }

    public override async getJoinStatus(): Promise<JoinStatus>
    {
        return { status: 'expired' };
    }

    public override async listPendingJoins(): Promise<PendingJoinRequest[]>
    {
        return [];
    }

    public override async authorizeJoin(): Promise<void>
    {
        throw unknownJoin();
    }

    public override async denyJoin(): Promise<void>
    {
    }

    public override listDevices(): Promise<StoredDevice[]>
    {
        return this._files.reading(() => super.listDevices());
    }

    public override async revokeDevice(deviceId: string): Promise<void>
    {
        await this._files.writing(() => super.revokeDevice(deviceId));
    }

    public override async rotateCircle(rotation: NewRotation, callerId: string): Promise<void>
    {
        await this._files.writing(() => super.rotateCircle(rotation, callerId));
    }

    public override getHistory(callerId: string): Promise<CircleHistory>
    {
        return this._files.reading(() => super.getHistory(callerId));
    }
}

function unknownJoin(): SyncTransportError
{
    return new SyncTransportError(404, { code: 'unknown_join', message: 'There is no such join request.' });
}
