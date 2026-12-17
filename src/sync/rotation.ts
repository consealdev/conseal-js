// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { RotationStateError } from './errors.js';

/** What a confirmed rotation made. */
export interface RotationResult
{
    /** The circle's generation now: how many times its AEK was replaced. */
    generation: number;
    /** The new AEK's commitment, base64, which joins and recovery check against from now on. */
    aekCommitment: string;
}

/**
 * A rotation of the circle's key that is waiting for the user: the new AEK exists, and nothing has been sent. Show
 * `mnemonic` once, ask the user to write the words down, and call `confirm` once they say they have. A rotation that is
 * never confirmed changes nothing, anywhere.
 */
export class PendingRotation
{
    /** The 24 words of the new AEK, which now recover the circle. Show them once; never store or send them. */
    public readonly mnemonic: string;

    private _confirm: (() => Promise<RotationResult>) | undefined;
    private _running: Promise<RotationResult> | undefined;

    constructor(mnemonic: string, confirm: () => Promise<RotationResult>)
    {
        this.mnemonic = mnemonic;
        this._confirm = confirm;
    }

    /**
     * Replaces the circle's AEK, once the user has confirmed the words are written down: the server (or the user's
     * storage) takes the new commitment, the key history and this device's wrapped AEK in one step, and every other
     * device is revoked. They join again through the ceremony, whose codes cover the new commitment. This device holds
     * the new AEK, unlocked, when the call returns.
     *
     * A call that fails on the network can be made again with the same words, and one made while another is still
     * going waits for it. `SyncTransportError` with `409 stale_rotation` means another device rotated first: this
     * rotation can't land, so start another.
     *
     * @throws RotationStateError when the rotation is confirmed or cancelled already.
     */
    public confirm(): Promise<RotationResult>
    {
        const confirm = this._confirm;
        if (confirm === undefined) return Promise.reject(new RotationStateError('This rotation is confirmed or cancelled already.'));
        this._running ??= confirm().then(result => {
            this._confirm = undefined;
            return result;
        }).finally(() => {
            this._running = undefined;
        });
        return this._running;
    }

    /** Drops the rotation. Nothing was sent, so nothing changes; the words it showed open nothing. */
    public cancel(): void
    {
        this._confirm = undefined;
    }
}
