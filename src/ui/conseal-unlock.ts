// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { html, nothing, type TemplateResult } from 'lit';
import { customElement, property, state } from 'lit/decorators.js';
import type { CircleClient } from '../sync/circle-client.js';
import type { DeviceMeta } from '../sync/circle-transport.js';
import { CommitmentMismatchError, DeviceNotRegisteredError, SyncTransportError, WrongPassphraseError } from '../sync/errors.js';
import { CircleElement } from './ceremony-element.js';
import { errorText } from './error-text.js';
import { newPassphraseFields, newPassphraseProblem } from './new-passphrase.js';

/** What `unlock-done` carries: whether the device unlocked with its passphrase or was recovered from the phrase. */
export type UnlockDoneDetail =
    | { recovered: false }
    | { recovered: true; deviceId: string; aekCommitment: string };

type Mode = 'checking' | 'passphrase' | 'recovery' | 'choice';

/**
 * Whether an error is the circle's transport failing to reach it: the server or the storage refused or failed, the network
 * did (`fetch` throws a `TypeError`), or the browser did, such as a folder that is gone or not allowed, or a call that ran
 * out of time.
 */
function isTransportFailure(error: unknown): boolean
{
    return error instanceof SyncTransportError || error instanceof TypeError || error instanceof DOMException;
}

/**
 * Unlocks this device with its passphrase. A device the circle doesn't know is offered the two ways in: joining from
 * another device, which the app shows with `<conseal-join>`, or recovering from the recovery phrase, here. A
 * recovery removes the circle's other devices, since they may be lost.
 *
 * An app that asks for the passphrase on a screen of its own, such as one that also offers a passkey, shows this element
 * with `recovery` for its "Forgot your passphrase?": it opens on the recovery form.
 *
 * With a transport that has no join, such as a folder's, give it `no-join`: a device the circle doesn't know opens on the
 * recovery form, with no offer to join and no way back, and the form says nothing of other devices.
 *
 * @fires unlock-done - this device is unlocked; `detail` is an `UnlockDoneDetail`
 * @fires needs-join - the user chose to add this device from another one: show `<conseal-join>`
 * @fires needs-passphrase - with `recovery`, the user went back from the recovery form it opened on: show the app's
 *   passphrase screen
 */
@customElement('conseal-unlock')
export class ConsealUnlock extends CircleElement
{
    /** The shortest new passphrase a recovery may choose. */
    @property({ type: Number, attribute: 'min-passphrase-length' }) minPassphraseLength = 12;

    /** What this device calls itself in the device list, after a recovery. */
    @property({ attribute: false }) deviceMeta: DeviceMeta = {};

    /**
     * Opens on the recovery form, for a device in the circle: going back from it fires `needs-passphrase`. A device the
     * circle doesn't know is still offered the two ways in.
     */
    @property({ type: Boolean }) recovery = false;

    /** For a circle with no join: a device it doesn't know opens on the recovery form. */
    @property({ type: Boolean, attribute: 'no-join' }) noJoin = false;

    @state() private _mode: Mode = 'checking';
    @state() private _passphrase = '';
    @state() private _mnemonic = '';
    @state() private _newPassphrase = '';
    @state() private _confirmation = '';
    @state() private _error = '';
    @state() private _busy = false;
    /** Whether the recovery form was reached from the choice, which going back from it shows again. */
    @state() private _fromChoice = false;
    /** Whether the recovery form is all there is: a device the circle doesn't know, where there is no join. */
    @state() private _recoveryOnly = false;

    protected override async start(circle: CircleClient): Promise<void>
    {
        try
        {
            // A device with no keys, or one the server no longer knows, has to join or recover.
            const registered = await circle.status() !== 'unregistered' && await circle.isRegistered();
            this._recoveryOnly = !registered && this.noJoin;
            this._mode = registered ? (this.recovery ? 'recovery' : 'passphrase') : this.noJoin ? 'recovery' : 'choice';
        }
        catch (error)
        {
            // The circle can't be read: let the user try the passphrase, which needs no transport, or the phrase, which
            // reports the problem.
            if (!isTransportFailure(error)) throw error;
            this._mode = this.recovery ? 'recovery' : 'passphrase';
        }
    }

    override render(): TemplateResult
    {
        switch (this._mode)
        {
            case 'checking':
                return html`<div class="card"><div class="status">Checking this device…</div></div>`;
            case 'choice':
                return this._renderChoice();
            case 'recovery':
                return this._renderRecovery();
            case 'passphrase':
                return this._renderPassphrase();
        }
    }

    private _renderChoice(): TemplateResult
    {
        return html`
            <div class="card stack loose">
                <div class="stack tight">
                    <div class="heading">This device isn't in your circle</div>
                    <div class="sub">
                        Add it from a device that is, or use your recovery phrase if you've lost all your devices.
                    </div>
                </div>
                <div class="stack">
                    <button class="primary" @click=${this._onChooseJoin}>Add this device from another one</button>
                    <button class="warn" @click=${this._onChooseRecovery}>I've lost all my devices: use my recovery phrase</button>
                </div>
            </div>
        `;
    }

    private _renderPassphrase(): TemplateResult
    {
        return html`
            <div class="card stack loose">
                <div class="stack tight">
                    <div class="heading">Welcome back</div>
                    <div class="sub">Enter your passphrase to unlock ${this.appName} on this device.</div>
                </div>
                <div class="stack">
                    <div>
                        <label for="passphrase">Passphrase</label>
                        <input
                            id="passphrase"
                            type="password"
                            autocomplete="current-password"
                            .value=${this._passphrase}
                            @input=${this._onPassphraseInput}
                            @keydown=${this._onPassphraseKeydown}
                        />
                    </div>
                    ${this._renderError()}
                    <button class="primary" ?disabled=${this._busy || this._passphrase.length === 0} @click=${this._onUnlock}>
                        ${this._busy ? 'Unlocking…' : 'Unlock'}
                    </button>
                    <button class="link" @click=${this._onChooseRecovery}>Forgot your passphrase? Use your recovery phrase</button>
                </div>
            </div>
        `;
    }

    private _renderRecovery(): TemplateResult
    {
        const problem = newPassphraseProblem(this._newPassphrase, this._confirmation, this.minPassphraseLength);
        return html`
            <div class="card stack loose">
                <div class="stack tight">
                    <div class="heading">Recover your account</div>
                    <div class="sub">Enter your 24-word recovery phrase, and choose a new passphrase for this device.</div>
                </div>
                ${this.noJoin ? nothing : html`
                    <div class="warning">
                        Recovering removes your other devices from your circle, in case they're lost. Add them again
                        afterwards.
                    </div>
                `}
                <div class="stack">
                    <div>
                        <label for="mnemonic">Recovery phrase</label>
                        <textarea
                            id="mnemonic"
                            autocomplete="off"
                            spellcheck="false"
                            .value=${this._mnemonic}
                            @input=${this._onMnemonicInput}
                        ></textarea>
                    </div>
                    ${newPassphraseFields({
                        passphrase: this._newPassphrase,
                        confirmation: this._confirmation,
                        minLength: this.minPassphraseLength,
                        onPassphrase: this._onNewPassphraseInput,
                        onConfirmation: this._onConfirmationInput,
                        onKeydown: this._onRecoveryKeydown,
                    })}
                    ${this._renderError()}
                    <button
                        class="primary"
                        ?disabled=${this._busy || this._mnemonic.trim().length === 0 || problem !== undefined}
                        @click=${this._onRecover}
                    >
                        ${this._busy ? 'Recovering…' : 'Recover'}
                    </button>
                    ${this._recoveryOnly ? nothing : html`
                        <button class="link" @click=${this._onBack}>${this._fromChoice ? 'Back' : 'Back to the passphrase'}</button>
                    `}
                </div>
            </div>
        `;
    }

    private _renderError(): TemplateResult | typeof nothing
    {
        return this._error
            ? html`
                <div class="error">${this._error}</div>
            `
            : nothing;
    }

    private _onPassphraseInput(event: InputEvent): void
    {
        this._passphrase = (event.target as HTMLInputElement).value;
    }

    private _onMnemonicInput(event: InputEvent): void
    {
        this._mnemonic = (event.target as HTMLTextAreaElement).value;
    }

    private _onNewPassphraseInput(event: InputEvent): void
    {
        this._newPassphrase = (event.target as HTMLInputElement).value;
    }

    private _onConfirmationInput(event: InputEvent): void
    {
        this._confirmation = (event.target as HTMLInputElement).value;
    }

    private _onPassphraseKeydown(event: KeyboardEvent): void
    {
        if (event.key === 'Enter') void this._onUnlock();
    }

    private _onRecoveryKeydown(event: KeyboardEvent): void
    {
        if (event.key === 'Enter') void this._onRecover();
    }

    private _onChooseJoin(): void
    {
        this.fire('needs-join');
    }

    private _onChooseRecovery(): void
    {
        this._error = '';
        this._fromChoice = this._mode === 'choice';
        this._mode = 'recovery';
    }

    /** Back from the recovery form: to the choice it came from, or to the passphrase, the app's own with `recovery`. */
    private _onBack(): void
    {
        this._error = '';
        if (this._fromChoice)
        {
            this._mode = 'choice';
            return;
        }
        if (this.recovery)
        {
            this.fire('needs-passphrase');
            return;
        }
        this._mode = 'passphrase';
    }

    private async _onUnlock(): Promise<void>
    {
        const circle = this.circle;
        if (circle === undefined || this._busy || this._passphrase.length === 0) return;

        this._busy = true;
        this._error = '';
        try
        {
            // Fetches this device's wrapped AEK from the server when the local copy is gone.
            await circle.unlock(this._passphrase);
            this._passphrase = '';
            this.fire<UnlockDoneDetail>('unlock-done', { recovered: false });
        }
        catch (error)
        {
            this._passphrase = '';
            if (error instanceof DeviceNotRegisteredError)
            {
                this._recoveryOnly = this.noJoin;
                this._mode = this.noJoin ? 'recovery' : 'choice';
            }
            else if (error instanceof WrongPassphraseError) this._error = 'Wrong passphrase. Check it and try again.';
            else this._error = errorText(error, 'This device couldn\'t be unlocked. Try again.');
        }
        finally
        {
            this._busy = false;
        }
    }

    private async _onRecover(): Promise<void>
    {
        const circle = this.circle;
        const problem = newPassphraseProblem(this._newPassphrase, this._confirmation, this.minPassphraseLength);
        if (circle === undefined || this._busy || this._mnemonic.trim().length === 0) return;
        if (problem !== undefined)
        {
            this._error = problem;
            return;
        }

        this._busy = true;
        this._error = '';
        try
        {
            // Checks the phrase against the account's commitment before this device is registered.
            const { deviceId, aekCommitment } = await circle.recover(this._mnemonic.trim(), this._newPassphrase, {
                deviceMeta: this.deviceMeta,
                revokeOtherDevices: true,
            });
            this._mnemonic = '';
            this._newPassphrase = '';
            this._confirmation = '';
            this.fire<UnlockDoneDetail>('unlock-done', { recovered: true, deviceId, aekCommitment });
        }
        catch (error)
        {
            if (error instanceof CommitmentMismatchError)
            {
                this._error = 'This recovery phrase doesn\'t belong to your account. Check the words and try again.';
            }
            else if (isTransportFailure(error))
            {
                this._error = errorText(error, 'Recovery failed. Try again.');
            }
            else
            {
                // conseal refuses a phrase with a word that isn't on its list, or one that fails the BIP-39 checksum.
                this._error = 'That isn\'t a valid recovery phrase. Check the words and try again.';
            }
        }
        finally
        {
            this._busy = false;
        }
    }
}

declare global
{
    interface HTMLElementTagNameMap
    {
        'conseal-unlock': ConsealUnlock;
    }
}
