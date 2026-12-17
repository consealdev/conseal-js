// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { toBase64Url } from '../../core/index.js';
import { isRecord } from '../../sync/cloud-files.js';
import { SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import type { FetchFunction } from '../../sync/fetch-client.js';
import type { DropboxTokenSource } from './dropbox-client.js';
import { fetchWithin, type DropboxAnswer } from './time-limit.js';

const AUTHORIZE_URL = 'https://www.dropbox.com/oauth2/authorize';
const TOKEN_URL = 'https://api.dropboxapi.com/oauth2/token';
const REVOKE_URL = 'https://api.dropboxapi.com/2/auth/token/revoke';

/** Where a sign-in keeps its PKCE verifier and `state` while the user is on Dropbox's consent page. */
const PENDING_KEY = 'conseal.dropbox.sign-in';

/** How long before a token expires it is refreshed, so no request leaves with a token about to lapse. */
const REFRESH_MARGIN_MS = 5 * 60 * 1000;

/** The app as the Dropbox App Console has it. Neither value is secret: a sign-in with PKCE needs no app secret. */
export interface DropboxApp
{
    /** The app key. */
    appKey: string;
    /** The address Dropbox sends the user back to, exactly as one of the redirect URIs the App Console lists. */
    redirectUri: string;
}

/** The tokens a sign-in returns. Keep them on the device only. */
export interface DropboxTokens
{
    accessToken: string;
    /** When the access token expires, in Unix milliseconds. */
    expiresAt: number;
    /** Gets a new access token for as long as the user doesn't disconnect the app in Dropbox. */
    refreshToken: string;
}

/** What a sign-in keeps between leaving for Dropbox and coming back: `sessionStorage`, or a stand-in. */
export interface SignInStorage
{
    getItem(key: string): string | null;
    setItem(key: string, value: string): void;
    removeItem(key: string): void;
}

export interface DropboxSignInOptions
{
    /** Where the sign-in keeps its verifier and `state`. Defaults to `sessionStorage`, which keeps them for the tab. */
    storage?: SignInStorage | undefined;
    /** The app's `fetch`. Defaults to the global one. */
    fetch?: FetchFunction | undefined;
}

export interface DropboxTokenSourceOptions
{
    /** The app key. */
    appKey: string;
    /** The tokens the app keeps, or undefined when no Dropbox account is signed in on the device. */
    load: () => Promise<DropboxTokens | undefined>;
    /** Keeps the tokens a refresh returns, in place of the ones `load` gave. */
    save: (tokens: DropboxTokens) => Promise<void>;
    /** The app's `fetch`. Defaults to the global one. */
    fetch?: FetchFunction | undefined;
}

export type DropboxSignInErrorCode =
    /** The user declined on Dropbox's consent page. */
    | 'access_denied'
    /** Dropbox sent the user back with another error. */
    | 'dropbox_error'
    /** The return doesn't match a sign-in this tab started: started elsewhere, used already, or forged. */
    | 'state_mismatch'
    /** The return carries no authorization code. */
    | 'no_code'
    /** Dropbox didn't exchange the code for tokens. */
    | 'exchange_failed';

/** A sign-in to Dropbox didn't finish. `code` says why. */
export class DropboxSignInError extends Error
{
    public readonly code: DropboxSignInErrorCode;

    constructor(code: DropboxSignInErrorCode, message: string)
    {
        super(message);
        this.name = new.target.name;
        this.code = code;
    }
}

interface PendingSignIn
{
    verifier: string;
    state: string;
}

/**
 * Starts a sign-in to the user's Dropbox: OAuth's authorization code with PKCE, as a public client with no app secret.
 * Returns the address of Dropbox's consent page, to send the user to. The verifier and `state` it makes wait in
 * `storage` for `finishDropboxSignIn`, on the redirect back. The sign-in asks for a refresh token, so the connection
 * outlives the access token's 4 hours.
 *
 * @throws TypeError when there is no `sessionStorage` and no `storage` is given.
 */
export async function startDropboxSignIn(app: DropboxApp, options: DropboxSignInOptions = {}): Promise<string>
{
    const pending: PendingSignIn = { verifier: randomUrlSafe(48), state: randomUrlSafe(16) };
    storageOf(options).setItem(PENDING_KEY, JSON.stringify(pending));

    const challenge = toBase64Url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pending.verifier)));
    const query = new URLSearchParams({
        client_id: app.appKey,
        response_type: 'code',
        code_challenge: challenge,
        code_challenge_method: 'S256',
        token_access_type: 'offline',
        redirect_uri: app.redirectUri,
        state: pending.state,
    });
    return `${AUTHORIZE_URL}?${query}`;
}

/**
 * Finishes a sign-in on the redirect back from Dropbox: checks the return against the sign-in this tab started, once
 * only, and exchanges its code for the tokens. `returnUrl` is the address Dropbox sent the user back to, such as
 * `location.href`.
 *
 * @throws DropboxSignInError when the user declined, the return isn't this tab's sign-in, or Dropbox didn't exchange
 * the code.
 * @throws DOMException named `TimeoutError` when Dropbox doesn't answer within a minute.
 * @throws TypeError when there is no `sessionStorage` and no `storage` is given.
 */
export async function finishDropboxSignIn(app: DropboxApp, returnUrl: string | URL, options: DropboxSignInOptions = {}): Promise<DropboxTokens>
{
    const pending = takePending(storageOf(options));
    const params = new URL(returnUrl).searchParams;

    const error = params.get('error');
    if (error === 'access_denied') throw new DropboxSignInError('access_denied', 'The user declined on Dropbox\'s consent page.');
    if (error !== null) throw new DropboxSignInError('dropbox_error', `Dropbox sent the user back with the error "${error}".`);
    if (pending === undefined || params.get('state') !== pending.state)
    {
        throw new DropboxSignInError('state_mismatch', 'The return doesn\'t match a sign-in this tab started.');
    }
    const code = params.get('code');
    if (code === null || code === '') throw new DropboxSignInError('no_code', 'Dropbox sent the user back without an authorization code.');

    const response = await postToken(options.fetch, {
        code,
        grant_type: 'authorization_code',
        code_verifier: pending.verifier,
        client_id: app.appKey,
        redirect_uri: app.redirectUri,
    });
    if (!response.ok) throw new DropboxSignInError('exchange_failed', `Dropbox answered the code exchange with ${response.status}.`);

    const tokens = tokensOf(await response.json(), undefined);
    if (tokens === undefined) throw new DropboxSignInError('exchange_failed', 'Dropbox answered the code exchange without an access and a refresh token.');
    return tokens;
}

/**
 * Gets a new access token with the refresh token. A public client sends its app key only.
 *
 * @throws SyncTransportError with status 401, code `invalid_grant`, when Dropbox no longer accepts the refresh token:
 * the user disconnected the app, and has to sign in again. Any other answer that isn't a success throws it with
 * Dropbox's status.
 * @throws SyncProtocolError when Dropbox's answer carries no access token.
 * @throws DOMException named `TimeoutError` when Dropbox doesn't answer within a minute.
 */
export async function refreshDropboxTokens(appKey: string, tokens: DropboxTokens, options: { fetch?: FetchFunction | undefined } = {}): Promise<DropboxTokens>
{
    const response = await postToken(options.fetch, { grant_type: 'refresh_token', refresh_token: tokens.refreshToken, client_id: appKey });
    const body: unknown = await response.json().catch(() => undefined);
    if (!response.ok)
    {
        const oauthError = isRecord(body) && typeof body['error'] === 'string' ? body['error'] : undefined;
        if (oauthError === 'invalid_grant')
        {
            throw new SyncTransportError(401, { code: 'invalid_grant', message: 'Dropbox no longer accepts the sign-in. Sign in again.' });
        }
        throw new SyncTransportError(response.status, { code: oauthError, message: `Dropbox answered the token refresh with ${response.status}.` });
    }
    const refreshed = tokensOf(body, tokens.refreshToken);
    if (refreshed === undefined) throw new SyncProtocolError('Dropbox answered the token refresh without an access token.');
    return refreshed;
}

/**
 * The token source the transports take, over the tokens the app keeps: it gives the access token, and refreshes it 5
 * minutes before it expires, or when Dropbox has refused it as expired, and saves what the refresh returns. Calls
 * made at once share one refresh.
 *
 * The source throws `SyncTransportError` with status 401 when `load` finds no tokens, code `signed_out`, or Dropbox no
 * longer accepts the refresh token, code `invalid_grant`. A refresh Dropbox doesn't answer within a minute throws a
 * `DOMException` named `TimeoutError`, to every call that waits on it.
 */
export function dropboxTokenSource(options: DropboxTokenSourceOptions): DropboxTokenSource
{
    let refreshing: Promise<DropboxTokens> | undefined;

    const refresh = (tokens: DropboxTokens): Promise<DropboxTokens> => {
        refreshing ??= (async () => {
            const refreshed = await refreshDropboxTokens(options.appKey, tokens, { fetch: options.fetch });
            await options.save(refreshed);
            return refreshed;
        })().finally(() => {
            refreshing = undefined;
        });
        return refreshing;
    };

    return async (expired?: string) => {
        const tokens = await options.load();
        if (tokens === undefined) throw new SyncTransportError(401, { code: 'signed_out', message: 'No Dropbox account is signed in on this device.' });
        const stale = tokens.accessToken === expired || tokens.expiresAt - REFRESH_MARGIN_MS <= Date.now();
        return stale ? (await refresh(tokens)).accessToken : tokens.accessToken;
    };
}

/**
 * Ends the sign-in at Dropbox: the access token, and the refresh token with it, stop working. The app forgets its
 * tokens either way. Removing the app from the user's connected apps in Dropbox ends every device's sign-in instead.
 *
 * @throws SyncTransportError for an answer that isn't a success, with Dropbox's status.
 * @throws DOMException named `TimeoutError` when Dropbox doesn't answer within a minute.
 */
export async function revokeDropboxToken(accessToken: string, options: { fetch?: FetchFunction | undefined } = {}): Promise<void>
{
    const response = await fetchWithin(fetchOf(options.fetch), REVOKE_URL, { method: 'POST', headers: { Authorization: `Bearer ${accessToken}` } }, 'auth/token/revoke');
    if (!response.ok) throw new SyncTransportError(response.status, { message: `Dropbox answered the token revoke with ${response.status}.` });
}

function storageOf(options: DropboxSignInOptions): SignInStorage
{
    const storage = options.storage ?? (globalThis as { sessionStorage?: SignInStorage }).sessionStorage;
    if (storage === undefined) throw new TypeError('A Dropbox sign-in needs sessionStorage, or a storage given in its options.');
    return storage;
}

/** The sign-in this tab started, taken out so a return is accepted once. */
function takePending(storage: SignInStorage): PendingSignIn | undefined
{
    const text = storage.getItem(PENDING_KEY);
    storage.removeItem(PENDING_KEY);
    if (text === null) return undefined;
    let value: unknown;
    try
    {
        value = JSON.parse(text);
    }
    catch (error)
    {
        if (error instanceof SyntaxError) return undefined;
        throw error;
    }
    const { verifier, state } = isRecord(value) ? value : {};
    return typeof verifier === 'string' && typeof state === 'string' ? { verifier, state } : undefined;
}

/** A form body is a CORS simple request, so the token endpoint is called without a preflight. */
function postToken(fetch: FetchFunction | undefined, params: Record<string, string>): Promise<DropboxAnswer>
{
    return fetchWithin(fetchOf(fetch), TOKEN_URL, { method: 'POST', body: new URLSearchParams(params) }, 'oauth2/token');
}

/** The token endpoint's answer as tokens, or undefined when it has none. A refresh keeps the refresh token it had. */
function tokensOf(body: unknown, refreshToken: string | undefined): DropboxTokens | undefined
{
    const { access_token: accessToken, expires_in: expiresIn, refresh_token: newRefreshToken } = isRecord(body) ? body : {};
    const kept = typeof newRefreshToken === 'string' ? newRefreshToken : refreshToken;
    if (typeof accessToken !== 'string' || typeof expiresIn !== 'number' || kept === undefined) return undefined;
    return { accessToken, expiresAt: Date.now() + expiresIn * 1000, refreshToken: kept };
}

/** Called as a plain function: a browser's fetch throws when `this` is anything but the window. */
function fetchOf(fetch: FetchFunction | undefined): FetchFunction
{
    return fetch === undefined ? (url, init) => globalThis.fetch(url, init) : (url, init) => fetch(url, init);
}

/** `bytes` random bytes, base64url: the verifier's 48 make 64 characters, within RFC 7636's 43 to 128. */
function randomUrlSafe(bytes: number): string
{
    return toBase64Url(crypto.getRandomValues(new Uint8Array(bytes)));
}
