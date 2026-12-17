// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { toBase64Url } from '../../core/index.js';
import { isRecord } from '../../sync/cloud-files.js';
import { SyncProtocolError, SyncTransportError } from '../../sync/errors.js';
import type { FetchFunction } from '../../sync/fetch-client.js';
import { fetchWithin, type TimedAnswer } from '../../sync/time-limit.js';
import type { OneDriveTokenSource } from './onedrive-client.js';

/** Microsoft's sign-in for personal accounts: the `consumers` address, so a work or school account is refused at the start. */
const AUTHORITY = 'https://login.microsoftonline.com/consumers/oauth2/v2.0';
const AUTHORIZE_URL = `${AUTHORITY}/authorize`;
const TOKEN_URL = `${AUTHORITY}/token`;

/**
 * What the sign-in asks for: the app's own folder only, a refresh token, and the account's name, which the id token
 * carries and which `loginHint` gives back to Microsoft to sign in again.
 */
const SCOPE = 'Files.ReadWrite.AppFolder offline_access openid profile';

/** Where a sign-in keeps its PKCE verifier and `state` while the user is on Microsoft's sign-in page. */
const PENDING_KEY = 'conseal.onedrive.sign-in';

/** How long before a token expires it is refreshed, so no request leaves with a token about to lapse. */
const REFRESH_MARGIN_MS = 5 * 60 * 1000;

/** The app as the Microsoft Entra admin center has it. Neither value is secret: a sign-in with PKCE needs no app secret. */
export interface OneDriveApp
{
    /** The application (client) ID. */
    clientId: string;
    /** The address Microsoft sends the user back to, exactly as the app's single-page application redirect URI. */
    redirectUri: string;
}

/** The tokens a sign-in returns. Keep them on the device only. */
export interface OneDriveTokens
{
    accessToken: string;
    /** When the access token expires, in Unix milliseconds. */
    expiresAt: number;
    /**
     * Gets a new access token for 24 hours after the sign-in, which is as long as Microsoft lets a browser app's refresh
     * token live, whatever the user does: refreshing doesn't extend it.
     */
    refreshToken: string;
    /** The account's sign-in name, from the id token: pass it to `startOneDriveSignIn` to sign in again. Undefined when Microsoft sent none. */
    loginHint?: string | undefined;
}

/** What a sign-in keeps between leaving for Microsoft and coming back: `sessionStorage`, or a stand-in. */
export interface SignInStorage
{
    getItem(key: string): string | null;
    setItem(key: string, value: string): void;
    removeItem(key: string): void;
}

export interface OneDriveSignInOptions
{
    /** Where the sign-in keeps its verifier and `state`. Defaults to `sessionStorage`, which keeps them for the tab. */
    storage?: SignInStorage | undefined;
    /** The app's `fetch`. Defaults to the global one. */
    fetch?: FetchFunction | undefined;
}

export interface OneDriveStartOptions extends OneDriveSignInOptions
{
    /**
     * The account's sign-in name, `OneDriveTokens.loginHint` of an earlier sign-in. Microsoft then skips the account
     * picker: a user who is still signed in to Microsoft is asked only to confirm, and one who isn't, for their password.
     */
    loginHint?: string | undefined;
}

export interface OneDriveTokenSourceOptions
{
    /** The application (client) ID. */
    clientId: string;
    /** The tokens the app keeps, or undefined when no Microsoft account is signed in on the device. */
    load: () => Promise<OneDriveTokens | undefined>;
    /** Keeps the tokens a refresh returns, in place of the ones `load` gave. */
    save: (tokens: OneDriveTokens) => Promise<void>;
    /** The app's `fetch`. Defaults to the global one. */
    fetch?: FetchFunction | undefined;
}

export type OneDriveSignInErrorCode =
    /** The user declined on Microsoft's sign-in page. */
    | 'access_denied'
    /** Microsoft sent the user back with another error. */
    | 'microsoft_error'
    /** The return doesn't match a sign-in this tab started: started elsewhere, used already, or forged. */
    | 'state_mismatch'
    /** The return carries no authorization code. */
    | 'no_code'
    /** Microsoft didn't exchange the code for tokens. */
    | 'exchange_failed';

/** A sign-in to Microsoft didn't finish. `code` says why. */
export class OneDriveSignInError extends Error
{
    public readonly code: OneDriveSignInErrorCode;

    constructor(code: OneDriveSignInErrorCode, message: string)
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
 * Starts a sign-in to the user's personal Microsoft account: OAuth's authorization code with PKCE, as a public client
 * with no app secret. Returns the address of Microsoft's sign-in page, to send the user to. The verifier and `state` it
 * makes wait in `storage` for `finishOneDriveSignIn`, on the redirect back. The sign-in asks for a refresh token, which
 * outlives the access token's hour for 24 hours, so the app signs in again once a day: `onedriveTokenSource` throws
 * `401 invalid_grant` then, and this starts it with the account's `loginHint`.
 *
 * It sends no `prompt=none`, which Microsoft answers `interaction_required` for a browser app that comes back to its
 * page by redirect. The user may see one page of Microsoft's, asking to confirm the app.
 *
 * @throws TypeError when there is no `sessionStorage` and no `storage` is given.
 */
export async function startOneDriveSignIn(app: OneDriveApp, options: OneDriveStartOptions = {}): Promise<string>
{
    const pending: PendingSignIn = { verifier: randomUrlSafe(48), state: randomUrlSafe(16) };
    storageOf(options).setItem(PENDING_KEY, JSON.stringify(pending));

    const challenge = toBase64Url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pending.verifier)));
    const query = new URLSearchParams({
        client_id: app.clientId,
        response_type: 'code',
        redirect_uri: app.redirectUri,
        response_mode: 'query',
        scope: SCOPE,
        code_challenge: challenge,
        code_challenge_method: 'S256',
        state: pending.state,
    });
    if (options.loginHint !== undefined && options.loginHint !== '') query.set('login_hint', options.loginHint);
    return `${AUTHORIZE_URL}?${query}`;
}

/**
 * Finishes a sign-in on the redirect back from Microsoft: checks the return against the sign-in this tab started, once
 * only, and exchanges its code for the tokens. `returnUrl` is the address Microsoft sent the user back to, such as
 * `location.href`.
 *
 * @throws OneDriveSignInError when the user declined, the return isn't this tab's sign-in, or Microsoft didn't
 * exchange the code.
 * @throws DOMException named `TimeoutError` when Microsoft doesn't answer within a minute.
 * @throws TypeError when there is no `sessionStorage` and no `storage` is given.
 */
export async function finishOneDriveSignIn(app: OneDriveApp, returnUrl: string | URL, options: OneDriveSignInOptions = {}): Promise<OneDriveTokens>
{
    const pending = takePending(storageOf(options));
    const params = new URL(returnUrl).searchParams;

    const error = params.get('error');
    if (error === 'access_denied') throw new OneDriveSignInError('access_denied', 'The user declined on Microsoft\'s sign-in page.');
    if (error !== null) throw new OneDriveSignInError('microsoft_error', `Microsoft sent the user back with the error "${error}".`);
    if (pending === undefined || params.get('state') !== pending.state)
    {
        throw new OneDriveSignInError('state_mismatch', 'The return doesn\'t match a sign-in this tab started.');
    }
    const code = params.get('code');
    if (code === null || code === '') throw new OneDriveSignInError('no_code', 'Microsoft sent the user back without an authorization code.');

    const response = await postToken(options.fetch, {
        client_id: app.clientId,
        scope: SCOPE,
        grant_type: 'authorization_code',
        code,
        redirect_uri: app.redirectUri,
        code_verifier: pending.verifier,
    });
    if (!response.ok) throw new OneDriveSignInError('exchange_failed', `Microsoft answered the code exchange with ${response.status}.`);

    const tokens = tokensOf(await response.json(), undefined, undefined);
    if (tokens === undefined) throw new OneDriveSignInError('exchange_failed', 'Microsoft answered the code exchange without an access and a refresh token.');
    return tokens;
}

/**
 * Gets a new access token with the refresh token. A public client sends its client ID only. Microsoft may send a new
 * refresh token, which replaces the old one, with the same 24 hours it had left.
 *
 * @throws SyncTransportError with status 401, code `invalid_grant`, when Microsoft no longer accepts the refresh token:
 * the 24 hours of a browser app's refresh token are over, or Microsoft wants the user to sign in, and the app signs in
 * again. Any other answer that isn't a success throws it with Microsoft's status.
 * @throws SyncProtocolError when Microsoft's answer carries no access token.
 * @throws DOMException named `TimeoutError` when Microsoft doesn't answer within a minute.
 */
export async function refreshOneDriveTokens(clientId: string, tokens: OneDriveTokens, options: { fetch?: FetchFunction | undefined } = {}): Promise<OneDriveTokens>
{
    const response = await postToken(options.fetch, {
        client_id: clientId,
        scope: SCOPE,
        grant_type: 'refresh_token',
        refresh_token: tokens.refreshToken,
    });
    const body: unknown = await response.json().catch(() => undefined);
    if (!response.ok)
    {
        const oauthError = isRecord(body) && typeof body['error'] === 'string' ? body['error'] : undefined;
        // `interaction_required` is Microsoft asking for a sign-in too, such as after a change to the account's security.
        if (oauthError === 'invalid_grant' || oauthError === 'interaction_required')
        {
            throw new SyncTransportError(401, { code: 'invalid_grant', message: 'Microsoft no longer accepts the sign-in. Sign in again.' });
        }
        throw new SyncTransportError(response.status, { code: oauthError, message: `Microsoft answered the token refresh with ${response.status}.` });
    }
    const refreshed = tokensOf(body, tokens.refreshToken, tokens.loginHint);
    if (refreshed === undefined) throw new SyncProtocolError('Microsoft answered the token refresh without an access token.');
    return refreshed;
}

/**
 * The token source the transports take, over the tokens the app keeps: it gives the access token, and refreshes it 5
 * minutes before it expires, or when Microsoft has refused it, and saves what the refresh returns. Calls made at once
 * share one refresh.
 *
 * The source throws `SyncTransportError` with status 401 when `load` finds no tokens, code `signed_out`, or Microsoft no
 * longer accepts the refresh token, code `invalid_grant`: the app signs in again (`startOneDriveSignIn`), which a
 * browser app has to do every 24 hours. A refresh Microsoft doesn't answer within a minute throws a `DOMException`
 * named `TimeoutError`, to every call that waits on it.
 */
export function onedriveTokenSource(options: OneDriveTokenSourceOptions): OneDriveTokenSource
{
    let refreshing: Promise<OneDriveTokens> | undefined;

    const refresh = (tokens: OneDriveTokens): Promise<OneDriveTokens> => {
        refreshing ??= (async () => {
            const refreshed = await refreshOneDriveTokens(options.clientId, tokens, { fetch: options.fetch });
            await options.save(refreshed);
            return refreshed;
        })().finally(() => {
            refreshing = undefined;
        });
        return refreshing;
    };

    return async (expired?: string) => {
        const tokens = await options.load();
        if (tokens === undefined) throw new SyncTransportError(401, { code: 'signed_out', message: 'No Microsoft account is signed in on this device.' });
        const stale = tokens.accessToken === expired || tokens.expiresAt - REFRESH_MARGIN_MS <= Date.now();
        return stale ? (await refresh(tokens)).accessToken : tokens.accessToken;
    };
}

function storageOf(options: OneDriveSignInOptions): SignInStorage
{
    const storage = options.storage ?? (globalThis as { sessionStorage?: SignInStorage }).sessionStorage;
    if (storage === undefined) throw new TypeError('A OneDrive sign-in needs sessionStorage, or a storage given in its options.');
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
function postToken(fetch: FetchFunction | undefined, params: Record<string, string>): Promise<TimedAnswer>
{
    return fetchWithin('Microsoft', fetchOf(fetch), TOKEN_URL, { method: 'POST', body: new URLSearchParams(params) }, 'oauth2/v2.0/token');
}

/**
 * The token endpoint's answer as tokens, or undefined when it has none. A refresh keeps the refresh token and the
 * account name it had, unless the answer carries new ones.
 */
function tokensOf(body: unknown, refreshToken: string | undefined, loginHint: string | undefined): OneDriveTokens | undefined
{
    const { access_token: accessToken, expires_in: expiresIn, refresh_token: newRefreshToken, id_token: idToken } = isRecord(body) ? body : {};
    const kept = typeof newRefreshToken === 'string' ? newRefreshToken : refreshToken;
    if (typeof accessToken !== 'string' || typeof expiresIn !== 'number' || kept === undefined) return undefined;
    return {
        accessToken,
        expiresAt: Date.now() + expiresIn * 1000,
        refreshToken: kept,
        loginHint: typeof idToken === 'string' ? usernameOf(idToken) ?? loginHint : loginHint,
    };
}

/**
 * The account's sign-in name an id token carries, `preferred_username`. The token's signature isn't checked: the name
 * only goes back to Microsoft as a hint, and decides nothing.
 */
function usernameOf(idToken: string): string | undefined
{
    const payload = idToken.split('.')[1];
    if (payload === undefined) return undefined;
    try
    {
        const bytes = Uint8Array.from(atob(payload.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0));
        const claims: unknown = JSON.parse(new TextDecoder().decode(bytes));
        const name = isRecord(claims) ? claims['preferred_username'] : undefined;
        return typeof name === 'string' && name !== '' ? name : undefined;
    }
    catch
    {
        // A token that isn't the three parts of a JWT, or whose payload isn't JSON, gives no name.
        return undefined;
    }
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
