import { toBase64Url } from '../../../src/core/index.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
    finishOneDriveSignIn,
    OneDriveSignInError,
    onedriveTokenSource,
    refreshOneDriveTokens,
    startOneDriveSignIn,
    type OneDriveTokens,
    type SignInStorage,
} from '../../../src/cloud/onedrive/sign-in.js';
import { SyncTransportError } from '../../../src/sync/errors.js';
import { FakeOneDrive } from '../../support/fake-onedrive.js';
import { silentFetch } from '../../support/silent-fetch.js';
import { stubFetch } from '../../support/stub-fetch.js';

const APP = { clientId: 'client-id', redirectUri: 'https://app.example/onedrive' };

/** `sessionStorage` for one tab. */
function tab(): SignInStorage & { items: Map<string, string> }
{
    const items = new Map<string, string>();
    return {
        items,
        getItem: key => items.get(key) ?? null,
        setItem: (key, value) => {
            items.set(key, value);
        },
        removeItem: key => {
            items.delete(key);
        },
    };
}

/** The token endpoint, answering a code exchange with tokens. */
function tokenEndpoint(status = 200)
{
    return stubFetch(() => ({
        status,
        body: status === 200
            ? { access_token: 'access', token_type: 'Bearer', expires_in: 3599, refresh_token: 'refresh' }
            : { error: 'invalid_grant', error_description: 'AADSTS70000: The code is not valid.' },
    }));
}

/** An id token that carries claims, as a JWT does, though Microsoft's signature isn't one this code can check. */
function idToken(claims: unknown): string
{
    const part = (value: unknown): string => toBase64Url(new TextEncoder().encode(JSON.stringify(value)));
    return `${part({ alg: 'RS256' })}.${part(claims)}.signature`;
}

describe('startOneDriveSignIn', () => {
    it('sends the user to Microsoft\'s sign-in page for personal accounts with a PKCE challenge, asking for the app folder and a refresh token', async () => {
        const storage = tab();

        const url = new URL(await startOneDriveSignIn(APP, { storage }));

        expect(url.origin + url.pathname).toBe('https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize');
        expect(Object.fromEntries(url.searchParams)).toMatchObject({
            client_id: 'client-id',
            response_type: 'code',
            response_mode: 'query',
            code_challenge_method: 'S256',
            redirect_uri: APP.redirectUri,
        });
        expect(url.searchParams.get('scope')?.split(' ').sort()).toEqual(['Files.ReadWrite.AppFolder', 'offline_access', 'openid', 'profile']);
        const pending = JSON.parse([...storage.items.values()][0] ?? '{}');
        const challenge = toBase64Url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pending.verifier)));
        expect(url.searchParams.get('code_challenge')).toBe(challenge);
        expect(url.searchParams.get('state')).toBe(pending.state);
        expect(pending.verifier).toMatch(/^[A-Za-z0-9_-]{64}$/);
    });

    it('asks for no more of the user\'s OneDrive than the app\'s own folder', async () => {
        const url = new URL(await startOneDriveSignIn(APP, { storage: tab() }));

        const scopes = url.searchParams.get('scope')?.split(' ') ?? [];
        expect(scopes.filter(scope => scope.startsWith('Files.'))).toEqual(['Files.ReadWrite.AppFolder']);
    });

    it('sends no prompt, which Microsoft answers with interaction_required when the app comes back by redirect', async () => {
        const url = new URL(await startOneDriveSignIn(APP, { storage: tab(), loginHint: 'ada@example.com' }));

        expect(url.searchParams.has('prompt')).toBe(false);
    });

    it('names the account in a login hint, so Microsoft skips the account picker', async () => {
        const url = new URL(await startOneDriveSignIn(APP, { storage: tab(), loginHint: 'ada@example.com' }));

        expect(url.searchParams.get('login_hint')).toBe('ada@example.com');
    });

    it('sends no login hint when there is none, or an empty one', async () => {
        for (const loginHint of [undefined, ''])
        {
            const url = new URL(await startOneDriveSignIn(APP, { storage: tab(), loginHint }));
            expect(url.searchParams.has('login_hint')).toBe(false);
        }
    });

    it('needs a storage where there is no sessionStorage', async () => {
        await expect(startOneDriveSignIn(APP)).rejects.toThrow(TypeError);
    });
});

describe('finishOneDriveSignIn', () => {
    async function started(): Promise<{ storage: ReturnType<typeof tab>; state: string }>
    {
        const storage = tab();
        const url = new URL(await startOneDriveSignIn(APP, { storage }));
        return { storage, state: url.searchParams.get('state') ?? '' };
    }

    it('exchanges the code for tokens with the verifier, and no app secret', async () => {
        const { storage, state } = await started();
        const endpoint = tokenEndpoint();

        const tokens = await finishOneDriveSignIn(APP, `${APP.redirectUri}?code=the-code&state=${state}`, { storage, fetch: endpoint.fetch });

        expect(tokens).toMatchObject({ accessToken: 'access', refreshToken: 'refresh' });
        expect(tokens.expiresAt).toBeGreaterThan(Date.now() + 3_500_000);
        expect(endpoint.sent[0]?.url).toBe('https://login.microsoftonline.com/consumers/oauth2/v2.0/token');
    });

    it('keeps the account\'s sign-in name from the id token, for the next sign-in\'s hint', async () => {
        const { storage, state } = await started();
        const endpoint = stubFetch(() => ({
            status: 200,
            body: { access_token: 'a', expires_in: 3599, refresh_token: 'r', id_token: idToken({ preferred_username: 'ada@example.com', name: 'Ada' }) },
        }));

        const tokens = await finishOneDriveSignIn(APP, `${APP.redirectUri}?code=the-code&state=${state}`, { storage, fetch: endpoint.fetch });

        expect(tokens.loginHint).toBe('ada@example.com');
    });

    it('has no sign-in name when the id token is missing, or isn\'t one', async () => {
        for (const id_token of [undefined, 'not a token', idToken({ sub: 'x' }), idToken({ preferred_username: '' }), 'a.%%%.c'])
        {
            const { storage, state } = await started();
            const endpoint = stubFetch(() => ({ status: 200, body: { access_token: 'a', expires_in: 3599, refresh_token: 'r', id_token } }));

            const tokens = await finishOneDriveSignIn(APP, `${APP.redirectUri}?code=the-code&state=${state}`, { storage, fetch: endpoint.fetch });

            expect(tokens.loginHint).toBeUndefined();
        }
    });

    it('accepts a return once', async () => {
        const { storage, state } = await started();
        const endpoint = tokenEndpoint();
        const returnUrl = `${APP.redirectUri}?code=the-code&state=${state}`;
        await finishOneDriveSignIn(APP, returnUrl, { storage, fetch: endpoint.fetch });

        await expect(finishOneDriveSignIn(APP, returnUrl, { storage, fetch: endpoint.fetch })).rejects.toMatchObject({ code: 'state_mismatch' });
    });

    it('refuses a return whose state isn\'t this tab\'s sign-in', async () => {
        const { storage } = await started();

        const finish = finishOneDriveSignIn(APP, `${APP.redirectUri}?code=the-code&state=forged`, { storage, fetch: tokenEndpoint().fetch });

        await expect(finish).rejects.toMatchObject({ code: 'state_mismatch' });
    });

    it('refuses a return when this tab started no sign-in', async () => {
        const finish = finishOneDriveSignIn(APP, `${APP.redirectUri}?code=the-code&state=any`, { storage: tab(), fetch: tokenEndpoint().fetch });

        await expect(finish).rejects.toMatchObject({ code: 'state_mismatch' });
    });

    it('says when the user declined, Microsoft sent another error, or no code came', async () => {
        const declined = await started();
        await expect(finishOneDriveSignIn(APP, `${APP.redirectUri}?error=access_denied&state=${declined.state}`, { storage: declined.storage }))
            .rejects.toMatchObject({ code: 'access_denied' });

        const failed = await started();
        await expect(finishOneDriveSignIn(APP, `${APP.redirectUri}?error=server_error&state=${failed.state}`, { storage: failed.storage }))
            .rejects.toMatchObject({ code: 'microsoft_error' });

        const empty = await started();
        await expect(finishOneDriveSignIn(APP, `${APP.redirectUri}?state=${empty.state}`, { storage: empty.storage }))
            .rejects.toMatchObject({ code: 'no_code' });
    });

    it('says when Microsoft didn\'t exchange the code, or sent no refresh token', async () => {
        const refused = await started();
        const finish = finishOneDriveSignIn(APP, `${APP.redirectUri}?code=the-code&state=${refused.state}`, { storage: refused.storage, fetch: tokenEndpoint(400).fetch });
        await expect(finish).rejects.toBeInstanceOf(OneDriveSignInError);
        await expect(finish).rejects.toMatchObject({ code: 'exchange_failed' });

        const bare = await started();
        const endpoint = stubFetch(() => ({ status: 200, body: { access_token: 'a', expires_in: 3599 } }));
        await expect(finishOneDriveSignIn(APP, `${APP.redirectUri}?code=the-code&state=${bare.state}`, { storage: bare.storage, fetch: endpoint.fetch }))
            .rejects.toMatchObject({ code: 'exchange_failed' });
    });

    it('signs in against a fake Microsoft end to end, and the access token works there', async () => {
        const onedrive = new FakeOneDrive();
        const { storage, state } = await started();

        const tokens = await finishOneDriveSignIn(APP, `${APP.redirectUri}?code=code-1&state=${state}`, { storage, fetch: onedrive.fetch });

        expect(onedrive.accessTokens.has(tokens.accessToken)).toBe(true);
        expect(tokens.loginHint).toBe('ada@example.com');
    });
});

describe('refreshOneDriveTokens', () => {
    afterEach(() => {
        vi.useRealTimers();
    });

    it('gets a new access token and rotates the refresh token, keeping the account name', async () => {
        const onedrive = new FakeOneDrive();
        const tokens: OneDriveTokens = { accessToken: 'token-1', expiresAt: 0, refreshToken: 'refresh-1', loginHint: 'ada@example.com' };

        const refreshed = await refreshOneDriveTokens('client-id', tokens, { fetch: onedrive.fetch });

        expect(onedrive.accessTokens.has(refreshed.accessToken)).toBe(true);
        expect(refreshed.refreshToken).not.toBe('refresh-1');
        expect(onedrive.refreshTokens.has(refreshed.refreshToken)).toBe(true);
        expect(refreshed.loginHint).toBe('ada@example.com');
    });

    it('keeps the refresh token and the account name when Microsoft sends no new ones', async () => {
        const endpoint = stubFetch(() => ({ status: 200, body: { access_token: 'a2', expires_in: 3599 } }));
        const tokens: OneDriveTokens = { accessToken: 'a1', expiresAt: 0, refreshToken: 'r1', loginHint: 'ada@example.com' };

        const refreshed = await refreshOneDriveTokens('client-id', tokens, { fetch: endpoint.fetch });

        expect(refreshed).toMatchObject({ accessToken: 'a2', refreshToken: 'r1', loginHint: 'ada@example.com' });
    });

    it('sends the client ID and the refresh token, and no app secret', async () => {
        const onedrive = new FakeOneDrive();

        await refreshOneDriveTokens('client-id', { accessToken: 'token-1', expiresAt: 0, refreshToken: 'refresh-1' }, { fetch: onedrive.fetch });

        expect(onedrive.tokenRequests).toEqual([{
            client_id: 'client-id',
            scope: 'Files.ReadWrite.AppFolder offline_access openid profile',
            grant_type: 'refresh_token',
            refresh_token: 'refresh-1',
        }]);
    });

    it('throws a 401 when Microsoft no longer accepts the refresh token, as after the 24 hours of a browser app\'s', async () => {
        const onedrive = new FakeOneDrive();
        onedrive.endRefreshTokens();
        const tokens: OneDriveTokens = { accessToken: 'token-1', expiresAt: 0, refreshToken: 'refresh-1' };

        const caught = await refreshOneDriveTokens('client-id', tokens, { fetch: onedrive.fetch }).catch((error: unknown) => error);

        expect(caught).toBeInstanceOf(SyncTransportError);
        expect(caught).toMatchObject({ status: 401, code: 'invalid_grant' });
    });

    it('throws a 401 too when Microsoft asks for a sign-in, as after a change to the account\'s security', async () => {
        const endpoint = stubFetch(() => ({ status: 400, body: { error: 'interaction_required' } }));

        const caught = await refreshOneDriveTokens('client-id', { accessToken: 'a', expiresAt: 0, refreshToken: 'r' }, { fetch: endpoint.fetch }).catch((error: unknown) => error);

        expect(caught).toMatchObject({ status: 401, code: 'invalid_grant' });
    });

    it('throws any other refusal with Microsoft\'s status and error', async () => {
        const endpoint = stubFetch(() => ({ status: 503, body: { error: 'temporarily_unavailable' } }));

        const caught = await refreshOneDriveTokens('client-id', { accessToken: 'a', expiresAt: 0, refreshToken: 'r' }, { fetch: endpoint.fetch }).catch((error: unknown) => error);

        expect(caught).toBeInstanceOf(SyncTransportError);
        expect(caught).toMatchObject({ status: 503, code: 'temporarily_unavailable' });
    });

    it('gives up on a refresh Microsoft never answers, so the calls waiting on the token don\'t wait for ever', async () => {
        const silent = silentFetch();
        const tokens: OneDriveTokens = { accessToken: 'token-1', expiresAt: 0, refreshToken: 'refresh-1' };
        vi.useFakeTimers();

        const refreshing = refreshOneDriveTokens('client-id', tokens, { fetch: silent.fetch }).catch((error: unknown) => error);
        await vi.advanceTimersByTimeAsync(60_000);

        expect(await refreshing).toMatchObject({ name: 'TimeoutError', message: expect.stringContaining('oauth2/v2.0/token') });
    });
});

describe('onedriveTokenSource', () => {
    function source(onedrive: FakeOneDrive, initial: OneDriveTokens | undefined)
    {
        const state = { kept: initial, saves: 0 };
        const accessToken = onedriveTokenSource({
            clientId: 'client-id',
            load: async () => state.kept,
            save: async tokens => {
                state.kept = tokens;
                state.saves++;
            },
            fetch: onedrive.fetch,
        });
        return { state, accessToken };
    }

    it('gives the kept token while it has more than 5 minutes left', async () => {
        const onedrive = new FakeOneDrive();
        const { accessToken, state } = source(onedrive, { accessToken: 'token-1', expiresAt: Date.now() + 10 * 60_000, refreshToken: 'refresh-1' });

        expect(await accessToken()).toBe('token-1');
        expect(state.saves).toBe(0);
        expect(onedrive.tokenRequests).toEqual([]);
    });

    it('refreshes a token about to expire, once for calls made at once, and saves it', async () => {
        const onedrive = new FakeOneDrive();
        const { accessToken, state } = source(onedrive, { accessToken: 'token-1', expiresAt: Date.now() + 60_000, refreshToken: 'refresh-1' });

        const tokens = await Promise.all([accessToken(), accessToken(), accessToken()]);

        expect(new Set(tokens).size).toBe(1);
        expect(tokens[0]).not.toBe('token-1');
        expect(state.saves).toBe(1);
        expect(state.kept?.accessToken).toBe(tokens[0]);
        expect(onedrive.tokenRequests).toHaveLength(1);
    });

    it('refreshes a token Microsoft refused as expired, though it looked fresh', async () => {
        const onedrive = new FakeOneDrive();
        const { accessToken } = source(onedrive, { accessToken: 'token-1', expiresAt: Date.now() + 60 * 60_000, refreshToken: 'refresh-1' });

        const fresh = await accessToken('token-1');

        expect(fresh).not.toBe('token-1');
        expect(onedrive.accessTokens.has(fresh)).toBe(true);
    });

    it('refreshes again later: each refresh token is used once, and the new one is kept', async () => {
        const onedrive = new FakeOneDrive();
        const { accessToken, state } = source(onedrive, { accessToken: 'token-1', expiresAt: 0, refreshToken: 'refresh-1' });
        const first = await accessToken();
        expect(state.kept?.refreshToken).not.toBe('refresh-1');
        state.kept = { ...state.kept as OneDriveTokens, expiresAt: 0 };

        const second = await accessToken();

        expect(second).not.toBe(first);
        expect(state.saves).toBe(2);
    });

    it('throws a 401 when no Microsoft account is signed in', async () => {
        const { accessToken } = source(new FakeOneDrive(), undefined);

        await expect(accessToken()).rejects.toMatchObject({ status: 401, code: 'signed_out' });
    });

    it('throws a 401 invalid_grant once the refresh token has lapsed, and keeps what it had', async () => {
        const onedrive = new FakeOneDrive();
        onedrive.endRefreshTokens();
        const { accessToken, state } = source(onedrive, { accessToken: 'token-1', expiresAt: 0, refreshToken: 'refresh-1', loginHint: 'ada@example.com' });

        await expect(accessToken()).rejects.toMatchObject({ status: 401, code: 'invalid_grant' });

        expect(state.saves).toBe(0);
        expect(state.kept?.loginHint).toBe('ada@example.com');
    });

    it('tries a refresh again after one failed, since the failed one is no longer shared', async () => {
        const onedrive = new FakeOneDrive();
        onedrive.endRefreshTokens();
        const { accessToken } = source(onedrive, { accessToken: 'token-1', expiresAt: 0, refreshToken: 'refresh-1' });
        await expect(accessToken()).rejects.toMatchObject({ code: 'invalid_grant' });
        onedrive.refreshTokens.add('refresh-1');

        expect(await accessToken()).not.toBe('token-1');
    });
});
