import { toBase64Url } from '../../../src/core/index.js';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
    DropboxSignInError,
    dropboxTokenSource,
    finishDropboxSignIn,
    refreshDropboxTokens,
    revokeDropboxToken,
    startDropboxSignIn,
    type DropboxTokens,
    type SignInStorage,
} from '../../../src/cloud/dropbox/sign-in.js';
import { SyncTransportError } from '../../../src/sync/errors.js';
import { FakeDropbox } from '../../support/fake-dropbox.js';
import { silentFetch } from '../../support/silent-fetch.js';
import { stubFetch } from '../../support/stub-fetch.js';

const APP = { appKey: 'app-key', redirectUri: 'https://app.example/dropbox' };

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
        body: status === 200 ? { access_token: 'access', token_type: 'bearer', expires_in: 14_400, refresh_token: 'refresh' } : { error: 'invalid_grant' },
    }));
}

describe('startDropboxSignIn', () => {
    it('sends the user to Dropbox\'s consent page with a PKCE challenge, asking for a refresh token', async () => {
        const storage = tab();

        const url = new URL(await startDropboxSignIn(APP, { storage }));

        expect(url.origin + url.pathname).toBe('https://www.dropbox.com/oauth2/authorize');
        expect(Object.fromEntries(url.searchParams)).toMatchObject({
            client_id: 'app-key',
            response_type: 'code',
            code_challenge_method: 'S256',
            token_access_type: 'offline',
            redirect_uri: APP.redirectUri,
        });
        const pending = JSON.parse([...storage.items.values()][0] ?? '{}');
        const challenge = toBase64Url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(pending.verifier)));
        expect(url.searchParams.get('code_challenge')).toBe(challenge);
        expect(url.searchParams.get('state')).toBe(pending.state);
        expect(pending.verifier).toMatch(/^[A-Za-z0-9_-]{64}$/);
    });

    it('needs a storage where there is no sessionStorage', async () => {
        await expect(startDropboxSignIn(APP)).rejects.toThrow(TypeError);
    });
});

describe('finishDropboxSignIn', () => {
    async function started(): Promise<{ storage: ReturnType<typeof tab>; state: string }>
    {
        const storage = tab();
        const url = new URL(await startDropboxSignIn(APP, { storage }));
        return { storage, state: url.searchParams.get('state') ?? '' };
    }

    it('exchanges the code for tokens with the verifier, and no app secret', async () => {
        const { storage, state } = await started();
        const endpoint = tokenEndpoint();

        const tokens = await finishDropboxSignIn(APP, `${APP.redirectUri}?code=the-code&state=${state}`, { storage, fetch: endpoint.fetch });

        expect(tokens).toMatchObject({ accessToken: 'access', refreshToken: 'refresh' });
        expect(tokens.expiresAt).toBeGreaterThan(Date.now() + 14_000_000);
        expect(endpoint.sent[0]?.url).toBe('https://api.dropboxapi.com/oauth2/token');
    });

    it('accepts a return once', async () => {
        const { storage, state } = await started();
        const endpoint = tokenEndpoint();
        const returnUrl = `${APP.redirectUri}?code=the-code&state=${state}`;
        await finishDropboxSignIn(APP, returnUrl, { storage, fetch: endpoint.fetch });

        await expect(finishDropboxSignIn(APP, returnUrl, { storage, fetch: endpoint.fetch })).rejects.toMatchObject({ code: 'state_mismatch' });
    });

    it('refuses a return whose state isn\'t this tab\'s sign-in', async () => {
        const { storage } = await started();

        const finish = finishDropboxSignIn(APP, `${APP.redirectUri}?code=the-code&state=forged`, { storage, fetch: tokenEndpoint().fetch });

        await expect(finish).rejects.toMatchObject({ code: 'state_mismatch' });
    });

    it('says when the user declined, or Dropbox didn\'t exchange the code', async () => {
        const declined = await started();
        await expect(finishDropboxSignIn(APP, `${APP.redirectUri}?error=access_denied&state=${declined.state}`, { storage: declined.storage }))
            .rejects.toMatchObject({ code: 'access_denied' });

        const refused = await started();
        const finish = finishDropboxSignIn(APP, `${APP.redirectUri}?code=the-code&state=${refused.state}`, { storage: refused.storage, fetch: tokenEndpoint(400).fetch });
        await expect(finish).rejects.toBeInstanceOf(DropboxSignInError);
        await expect(finish).rejects.toMatchObject({ code: 'exchange_failed' });
    });
});

describe('refreshDropboxTokens', () => {
    afterEach(() => {
        vi.useRealTimers();
    });

    it('gets a new access token and keeps the refresh token', async () => {
        const dropbox = new FakeDropbox();
        const tokens = { accessToken: 'token-1', expiresAt: 0, refreshToken: 'refresh-1' };

        const refreshed = await refreshDropboxTokens('app-key', tokens, { fetch: dropbox.fetch });

        expect(refreshed.refreshToken).toBe('refresh-1');
        expect(dropbox.accessTokens.has(refreshed.accessToken)).toBe(true);
    });

    it('throws a 401 when Dropbox no longer accepts the refresh token', async () => {
        const dropbox = new FakeDropbox();
        const tokens = { accessToken: 'token-1', expiresAt: 0, refreshToken: 'disconnected' };

        const caught = await refreshDropboxTokens('app-key', tokens, { fetch: dropbox.fetch }).catch((error: unknown) => error);

        expect(caught).toBeInstanceOf(SyncTransportError);
        expect(caught).toMatchObject({ status: 401, code: 'invalid_grant' });
    });

    it('gives up on a refresh Dropbox never answers, so the calls waiting on the token don\'t wait for ever', async () => {
        const silent = silentFetch();
        const tokens = { accessToken: 'token-1', expiresAt: 0, refreshToken: 'refresh-1' };
        vi.useFakeTimers();

        const refreshing = refreshDropboxTokens('app-key', tokens, { fetch: silent.fetch }).catch((error: unknown) => error);
        await vi.advanceTimersByTimeAsync(60_000);

        expect(await refreshing).toMatchObject({ name: 'TimeoutError', message: expect.stringContaining('oauth2/token') });
    });
});

describe('dropboxTokenSource', () => {
    function source(dropbox: FakeDropbox, initial: DropboxTokens | undefined)
    {
        const state = { kept: initial, saves: 0 };
        const accessToken = dropboxTokenSource({
            appKey: 'app-key',
            load: async () => state.kept,
            save: async tokens => {
                state.kept = tokens;
                state.saves++;
            },
            fetch: dropbox.fetch,
        });
        return { state, accessToken };
    }

    it('gives the kept token while it has more than 5 minutes left', async () => {
        const dropbox = new FakeDropbox();
        const { accessToken, state } = source(dropbox, { accessToken: 'token-1', expiresAt: Date.now() + 10 * 60_000, refreshToken: 'refresh-1' });

        expect(await accessToken()).toBe('token-1');
        expect(state.saves).toBe(0);
    });

    it('refreshes a token about to expire, once for calls made at once, and saves it', async () => {
        const dropbox = new FakeDropbox();
        const { accessToken, state } = source(dropbox, { accessToken: 'token-1', expiresAt: Date.now() + 60_000, refreshToken: 'refresh-1' });

        const tokens = await Promise.all([accessToken(), accessToken(), accessToken()]);

        expect(new Set(tokens).size).toBe(1);
        expect(tokens[0]).toMatch(/-refreshed$/);
        expect(state.saves).toBe(1);
        expect(dropbox.calls.filter(call => call === 'oauth2/token')).toHaveLength(1);
    });

    it('refreshes a token Dropbox refused as expired, though it looked fresh', async () => {
        const dropbox = new FakeDropbox();
        const { accessToken } = source(dropbox, { accessToken: 'token-1', expiresAt: Date.now() + 60 * 60_000, refreshToken: 'refresh-1' });

        expect(await accessToken('token-1')).toMatch(/-refreshed$/);
    });

    it('throws a 401 when no Dropbox account is signed in', async () => {
        const { accessToken } = source(new FakeDropbox(), undefined);

        await expect(accessToken()).rejects.toMatchObject({ status: 401, code: 'signed_out' });
    });
});

describe('revokeDropboxToken', () => {
    it('ends the sign-in at Dropbox', async () => {
        const dropbox = new FakeDropbox();

        await revokeDropboxToken('token-1', { fetch: dropbox.fetch });

        expect(dropbox.accessTokens.has('token-1')).toBe(false);
    });
});

describe('the token endpoint\'s form', () => {
    it('carries the code, the verifier, the app key and the redirect address', async () => {
        const storage = tab();
        const state = new URL(await startDropboxSignIn(APP, { storage })).searchParams.get('state');
        const verifier = JSON.parse([...storage.items.values()][0] ?? '{}').verifier;
        const sent: string[] = [];
        const fetch = async (_url: string, init: RequestInit): Promise<Response> => {
            sent.push(String(init.body));
            return new Response(JSON.stringify({ access_token: 'a', expires_in: 60, refresh_token: 'r' }), { status: 200 });
        };

        await finishDropboxSignIn(APP, `${APP.redirectUri}?code=the-code&state=${state}`, { storage, fetch });

        expect(Object.fromEntries(new URLSearchParams(sent[0]))).toEqual({
            code: 'the-code',
            grant_type: 'authorization_code',
            code_verifier: verifier,
            client_id: 'app-key',
            redirect_uri: APP.redirectUri,
        });
    });
});
