import type { FetchFunction } from '../../src/sync/fetch-client.js';

interface FakeFile
{
    kind: 'file';
    pathDisplay: string;
    rev: string;
    bytes: Uint8Array;
    serverModified: string;
}

interface FakeFolder
{
    kind: 'folder';
    pathDisplay: string;
}

type FakeNode = FakeFile | FakeFolder;

/** One write or delete, as a listing from an earlier cursor reports it. */
interface Change
{
    pathLower: string;
    entry: Record<string, unknown>;
}

/** What a cursor stands for. Each is fixed once issued, so a cursor can be read twice, as Dropbox's can. */
interface CursorState
{
    pathLower: string;
    recursive: boolean;
    limit: number;
    epoch: number;
    /** Where the cursor stands in the change log. */
    position: number;
    /** What is left of the folder's first listing, served before any change. */
    pending: Record<string, unknown>[];
}

interface Answer
{
    status: number;
    body?: unknown;
    bytes?: Uint8Array;
    /** The file's metadata, which a download carries in its `Dropbox-API-Result` header. */
    result?: unknown;
}

/** An answer the test makes the next call to an endpoint get, in place of the real one, or `network` for none. */
type Failure = Answer | 'network';

const ACCESS_TOKEN_SECONDS = 4 * 60 * 60;

/**
 * One user's Dropbox, in memory, behind a `fetch` that answers the endpoints the Dropbox transports and sign-in call,
 * the way Dropbox does: a write names the `rev` it replaces and conflicts when the file changed or is gone, a listing's
 * cursor follows the writes and deletes after it, and a long poll returns once something under its cursor changes.
 * Paths are matched without case. It keeps every file's revisions, as Dropbox keeps them for a while.
 */
export class FakeDropbox
{
    /** Access tokens Dropbox accepts. */
    public readonly accessTokens = new Set<string>(['token-1']);
    /** Access tokens Dropbox refuses as expired. */
    public readonly expiredTokens = new Set<string>();
    /** Refresh tokens Dropbox accepts. */
    public readonly refreshTokens = new Set<string>(['refresh-1']);
    /** Every endpoint called, in order, such as `files/upload`. */
    public readonly calls: string[] = [];
    /** The backoff each long poll asks for, in seconds. */
    public longpollBackoff = 0;
    /** Dropbox's clock. */
    public now = (): number => Date.now();

    private readonly _nodes = new Map<string, FakeNode>();
    private readonly _revisions = new Map<string, FakeFile>();
    private readonly _changes: Change[] = [];
    private readonly _cursors = new Map<string, CursorState>();
    private readonly _failures = new Map<string, Failure[]>();
    private readonly _waiters = new Set<() => void>();
    private _epoch = 0;
    private _counter = 0;

    public readonly fetch: FetchFunction = async (url, init) => {
        const endpoint = url.replace(/^https:\/\/[a-z]+\.dropbox(api)?\.com\/(2\/)?/, '');
        this.calls.push(endpoint);
        const failure = this._failures.get(endpoint)?.shift();
        if (failure === 'network') throw new TypeError('Failed to fetch');
        const answer = failure ?? await this._answer(endpoint, init);
        const headers: Record<string, string> = {};
        if (answer.result !== undefined) headers['Dropbox-API-Result'] = JSON.stringify(answer.result);
        const body = answer.bytes !== undefined ? answer.bytes.slice() : answer.body === undefined ? null : JSON.stringify(answer.body);
        return new Response(body, { status: answer.status, headers });
    };

    /** Makes the next call to `endpoint` fail: with Dropbox's answer, or offline. */
    public failNext(endpoint: string, failure: Failure): void
    {
        this._failures.set(endpoint, [...this._failures.get(endpoint) ?? [], failure]);
    }

    /** Makes every cursor issued so far answer `reset`, as Dropbox does now and then. */
    public resetCursors(): void
    {
        this._epoch++;
    }

    /** Makes Dropbox refuse an access token as expired. */
    public expire(token: string): void
    {
        this.accessTokens.delete(token);
        this.expiredTokens.add(token);
    }

    /** A file's content, as the user would download it. */
    public read(path: string): Uint8Array | undefined
    {
        const node = this._nodes.get(path.toLowerCase());
        return node?.kind === 'file' ? node.bytes.slice() : undefined;
    }

    /** The files under a folder, by their paths. */
    public files(folder: string): string[]
    {
        const prefix = `${folder.toLowerCase()}/`;
        return [...this._nodes.entries()]
            .filter(([path, node]) => node.kind === 'file' && path.startsWith(prefix))
            .map(([, node]) => node.pathDisplay)
            .sort();
    }

    /** Writes a file as the user would, outside the app, such as by editing it by hand. */
    public write(path: string, bytes: Uint8Array): void
    {
        this._write(path, bytes);
    }

    /** Deletes a file or folder as the user would, outside the app. */
    public remove(path: string): void
    {
        this._delete(path.toLowerCase());
    }

    /** A file's revision, `rev:<rev>` style, so a test can roll a file back as anyone with the login could. */
    public restore(path: string, rev: string): void
    {
        const old = this._revisions.get(rev);
        if (old === undefined) throw new Error(`No revision ${rev}.`);
        this._write(path, old.bytes);
    }

    private async _answer(endpoint: string, init: RequestInit): Promise<Answer>
    {
        const headers = init.headers as Record<string, string> | undefined ?? {};
        if (endpoint === 'oauth2/token') return this._token(init.body as URLSearchParams);
        if (endpoint === 'files/list_folder/longpoll') return this._longpoll(JSON.parse(init.body as string), init.signal ?? undefined);

        const token = (headers['Authorization'] ?? '').replace(/^Bearer /, '');
        if (this.expiredTokens.has(token)) return apiError(401, 'expired_access_token/', 'expired_access_token');
        if (!this.accessTokens.has(token)) return apiError(401, 'invalid_access_token/', 'invalid_access_token');

        if (endpoint === 'auth/token/revoke')
        {
            this.accessTokens.delete(token);
            return { status: 200, body: null };
        }
        const arg = headers['Dropbox-API-Arg'] === undefined ? undefined : JSON.parse(headers['Dropbox-API-Arg']);
        switch (endpoint)
        {
            case 'files/upload':
                return this._upload(arg, new Uint8Array(init.body as ArrayBuffer));
            case 'files/download':
                return this._download(arg.path);
            default:
                return this._rpc(endpoint, JSON.parse(init.body as string));
        }
    }

    private _rpc(endpoint: string, args: Record<string, unknown>): Answer
    {
        switch (endpoint)
        {
            case 'files/list_folder':
                return this._list(String(args['path']), args['recursive'] === true, Number(args['limit'] ?? 2000));
            case 'files/list_folder/continue':
                return this._continue(String(args['cursor']));
            case 'files/list_folder/get_latest_cursor':
                return this._latestCursor(String(args['path']), args['recursive'] === true);
            case 'files/create_folder_v2':
                return this._createFolder(String(args['path']));
            case 'files/delete_v2':
                return this._deleteRpc(String(args['path']));
            default:
                return { status: 400, body: `Unknown endpoint ${endpoint}.` };
        }
    }

    private _upload(arg: { path: string; mode: unknown; strict_conflict?: boolean }, bytes: Uint8Array): Answer
    {
        const pathLower = arg.path.toLowerCase();
        const existing = this._nodes.get(pathLower);
        if (existing?.kind === 'folder') return apiError(409, 'path/conflict/folder/..', 'path');
        const mode = arg.mode;
        if (mode === 'add' && existing !== undefined) return apiError(409, 'path/conflict/file/..', 'path');
        if (typeof mode === 'object' && mode !== null)
        {
            const rev = (mode as { update?: string }).update;
            if (existing === undefined || existing.rev !== rev) return apiError(409, 'path/conflict/file/..', 'path');
        }
        return { status: 200, body: metadataOf(this._write(arg.path, bytes)) };
    }

    private _download(path: string): Answer
    {
        const file = path.startsWith('rev:') ? this._revisions.get(path.slice(4)) : this._nodes.get(path.toLowerCase());
        if (file?.kind !== 'file') return apiError(409, 'path/not_found/..', 'path');
        return { status: 200, bytes: file.bytes, result: metadataOf(file) };
    }

    private _list(path: string, recursive: boolean, limit: number): Answer
    {
        const pathLower = path.toLowerCase();
        if (pathLower !== '' && this._nodes.get(pathLower)?.kind !== 'folder') return apiError(409, 'path/not_found/..', 'path');
        const entries = [...this._nodes.entries()]
            .filter(([candidate]) => isUnder(candidate, pathLower, recursive))
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([, node]) => metadataOf(node));
        return this._serve({ pathLower, recursive, limit, epoch: this._epoch, position: this._changes.length, pending: entries });
    }

    private _continue(cursor: string): Answer
    {
        const state = this._cursors.get(cursor);
        if (state === undefined) return { status: 400, body: 'Bad cursor.' };
        if (state.epoch !== this._epoch) return apiError(409, 'reset/..', 'reset');
        return this._serve(state);
    }

    private _latestCursor(path: string, recursive: boolean): Answer
    {
        const pathLower = path.toLowerCase();
        if (pathLower !== '' && this._nodes.get(pathLower)?.kind !== 'folder') return apiError(409, 'path/not_found/..', 'path');
        const cursor = this._issue({ pathLower, recursive, limit: 2000, epoch: this._epoch, position: this._changes.length, pending: [] });
        return { status: 200, body: { cursor } };
    }

    /** A page from a cursor's state: the rest of the first listing, then the changes after its position. */
    private _serve(state: CursorState): Answer
    {
        if (state.pending.length > 0)
        {
            const entries = state.pending.slice(0, state.limit);
            const rest = state.pending.slice(state.limit);
            const cursor = this._issue({ ...state, pending: rest });
            return { status: 200, body: { entries, cursor, has_more: rest.length > 0 || this._changesAfter(state).length > 0 } };
        }

        const entries: Record<string, unknown>[] = [];
        let position = state.position;
        while (position < this._changes.length && entries.length < state.limit)
        {
            const change = this._changes[position++] as Change;
            if (isUnder(change.pathLower, state.pathLower, state.recursive)) entries.push(change.entry);
        }
        const next = { ...state, position };
        return { status: 200, body: { entries, cursor: this._issue(next), has_more: this._changesAfter(next).length > 0 } };
    }

    private async _longpoll(args: { cursor: string; timeout: number }, signal: AbortSignal | undefined): Promise<Answer>
    {
        const state = this._cursors.get(args.cursor);
        if (state === undefined) return { status: 400, body: 'Bad cursor.' };
        if (state.epoch !== this._epoch) return apiError(409, 'reset/..', 'reset');
        // As `fetch` does, a request whose signal has aborted already fails at once.
        if (signal?.aborted) throw signal.reason;
        const changed = (): boolean => state.pending.length > 0 || this._changesAfter(state).length > 0;
        if (!changed())
        {
            await new Promise<void>((resolve, reject) => {
                const done = (): void => {
                    clearTimeout(timer);
                    this._waiters.delete(wake);
                    signal?.removeEventListener('abort', onAbort);
                };
                const wake = (): void => {
                    if (!changed()) return;
                    done();
                    resolve();
                };
                const onAbort = (): void => {
                    done();
                    reject(signal?.reason);
                };
                const timer = setTimeout(() => {
                    done();
                    resolve();
                }, args.timeout * 1000);
                this._waiters.add(wake);
                signal?.addEventListener('abort', onAbort, { once: true });
            });
        }
        return { status: 200, body: { changes: changed(), ...this.longpollBackoff > 0 ? { backoff: this.longpollBackoff } : {} } };
    }

    private _token(params: URLSearchParams): Answer
    {
        const grant = params.get('grant_type');
        if (grant === 'refresh_token' && this.refreshTokens.has(params.get('refresh_token') ?? ''))
        {
            const accessToken = `token-${++this._counter}-refreshed`;
            this.accessTokens.add(accessToken);
            return { status: 200, body: { access_token: accessToken, token_type: 'bearer', expires_in: ACCESS_TOKEN_SECONDS } };
        }
        return { status: 400, body: { error: 'invalid_grant', error_description: 'refresh token is invalid or revoked' } };
    }

    private _createFolder(path: string): Answer
    {
        const pathLower = path.toLowerCase();
        if (this._nodes.has(pathLower)) return apiError(409, 'path/conflict/folder/..', 'path');
        this._ensureFolder(path);
        return { status: 200, body: { metadata: metadataOf(this._nodes.get(pathLower) as FakeNode) } };
    }

    private _deleteRpc(path: string): Answer
    {
        const node = this._nodes.get(path.toLowerCase());
        if (node === undefined) return apiError(409, 'path_lookup/not_found/..', 'path_lookup');
        this._delete(path.toLowerCase());
        return { status: 200, body: { metadata: metadataOf(node) } };
    }

    private _write(path: string, bytes: Uint8Array): FakeFile
    {
        this._ensureFolder(parentOf(path));
        const file: FakeFile = {
            kind: 'file',
            pathDisplay: path,
            rev: `${(++this._counter).toString(16).padStart(9, '0')}a1b2c3d4`,
            bytes: bytes.slice(),
            serverModified: new Date(this.now()).toISOString().replace(/\.\d+Z$/, 'Z'),
        };
        this._nodes.set(path.toLowerCase(), file);
        this._revisions.set(file.rev, file);
        this._record(path.toLowerCase(), metadataOf(file));
        return file;
    }

    private _delete(pathLower: string): void
    {
        for (const candidate of [...this._nodes.keys()].filter(key => key === pathLower || key.startsWith(`${pathLower}/`)).sort().reverse())
        {
            const node = this._nodes.get(candidate) as FakeNode;
            this._nodes.delete(candidate);
            this._record(candidate, { '.tag': 'deleted', name: nameOf(node.pathDisplay), path_lower: candidate, path_display: node.pathDisplay });
        }
    }

    private _ensureFolder(path: string): void
    {
        if (path === '' || this._nodes.has(path.toLowerCase())) return;
        this._ensureFolder(parentOf(path));
        const folder: FakeFolder = { kind: 'folder', pathDisplay: path };
        this._nodes.set(path.toLowerCase(), folder);
        this._record(path.toLowerCase(), metadataOf(folder));
    }

    private _record(pathLower: string, entry: Record<string, unknown>): void
    {
        this._changes.push({ pathLower, entry });
        for (const wake of [...this._waiters]) wake();
    }

    private _changesAfter(state: CursorState): Change[]
    {
        return this._changes.slice(state.position).filter(change => isUnder(change.pathLower, state.pathLower, state.recursive));
    }

    private _issue(state: CursorState): string
    {
        const cursor = `cursor-${++this._counter}`;
        this._cursors.set(cursor, state);
        return cursor;
    }
}

function apiError(status: number, summary: string, tag: string): Answer
{
    return { status, body: { error_summary: summary, error: { '.tag': tag } } };
}

function metadataOf(node: FakeNode): Record<string, unknown>
{
    const common = { name: nameOf(node.pathDisplay), path_lower: node.pathDisplay.toLowerCase(), path_display: node.pathDisplay };
    if (node.kind === 'folder') return { '.tag': 'folder', ...common, id: `id:${node.pathDisplay}` };
    return {
        '.tag': 'file',
        ...common,
        id: `id:${node.pathDisplay}`,
        rev: node.rev,
        size: node.bytes.byteLength,
        server_modified: node.serverModified,
        client_modified: node.serverModified,
    };
}

function isUnder(pathLower: string, folderLower: string, recursive: boolean): boolean
{
    if (!pathLower.startsWith(`${folderLower}/`)) return false;
    return recursive || parentOf(pathLower) === folderLower;
}

function parentOf(path: string): string
{
    return path.slice(0, path.lastIndexOf('/'));
}

function nameOf(path: string): string
{
    return path.slice(path.lastIndexOf('/') + 1);
}
