import type { FetchFunction } from '../../src/sync/fetch-client.js';

const GRAPH = 'https://graph.microsoft.com/v1.0';
const APP_FOLDER = `${GRAPH}/me/drive/special/approot`;
const ITEMS = `${GRAPH}/me/drive/items/`;
const TOKEN_URL = 'https://login.microsoftonline.com/consumers/oauth2/v2.0/token';
const ACCESS_TOKEN_SECONDS = 3599;

interface Item
{
    id: string;
    /** The path as it was written, with no slash at its start. */
    path: string;
    kind: 'file' | 'folder';
    bytes: Uint8Array;
    eTag: string;
    lastModified: string;
}

/** One write or delete, as a change list from an earlier link reports it. */
interface Change
{
    id: string;
    pathLower: string;
}

/** What a change list's link stands for. */
interface Link
{
    folderId: string;
    /** Where the link stands in the change log; undefined for a full listing of the folder. */
    position: number | undefined;
    offset: number;
    limit: number;
    epoch: number;
}

interface Answer
{
    status: number;
    body?: unknown;
    bytes?: Uint8Array;
    headers?: Record<string, string>;
}

type Route =
    | { kind: 'PUT content' | 'GET content' | 'GET item' | 'DELETE item' | 'GET children' | 'POST children'; path: string; byId?: boolean }
    | { kind: 'GET delta'; id: string };

/**
 * One user's OneDrive app folder, in memory, behind a `fetch` that answers the Microsoft Graph and token calls the
 * OneDrive transports and sign-in make, the way OneDrive does: a write by path makes the folders on the way, one that is
 * create-only conflicts with a file that is there, a change list follows what was written and deleted after its link
 * and lists a folder's whole content from none, and paths are matched without case.
 */
export class FakeOneDrive
{
    /** Access tokens Microsoft accepts. */
    public readonly accessTokens = new Set<string>(['token-1']);
    /** Refresh tokens Microsoft accepts. */
    public readonly refreshTokens = new Set<string>(['refresh-1']);
    /** Authorization codes Microsoft accepts. */
    public readonly codes = new Set<string>(['code-1']);
    /** Every Graph call made, in order, as the method and what it is: `PUT content`, `GET delta`. */
    public readonly calls: string[] = [];
    /** The token calls made, as the form fields they sent. */
    public readonly tokenRequests: Record<string, string>[] = [];
    /** The account's sign-in name, which the id token carries. */
    public accountName: string | undefined = 'ada@example.com';
    /** OneDrive's clock. */
    public now = (): number => Date.now();

    private readonly _items = new Map<string, Item>();
    private readonly _log: Change[] = [];
    private readonly _failures = new Map<string, Answer[]>();
    private readonly _lateFailures = new Map<string, Answer[]>();
    private _epoch = 0;
    private _counter = 0;
    private _rootId = 'approot';

    public readonly fetch: FetchFunction = async (url, init) => {
        const method = (init.method ?? 'GET').toUpperCase();
        if (url === TOKEN_URL) return respond(this._token(init));

        const route = this._route(method, url);
        const label = route === undefined ? `${method} ${url}` : route.kind;
        this.calls.push(label);
        const failure = this._failures.get(label)?.shift();
        if (failure !== undefined) return respond(failure);
        if (!this.accessTokens.has(bearer(init))) return respond(graphError(401, 'InvalidAuthenticationToken'));
        if (route === undefined) return respond(graphError(404, 'itemNotFound'));
        const answer = this._answer(route, url, init);
        const late = this._lateFailures.get(label)?.shift();
        return respond(late ?? answer);
    };

    /** Makes the next call of a kind, such as `PUT content`, get `failure`, in place of OneDrive's own answer. */
    public failNext(kind: string, failure: Answer): void
    {
        this._failures.set(kind, [...this._failures.get(kind) ?? [], failure]);
    }

    /**
     * Makes the next call of a kind do what it asks, and then get `failure`, in place of OneDrive's own answer: a write
     * that OneDrive made and then refused, as it has answered `409 resourceModified`.
     */
    public failNextAfterDoing(kind: string, failure: Answer): void
    {
        this._lateFailures.set(kind, [...this._lateFailures.get(kind) ?? [], failure]);
    }

    /** Makes every change list link issued so far answer `410`, as OneDrive does when a change list can't be resumed. */
    public resetLinks(): void
    {
        this._epoch++;
    }

    /** Makes Microsoft refuse an access token. */
    public expire(token: string): void
    {
        this.accessTokens.delete(token);
    }

    /** Ends the 24 hours of every refresh token, as Microsoft ends a browser app's. */
    public endRefreshTokens(): void
    {
        this.refreshTokens.clear();
    }

    /** A file's content, as the user would download it. */
    public read(path: string): Uint8Array | undefined
    {
        const item = this._items.get(path.toLowerCase());
        return item?.kind === 'file' ? item.bytes.slice() : undefined;
    }

    /** The files under a folder, by their paths, at any depth. */
    public files(folder: string): string[]
    {
        const prefix = `${folder.toLowerCase()}/`;
        return [...this._items.entries()]
            .filter(([path, item]) => item.kind === 'file' && path.startsWith(prefix))
            .map(([, item]) => item.path)
            .sort();
    }

    /** Writes a file as the user would, outside the app, such as by editing it by hand. */
    public write(path: string, bytes: Uint8Array): void
    {
        this._put(path, bytes);
    }

    /** Deletes a file or folder as the user would, outside the app. */
    public remove(path: string): void
    {
        this._delete(path.toLowerCase());
    }

    /** Deletes the app's own folder, as the user would in OneDrive: OneDrive makes it again, empty, with an id of its own. */
    public replaceAppFolder(): void
    {
        for (const key of [...this._items.keys()]) this._delete(key);
        this._counter++;
        this._rootId = `approot-${this._counter}`;
    }

    private _route(method: string, url: string): Route | undefined
    {
        const { pathname } = new URL(url);
        const base = new URL(APP_FOLDER).pathname;
        if (pathname.startsWith(new URL(ITEMS).pathname))
        {
            const rest = pathname.slice(new URL(ITEMS).pathname.length);
            const delta = /^([^/]+)\/delta$/.exec(rest);
            if (delta?.[1] !== undefined) return method === 'GET' ? { kind: 'GET delta', id: delta[1] } : undefined;
            const children = /^([^/]+)\/children$/.exec(rest);
            if (children?.[1] === undefined || method !== 'POST') return undefined;
            // A folder is made under its parent's id: the app folder's is `approot`, or what it became once it was deleted.
            const parent = children[1] === this._rootId ? '' : [...this._items.values()].find(item => item.id === children[1])?.path;
            return parent === undefined ? undefined : { kind: 'POST children', path: parent, byId: true };
        }
        if (!pathname.startsWith(base)) return undefined;

        let rest = pathname.slice(base.length);
        if (rest === '') return method === 'GET' ? { kind: 'GET item', path: '' } : undefined;
        if (rest === '/children') return method === 'GET' ? { kind: 'GET children', path: '' } : method === 'POST' ? { kind: 'POST children', path: '' } : undefined;
        if (!rest.startsWith(':/')) return undefined;

        rest = rest.slice(2);
        let tail = '';
        if (rest.endsWith(':/content'))
        {
            tail = 'content';
            rest = rest.slice(0, -':/content'.length);
        }
        else if (rest.endsWith(':/children'))
        {
            tail = 'children';
            rest = rest.slice(0, -':/children'.length);
        }
        const path = rest.split('/').map(decodeURIComponent).join('/');
        switch (`${method} ${tail}`)
        {
            case 'PUT content': return { kind: 'PUT content', path };
            case 'GET content': return { kind: 'GET content', path };
            case 'GET children': return { kind: 'GET children', path };
            case 'POST children': return { kind: 'POST children', path };
            case 'GET ': return { kind: 'GET item', path };
            case 'DELETE ': return { kind: 'DELETE item', path };
            default: return undefined;
        }
    }

    private _answer(route: Route, url: string, init: RequestInit): Answer
    {
        const query = new URL(url).searchParams;
        if (route.kind === 'GET delta') return this._delta(route.id, query);

        const item = this._items.get(route.path.toLowerCase());
        switch (route.kind)
        {
            case 'PUT content':
            {
                const createOnly = query.get('@microsoft.graph.conflictBehavior') === 'fail';
                const bytes = new Uint8Array(init.body as ArrayBuffer);
                if (item !== undefined && (createOnly || item.kind === 'folder')) return graphError(409, 'nameAlreadyExists');
                if (this._fileOnTheWay(route.path)) return graphError(409, 'nameAlreadyExists');
                const existed = item !== undefined;
                return { status: existed ? 200 : 201, body: itemJson(this._put(route.path, bytes)) };
            }
            case 'GET content':
                return item?.kind === 'file' ? { status: 200, bytes: item.bytes.slice() } : graphError(404, 'itemNotFound');
            case 'GET item':
                return route.path === '' ? { status: 200, body: { id: this._rootId, name: 'App', size: 0, lastModifiedDateTime: this._time(), eTag: '"root"' } }
                    : item === undefined ? graphError(404, 'itemNotFound') : { status: 200, body: itemJson(item) };
            case 'DELETE item':
                if (item === undefined) return graphError(404, 'itemNotFound');
                this._delete(route.path.toLowerCase());
                return { status: 204 };
            case 'GET children':
                return this._children(route.path, query);
            case 'POST children':
            {
                // As on a real OneDrive, a folder can't be made under the app folder's name or under a path.
                if (route.byId !== true) return graphError(400, 'invalidRequest');
                if (route.path !== '' && item?.kind !== 'folder') return graphError(404, 'itemNotFound');
                const { name } = JSON.parse(init.body as string) as { name: string };
                const path = route.path === '' ? name : `${route.path}/${name}`;
                if (this._items.has(path.toLowerCase())) return graphError(409, 'nameAlreadyExists');
                return { status: 201, body: itemJson(this._folder(path)) };
            }
        }
    }

    private _children(path: string, query: URLSearchParams): Answer
    {
        if (path !== '' && this._items.get(path.toLowerCase())?.kind !== 'folder') return graphError(404, 'itemNotFound');
        const prefix = path === '' ? '' : `${path.toLowerCase()}/`;
        const children = [...this._items.entries()]
            .filter(([key]) => key.startsWith(prefix) && !key.slice(prefix.length).includes('/'))
            .map(([, item]) => item)
            .sort((a, b) => a.path.localeCompare(b.path));
        const top = Number(query.get('$top') ?? 200);
        const skip = Number(query.get('$skiptoken') ?? 0);
        const page = children.slice(skip, skip + top);
        const body: Record<string, unknown> = { value: page.map(itemJson) };
        if (skip + top < children.length)
        {
            const next = new URL(`${APP_FOLDER}${path === '' ? '' : `:/${path.split('/').map(encodeURIComponent).join('/')}:`}/children`);
            next.searchParams.set('$top', String(top));
            next.searchParams.set('$skiptoken', String(skip + top));
            body['@odata.nextLink'] = next.href;
        }
        return { status: 200, body };
    }

    /** A page of a folder's change list: its whole content from no link, then what changed after the link. */
    private _delta(id: string, query: URLSearchParams): Answer
    {
        const folder = [...this._items.values()].find(item => item.id === id);
        if (folder === undefined || folder.kind !== 'folder') return graphError(404, 'itemNotFound');

        const token = query.get('token');
        let link: Link;
        if (token === null) link = { folderId: id, position: undefined, offset: 0, limit: Number(query.get('$top') ?? 1000), epoch: this._epoch };
        else if (token === 'latest') link = { folderId: id, position: this._log.length, offset: 0, limit: 1000, epoch: this._epoch };
        else
        {
            try
            {
                link = JSON.parse(atob(token)) as Link;
            }
            catch
            {
                return graphError(400, 'invalidRequest');
            }
            if (link.folderId !== id) return graphError(400, 'invalidRequest');
            if (link.epoch !== this._epoch) return graphError(410, 'resyncRequired');
        }

        const entries = this._changesSince(folder, link.position);
        const page = entries.slice(link.offset, link.offset + link.limit);
        const body: Record<string, unknown> = { value: page };
        const done = link.offset + link.limit >= entries.length;
        const next: Link = done
            ? { ...link, position: this._log.length, offset: 0 }
            : { ...link, offset: link.offset + link.limit };
        body[done ? '@odata.deltaLink' : '@odata.nextLink'] = `${ITEMS}${id}/delta?token=${btoa(JSON.stringify(next))}`;
        return { status: 200, body };
    }

    /** The entries of a folder's change list: all that is in it now, or what changed after a position in the log. */
    private _changesSince(folder: Item, position: number | undefined): Record<string, unknown>[]
    {
        const under = (pathLower: string): boolean => pathLower === folder.path.toLowerCase() || pathLower.startsWith(`${folder.path.toLowerCase()}/`);
        if (position === undefined)
        {
            return [...this._items.entries()]
                .filter(([key]) => under(key))
                .sort(([a], [b]) => a.localeCompare(b))
                .map(([, item]) => itemJson(item));
        }
        const latest = new Map<string, Change>();
        for (const change of this._log.slice(position))
        {
            if (under(change.pathLower)) latest.set(change.id, change);
        }
        return [...latest.values()].map(change => {
            const item = [...this._items.values()].find(candidate => candidate.id === change.id);
            return item === undefined ? { id: change.id, deleted: { state: 'deleted' } } : itemJson(item);
        });
    }

    private _token(init: RequestInit): Answer
    {
        const form = Object.fromEntries(new URLSearchParams(init.body as URLSearchParams));
        this.tokenRequests.push(form);
        if (form['grant_type'] === 'authorization_code')
        {
            if (!this.codes.delete(form['code'] ?? '')) return { status: 400, body: { error: 'invalid_grant', error_description: 'AADSTS70000: The code is not valid.' } };
        }
        else if (form['grant_type'] === 'refresh_token')
        {
            if (!this.refreshTokens.delete(form['refresh_token'] ?? ''))
            {
                return { status: 400, body: { error: 'invalid_grant', error_description: 'AADSTS700084: The refresh token was issued to a single page app (SPA), and therefore has a fixed, limited lifetime of 1.00:00:00, which cannot be extended. It is now expired and a new sign in request is required.' } };
            }
        }
        else return { status: 400, body: { error: 'unsupported_grant_type' } };

        this._counter++;
        const accessToken = `token-${this._counter + 1}`;
        const refreshToken = `refresh-${this._counter + 1}`;
        this.accessTokens.add(accessToken);
        this.refreshTokens.add(refreshToken);
        const body: Record<string, unknown> = {
            token_type: 'Bearer',
            scope: 'Files.ReadWrite.AppFolder openid profile',
            expires_in: ACCESS_TOKEN_SECONDS,
            ext_expires_in: ACCESS_TOKEN_SECONDS,
            access_token: accessToken,
            refresh_token: refreshToken,
        };
        if (this.accountName !== undefined) body['id_token'] = idToken({ preferred_username: this.accountName });
        return { status: 200, body };
    }

    /** Whether a file is where a folder is needed on the way to `path`. */
    private _fileOnTheWay(path: string): boolean
    {
        const parts = path.split('/');
        for (let length = 1; length < parts.length; length++)
        {
            if (this._items.get(parts.slice(0, length).join('/').toLowerCase())?.kind === 'file') return true;
        }
        return false;
    }

    private _put(path: string, bytes: Uint8Array): Item
    {
        const parts = path.split('/');
        for (let length = 1; length < parts.length; length++) this._folder(parts.slice(0, length).join('/'));

        const key = path.toLowerCase();
        const existing = this._items.get(key);
        this._counter++;
        const item: Item = {
            id: existing?.id ?? `item-${this._counter}`,
            path: existing?.path ?? path,
            kind: 'file',
            bytes: bytes.slice(),
            eTag: `"{${this._counter}},${this._counter}"`,
            lastModified: this._time(),
        };
        this._items.set(key, item);
        this._log.push({ id: item.id, pathLower: key });
        return item;
    }

    private _folder(path: string): Item
    {
        const key = path.toLowerCase();
        const existing = this._items.get(key);
        if (existing !== undefined) return existing;
        this._counter++;
        const item: Item = { id: `item-${this._counter}`, path, kind: 'folder', bytes: new Uint8Array(), eTag: `"{${this._counter}},1"`, lastModified: this._time() };
        this._items.set(key, item);
        this._log.push({ id: item.id, pathLower: key });
        return item;
    }

    private _delete(pathLower: string): void
    {
        for (const [key, item] of [...this._items.entries()])
        {
            if (key !== pathLower && !key.startsWith(`${pathLower}/`)) continue;
            this._items.delete(key);
            this._log.push({ id: item.id, pathLower: key });
        }
    }

    private _time(): string
    {
        return new Date(this.now()).toISOString();
    }
}

function itemJson(item: Item): Record<string, unknown>
{
    return {
        id: item.id,
        name: item.path.split('/').pop(),
        size: item.bytes.byteLength,
        lastModifiedDateTime: item.lastModified,
        eTag: item.eTag,
        ...(item.kind === 'file' ? { file: {} } : { folder: {} }),
    };
}

function graphError(status: number, code: string): Answer
{
    return { status, body: { error: { code, message: code } } };
}

function bearer(init: RequestInit): string
{
    const headers = init.headers as Record<string, string> | undefined;
    return headers?.['Authorization']?.replace(/^Bearer /, '') ?? '';
}

function respond(answer: Answer): Response
{
    const body = answer.bytes !== undefined ? answer.bytes.slice() : answer.body === undefined ? null : JSON.stringify(answer.body);
    return new Response(body, { status: answer.status, headers: answer.headers });
}

function idToken(claims: Record<string, unknown>): string
{
    const part = (value: unknown): string => btoa(JSON.stringify(value)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    return `${part({ alg: 'RS256' })}.${part(claims)}.signature`;
}
