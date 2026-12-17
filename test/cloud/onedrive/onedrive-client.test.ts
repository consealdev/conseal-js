import { describe, expect, it } from 'vitest';
import {
    checkedFolder,
    checkedGraphUrl,
    isConflict,
    isNotFound,
    OneDriveClient,
} from '../../../src/cloud/onedrive/onedrive-client.js';
import { SyncTransportError } from '../../../src/sync/errors.js';
import { FakeOneDrive } from '../../support/fake-onedrive.js';
import { stubFetch } from '../../support/stub-fetch.js';

function client(onedrive: FakeOneDrive, accessToken: (expired?: string) => Promise<string> = async () => 'token-1'): OneDriveClient
{
    return new OneDriveClient(accessToken, onedrive.fetch);
}

const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);

describe('OneDriveClient', () => {
    it('makes the folders of a path, one after another, and finds a folder that is there without making it again', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);

        const id = await link.folderId('conseal/sync/7f3a9c21', true);
        expect(id).toBeDefined();
        const made = onedrive.calls.filter(call => call === 'POST children');
        expect(made).toHaveLength(3);

        expect(await link.folderId('conseal/sync/7f3a9c21', true)).toBe(id);
        expect(onedrive.calls.filter(call => call === 'POST children')).toHaveLength(3);
    });

    it('takes a folder another device made at the same moment, which OneDrive answers with a conflict', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        onedrive.failNext('POST children', { status: 409, body: { error: { code: 'nameAlreadyExists', message: 'there' } } });
        onedrive.write('conseal/x.txt', bytes('x'));

        expect(await link.folderId('conseal/sync', true)).toBeDefined();
    });

    it('gives no id for a folder that isn\'t there when it is not to make it', async () => {
        const link = client(new FakeOneDrive());

        expect(await link.folderId('conseal/sync', false)).toBeUndefined();
    });

    it('lists the files of a folder across pages, and leaves its folders out', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        for (let index = 0; index < 450; index++) onedrive.write(`conseal/f/${String(index).padStart(4, '0')}.json`, bytes('{}'));
        onedrive.write('conseal/f/sub/inner.json', bytes('{}'));

        const files = await link.list('conseal/f');

        expect(files).toHaveLength(450);
        expect(new Set(files.map(file => file.name)).size).toBe(450);
        expect(onedrive.calls.filter(call => call === 'GET children')).toHaveLength(3);
    });

    it('lists a folder that isn\'t there as empty', async () => {
        expect(await client(new FakeOneDrive()).list('conseal/none')).toEqual([]);
    });

    it('gives a file\'s name, size, id and the time OneDrive received it', async () => {
        const onedrive = new FakeOneDrive();
        onedrive.now = () => Date.parse('2026-12-17T10:00:00.000Z');
        const link = client(onedrive);

        const file = await link.put('conseal/a.json', bytes('hello'), false);

        expect(file).toMatchObject({ name: 'a.json', size: 5, lastModified: '2026-12-17T10:00:00.000Z' });
        expect(await link.stat('conseal/a.json')).toEqual(file);
        expect(await link.stat('conseal/b.json')).toBeUndefined();
    });

    it('throws a create-only write over a file as a conflict, and a plain write replaces it', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        await link.put('a.json', bytes('one'), true);

        const error = await link.put('a.json', bytes('two'), true).catch((caught: unknown) => caught);
        expect(isConflict(error)).toBe(true);
        expect(error).toMatchObject({ status: 409, code: 'nameAlreadyExists' });
        expect(new TextDecoder().decode(onedrive.read('a.json'))).toBe('one');

        await link.put('a.json', bytes('two'), false);
        expect(new TextDecoder().decode(onedrive.read('a.json'))).toBe('two');
    });

    it('deletes a file, a folder with what it holds, and what isn\'t there without an error', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        await link.put('d/a.json', bytes('1'), false);
        await link.put('d/e/b.json', bytes('2'), false);

        await link.delete('d/a.json');
        await link.delete('d/e');
        await link.delete('d/never');

        expect(onedrive.files('d')).toEqual([]);
    });

    it('sends each name in a path as one part, encoded, so a name can\'t reach another folder', async () => {
        const onedrive = new FakeOneDrive();
        const urls: string[] = [];
        const link = new OneDriveClient(async () => 'token-1', (url, init) => {
            urls.push(url);
            return onedrive.fetch(url, init);
        });

        await link.put('a b/c#d?.json', bytes('x'), false);

        expect(urls[0]).toBe('https://graph.microsoft.com/v1.0/me/drive/special/approot:/a%20b/c%23d%3F.json:/content');
        expect(onedrive.read('a b/c#d?.json')).toBeDefined();
    });

    it('asks the token source again once when Microsoft refuses the token, and throws the second refusal', async () => {
        const onedrive = new FakeOneDrive();
        onedrive.accessTokens.add('token-2');
        const asked: (string | undefined)[] = [];
        const link = client(onedrive, async expired => {
            asked.push(expired);
            return expired === undefined ? 'revoked' : 'token-2';
        });

        await link.put('a.json', bytes('x'), false);
        expect(asked).toEqual([undefined, 'revoked']);

        const refusing = client(onedrive, async () => 'revoked');
        const error = await refusing.put('b.json', bytes('x'), false).catch((caught: unknown) => caught);
        expect(error).toBeInstanceOf(SyncTransportError);
        expect(error).toMatchObject({ status: 401 });
    });

    it('waits out a service that is busy, as it does a rate limit, and gives up after a few tries', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        onedrive.failNext('GET content', { status: 503, body: { error: { code: 'serviceNotAvailable', message: 'busy' } }, headers: { 'Retry-After': '0' } });
        await link.put('a.json', bytes('x'), false);

        expect(new TextDecoder().decode(await link.download('a.json'))).toBe('x');
        expect(onedrive.calls.filter(call => call === 'GET content')).toHaveLength(2);

        for (let call = 0; call < 4; call++)
        {
            onedrive.failNext('GET content', { status: 503, body: { error: { code: 'serviceNotAvailable', message: 'busy' } }, headers: { 'Retry-After': '0' } });
        }
        await expect(link.download('a.json')).rejects.toMatchObject({ status: 503, retryAfter: 0 });
    });

    it('sends a write again when OneDrive answers 409 resourceModified, which it gives a write into a folder another write was changing', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        onedrive.failNext('PUT content', { status: 409, body: { error: { code: 'resourceModified', message: 'busy' } }, headers: { 'Retry-After': '0' } });
        onedrive.failNext('PUT content', { status: 409, body: { error: { code: 'resourceModified', message: 'busy' } }, headers: { 'Retry-After': '0' } });

        await link.put('a.json', bytes('x'), true);

        expect(onedrive.calls.filter(call => call === 'PUT content')).toHaveLength(3);
        expect(new TextDecoder().decode(onedrive.read('a.json'))).toBe('x');
    });

    it('gives up on a 409 resourceModified that goes on, and throws it', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        for (let call = 0; call < 4; call++)
        {
            onedrive.failNext('DELETE item', { status: 409, body: { error: { code: 'resourceModified', message: 'busy' } }, headers: { 'Retry-After': '0' } });
        }

        await expect(link.delete('a.json')).rejects.toMatchObject({ status: 409, code: 'resourceModified' });
        expect(onedrive.calls.filter(call => call === 'DELETE item')).toHaveLength(4);
    });

    it('takes a create-only write that OneDrive made and then refused with resourceModified as made, when the file holds its bytes', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        onedrive.failNextAfterDoing('PUT content', { status: 409, body: { error: { code: 'resourceModified', message: 'busy' } }, headers: { 'Retry-After': '0' } });

        const file = await link.put('a.json', bytes('mine'), true);

        expect(file).toMatchObject({ name: 'a.json', size: 4 });
        expect(new TextDecoder().decode(onedrive.read('a.json'))).toBe('mine');
        // The refused write, its retry that found the file there, and no third write.
        expect(onedrive.calls.filter(call => call === 'PUT content')).toHaveLength(2);
    });

    it('takes a create-only write that OneDrive made and then answered 503 as made too', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        for (let call = 0; call < 4; call++)
        {
            onedrive.failNextAfterDoing('PUT content', { status: 503, body: { error: { code: 'serviceNotAvailable', message: 'busy' } }, headers: { 'Retry-After': '0' } });
        }

        const file = await link.put('a.json', bytes('mine'), true);

        expect(file.name).toBe('a.json');
    });

    it('throws a conflict when a create-only write was refused and sent again, and the file holds another device\'s bytes', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        onedrive.write('a.json', bytes('theirs'));
        onedrive.failNext('PUT content', { status: 409, body: { error: { code: 'resourceModified', message: 'busy' } }, headers: { 'Retry-After': '0' } });

        const error = await link.put('a.json', bytes('mine'), true).catch((caught: unknown) => caught);

        expect(isConflict(error)).toBe(true);
        expect(new TextDecoder().decode(onedrive.read('a.json'))).toBe('theirs');
    });

    it('sends a create-only write again when OneDrive refused it with resourceModified and made no file', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        onedrive.failNext('PUT content', { status: 409, body: { error: { code: 'resourceModified', message: 'busy' } }, headers: { 'Retry-After': '0' } });

        await link.put('a.json', bytes('mine'), true);

        expect(new TextDecoder().decode(onedrive.read('a.json'))).toBe('mine');
    });

    it('sends a write that was refused for a name that is there once only', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        await link.put('a.json', bytes('one'), true);

        await expect(link.put('a.json', bytes('two'), true)).rejects.toMatchObject({ status: 409, code: 'nameAlreadyExists' });

        expect(onedrive.calls.filter(call => call === 'PUT content')).toHaveLength(2);
    });

    it('reads a pause that isn\'t a number of seconds as 1 second, the default', async () => {
        const answers = [
            { status: 429, body: { error: { code: 'activityLimitReached', message: 'x' } }, headers: { 'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT' } },
            { status: 429, body: { error: { code: 'activityLimitReached', message: 'x' } }, headers: { 'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT' } },
            { status: 429, body: { error: { code: 'activityLimitReached', message: 'x' } }, headers: { 'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT' } },
            { status: 429, body: { error: { code: 'activityLimitReached', message: 'x' } }, headers: { 'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT' } },
        ];
        const stub = stubFetch(() => answers.shift() ?? { status: 200, body: {} });
        const link = new OneDriveClient(async () => 'token-1', stub.fetch);

        const error = await link.stat('a.json').catch((caught: unknown) => caught);

        expect(error).toMatchObject({ status: 429, retryAfter: 1 });
    }, 10_000);

    it('throws a protocol error for an answer that isn\'t what the call expects', async () => {
        const stub = stubFetch(() => ({ status: 200, body: { unexpected: true } }));
        const link = new OneDriveClient(async () => 'token-1', stub.fetch);

        await expect(link.stat('a.json')).rejects.toMatchObject({ name: 'SyncProtocolError' });
        await expect(link.list('f')).rejects.toMatchObject({ name: 'SyncProtocolError' });
        await expect(link.deltaFirst('item-1', 10)).rejects.toMatchObject({ name: 'SyncProtocolError' });
    });

    it('reads a change list: files, folders and deletions, with the link to follow', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        await link.put('f/a.json', bytes('1'), false);
        await link.put('f/b/c.json', bytes('2'), false);
        const id = await link.folderId('f', false);
        expect(id).toBeDefined();

        const first = await link.deltaFirst(id as string, 100);
        expect(first.hasMore).toBe(false);
        expect(first.entries.map(entry => `${entry.kind}:${entry.name}`).sort()).toEqual(['file:a.json', 'file:c.json', 'folder:b', 'folder:f']);

        await link.delete('f/a.json');
        const next = await link.deltaMore(first.cursor);
        expect(next.entries).toEqual([{ name: undefined, kind: 'deleted' }]);
    });

    it('gives a link to what changes from now on, with none of what is there', async () => {
        const onedrive = new FakeOneDrive();
        const link = client(onedrive);
        await link.put('f/a.json', bytes('1'), false);
        const id = (await link.folderId('f', false)) as string;

        const latest = await link.deltaLatest(id);
        expect((await link.deltaMore(latest)).entries).toEqual([]);
    });
});

describe('checkedFolder', () => {
    it('gives a path with no slash at its start, and \'\' for the app\'s folder itself', () => {
        expect(checkedFolder('')).toBe('');
        expect(checkedFolder('/conseal')).toBe('conseal');
        expect(checkedFolder('/a/b')).toBe('a/b');
    });

    it('refuses anything else', () => {
        for (const folder of ['conseal', '/', '/conseal/', '//conseal', '/a//b'])
        {
            expect(() => checkedFolder(folder)).toThrow(TypeError);
        }
    });
});

describe('checkedGraphUrl', () => {
    it('takes a link on Graph\'s host under the user\'s drive, and refuses any other, as invalid_cursor', () => {
        const ok = 'https://graph.microsoft.com/v1.0/me/drive/items/x/delta?token=a';
        expect(checkedGraphUrl(ok)).toBe(ok);

        for (const link of [
            'https://graph.microsoft.com.evil.example/v1.0/me/drive/items/x/delta',
            'https://graph.microsoft.com:8443/v1.0/me/drive/items/x/delta',
            'https://graph.microsoft.com/v1.0/users/x/drive/items/y/delta',
            'ftp://graph.microsoft.com/v1.0/me/drive/items/x/delta',
            '',
        ])
        {
            expect(() => checkedGraphUrl(link)).toThrow(SyncTransportError);
            try
            {
                checkedGraphUrl(link);
            }
            catch (error)
            {
                expect(error).toMatchObject({ status: 400, code: 'invalid_cursor' });
            }
        }
    });
});

describe('isNotFound and isConflict', () => {
    it('tell Microsoft\'s answers apart, and nothing else', () => {
        expect(isNotFound(new SyncTransportError(404))).toBe(true);
        expect(isNotFound(new SyncTransportError(409))).toBe(false);
        expect(isNotFound(new Error('404'))).toBe(false);
        expect(isConflict(new SyncTransportError(409, { code: 'nameAlreadyExists' }))).toBe(true);
        expect(isConflict(new SyncTransportError(409, { code: 'resourceModified' }))).toBe(false);
        expect(isConflict(new SyncTransportError(412, { code: 'nameAlreadyExists' }))).toBe(false);
    });
});
