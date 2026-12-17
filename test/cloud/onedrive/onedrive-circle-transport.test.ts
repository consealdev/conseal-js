import { describe, expect, it } from 'vitest';
import { OneDriveCircleTransport } from '../../../src/cloud/onedrive/onedrive-circle-transport.js';
import { CircleClient, type PendingJoin } from '../../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../../src/sync/circle-store.js';
import { SyncTransportError } from '../../../src/sync/errors.js';
import { FakeOneDrive } from '../../support/fake-onedrive.js';

const PASSPHRASE = 'correct horse battery staple';
const FOLDER = 'conseal';
const SIX_MINUTES = 6 * 60 * 1000;
const SEALED = { ciphertext: '', iv: '', ephemeralPublicKey: {} };

/** A file's bytes as text, or an empty string for a file that isn't there. */
function text(bytes: Uint8Array | undefined): string
{
    return bytes === undefined ? '' : new TextDecoder().decode(bytes);
}

function joinPath(challengeId: string): string
{
    return `${FOLDER}/circle/joins/${challengeId}.json`;
}

function newRequest(): { deviceId: string; ephemeralPublicKey: JsonWebKey; createdAt: string }
{
    return { deviceId: crypto.randomUUID(), ephemeralPublicKey: {}, createdAt: new Date().toISOString() };
}

function transport(onedrive: FakeOneDrive): OneDriveCircleTransport
{
    return new OneDriveCircleTransport({ accessToken: async () => 'token-1', folder: `/${FOLDER}`, fetch: onedrive.fetch });
}

function device(onedrive: FakeOneDrive): CircleClient
{
    return new CircleClient({ transport: transport(onedrive), store: new MemoryCircleStore() });
}

async function onlyPendingJoin(approver: CircleClient): Promise<PendingJoin>
{
    const pending = await approver.pendingJoins();
    expect(pending).toHaveLength(1);
    const [join] = pending;
    if (!join) throw new Error('No pending join.');
    return join;
}

/** A circle with a phone in it, and a laptop that joined through the ceremony. */
async function phoneAndLaptop(onedrive: FakeOneDrive): Promise<{ phone: CircleClient; laptop: CircleClient }>
{
    const phone = device(onedrive);
    await phone.setup(PASSPHRASE, { name: 'phone' });
    const laptop = device(onedrive);
    const session = await laptop.startJoin({ name: 'laptop' });

    const join = await onlyPendingJoin(phone);
    expect(join.verificationCode).toBe(session.verificationCode);
    await phone.approveJoin(join, PASSPHRASE, true);
    expect((await session.check()).scene).toBe('authorized');
    await session.finish(PASSPHRASE);
    return { phone, laptop };
}

async function statusOf(error: Promise<unknown>): Promise<{ status: number; code: string | undefined }>
{
    const caught = await error.then(() => undefined, (thrown: unknown) => thrown);
    expect(caught).toBeInstanceOf(SyncTransportError);
    const { status, code } = caught as SyncTransportError;
    return { status, code };
}

describe('OneDriveCircleTransport', () => {
    it('joins a device through the ceremony, with the circle as files in the app folder', async () => {
        const onedrive = new FakeOneDrive();
        const { phone, laptop } = await phoneAndLaptop(onedrive);

        expect(await laptop.status()).toBe('unlocked');
        expect((await laptop.devices()).map(d => d.name).sort()).toEqual(['laptop', 'phone']);
        expect(onedrive.files(`${FOLDER}/circle`)).toEqual([
            `${FOLDER}/circle/commitment.json`,
            `${FOLDER}/circle/devices/${await laptop.deviceId()}.json`,
            `${FOLDER}/circle/devices/${await phone.deviceId()}.json`,
        ].sort());
    });

    it('keeps each device\'s name and platform sealed: no file in the circle holds them in plain text', async () => {
        const onedrive = new FakeOneDrive();
        const phone = device(onedrive);
        await phone.setup(PASSPHRASE, { name: 'My phone', platform: 'Phone OS' });
        const laptop = device(onedrive);
        const session = await laptop.startJoin({ name: 'My laptop', platform: 'Laptop OS' });
        const join = await onlyPendingJoin(phone);
        const files = [text(onedrive.read(joinPath(join.challengeId)))];
        await phone.approveJoin(join, PASSPHRASE, true);
        await session.check();
        await session.finish(PASSPHRASE);
        files.push(...onedrive.files(`${FOLDER}/circle`).map(path => text(onedrive.read(path))));

        for (const file of files) expect(file).not.toMatch(/My phone|My laptop|Phone OS|Laptop OS/);
        const laptopFile = JSON.parse(text(onedrive.read(`${FOLDER}/circle/devices/${session.deviceId}.json`))) as object;
        expect(Object.keys(laptopFile).sort()).toEqual(['registeredAt', 'sealedMeta', 'wrappedAek']);
        expect((await phone.devices()).map(d => `${d.name} · ${d.platform}`).sort()).toEqual(['My laptop · Laptop OS', 'My phone · Phone OS']);
    });

    it('keeps a device\'s sealed name and the time it joined when it saves its key again without a name', async () => {
        const onedrive = new FakeOneDrive();
        const phone = device(onedrive);
        const { mnemonic } = await phone.setup(PASSPHRASE, { name: 'phone' });
        const path = `${FOLDER}/circle/devices/${await phone.deviceId()}.json`;
        const before = JSON.parse(text(onedrive.read(path))) as { sealedMeta: unknown; registeredAt: string };

        await phone.recover(mnemonic, 'a new passphrase');

        const after = JSON.parse(text(onedrive.read(path))) as { sealedMeta: unknown; registeredAt: string };
        expect(after.sealedMeta).toEqual(before.sealedMeta);
        expect(after.registeredAt).toBe(before.registeredAt);
        expect((await phone.devices()).map(d => d.name)).toEqual(['phone']);
    });

    it('revokes a device: its file goes, and the circle no longer lists it', async () => {
        const onedrive = new FakeOneDrive();
        const { phone, laptop } = await phoneAndLaptop(onedrive);
        const laptopId = await laptop.deviceId();

        await phone.revokeDevice(laptopId as string);

        expect(await laptop.isRegistered()).toBe(false);
        expect((await phone.devices()).map(d => d.name)).toEqual(['phone']);
        expect(onedrive.read(`${FOLDER}/circle/devices/${laptopId}.json`)).toBeUndefined();
    });

    it('refuses to revoke the last device, and takes a revoke of a device already gone, so a retry is safe', async () => {
        const onedrive = new FakeOneDrive();
        const { phone, laptop } = await phoneAndLaptop(onedrive);
        const laptopId = await laptop.deviceId() as string;
        await phone.revokeDevice(laptopId);

        await phone.revokeDevice(laptopId);

        expect(await statusOf(phone.revokeDevice(await phone.deviceId() as string))).toEqual({ status: 409, code: 'last_device' });
        expect((await phone.devices()).map(d => d.name)).toEqual(['phone']);
    });

    it('leaves a device or join file that doesn\'t parse out of the listings, and lists the oldest join first', async () => {
        const onedrive = new FakeOneDrive();
        const { phone } = await phoneAndLaptop(onedrive);
        const garbage = new TextEncoder().encode('not json');
        onedrive.write(`${FOLDER}/circle/devices/${crypto.randomUUID()}.json`, garbage);
        onedrive.write(joinPath('0'.repeat(32)), garbage);
        const link = transport(onedrive);
        const ids = [(await link.createJoin(newRequest())).challengeId, (await link.createJoin(newRequest())).challengeId].sort();
        // The join whose name sorts last was received first.
        const [named, older] = ids as [string, string];
        onedrive.now = () => Date.now() - 60_000;
        onedrive.write(joinPath(older), onedrive.read(joinPath(older)) as Uint8Array);
        onedrive.now = () => Date.now();

        expect((await phone.devices()).map(d => d.name).sort()).toEqual(['laptop', 'phone']);
        expect((await link.listPendingJoins()).map(join => join.challengeId)).toEqual([older, named]);
    });

    it('writes the commitment once: a second circle is refused, and leaves no device behind', async () => {
        const onedrive = new FakeOneDrive();
        await device(onedrive).setup(PASSPHRASE);
        const before = onedrive.read(`${FOLDER}/circle/commitment.json`);

        expect(await statusOf(device(onedrive).setup(PASSPHRASE))).toEqual({ status: 409, code: 'circle_exists' });
        expect(onedrive.read(`${FOLDER}/circle/commitment.json`)).toEqual(before);
        expect(onedrive.files(`${FOLDER}/circle/devices`)).toHaveLength(1);
    });

    it('takes a join request\'s time from OneDrive\'s clock, and expires it 5 minutes after', async () => {
        const onedrive = new FakeOneDrive();
        const phone = device(onedrive);
        await phone.setup(PASSPHRASE);
        onedrive.now = () => Date.now() - SIX_MINUTES;
        const session = await device(onedrive).startJoin();

        expect(await phone.pendingJoins()).toEqual([]);
        expect((await session.check()).scene).toBe('expired');
    });

    it('gives the request\'s receipt by OneDrive\'s clock, not the request\'s own', async () => {
        const onedrive = new FakeOneDrive();
        const phone = device(onedrive);
        await phone.setup(PASSPHRASE);
        const received = Date.now() - 60_000;
        onedrive.now = () => received;
        await device(onedrive).startJoin();

        const join = await onlyPendingJoin(phone);

        expect(join.receivedAt).toBe(received);
    });

    it('answers a join once: a second answer is refused', async () => {
        const onedrive = new FakeOneDrive();
        const phone = device(onedrive);
        await phone.setup(PASSPHRASE);
        await device(onedrive).startJoin();
        const join = await onlyPendingJoin(phone);
        await phone.denyJoin(join.challengeId);

        const answer = transport(onedrive).authorizeJoin(join.challengeId, SEALED, SEALED);

        expect(await statusOf(answer)).toEqual({ status: 409, code: 'join_not_pending' });
    });

    it('answers a join once when two devices answer at once: the answer written second conflicts', async () => {
        const onedrive = new FakeOneDrive();
        const phone = device(onedrive);
        await phone.setup(PASSPHRASE);
        await device(onedrive).startJoin();
        const join = await onlyPendingJoin(phone);
        // The tablet reads the request while it waits, and the phone denies it before the tablet's answer is written.
        let deniedMeanwhile = false;
        const tablet = new OneDriveCircleTransport({
            accessToken: async () => 'token-1',
            folder: `/${FOLDER}`,
            fetch: async (url, init) => {
                if (!deniedMeanwhile && init.method === 'PUT' && url.includes('.answer.json'))
                {
                    deniedMeanwhile = true;
                    await phone.denyJoin(join.challengeId);
                }
                return onedrive.fetch(url, init);
            },
        });

        expect(await statusOf(tablet.authorizeJoin(join.challengeId, SEALED, SEALED))).toEqual({ status: 409, code: 'join_not_pending' });
        expect(await transport(onedrive).getJoinStatus(join.challengeId)).toEqual({ status: 'denied' });
    });

    it('gives the joining device 5 minutes from the approval to finish', async () => {
        const onedrive = new FakeOneDrive();
        await device(onedrive).setup(PASSPHRASE);
        const laptop = transport(onedrive);
        const request = newRequest();
        const { challengeId } = await laptop.createJoin(request);
        onedrive.now = () => Date.now() - SIX_MINUTES;
        await transport(onedrive).authorizeJoin(challengeId, SEALED, SEALED);

        expect(await laptop.getJoinStatus(challengeId)).toEqual({ status: 'expired' });
        const save = laptop.saveWrappedAek(request.deviceId, { wrappedKey: 'AA==', salt: 'AA==' }, undefined, challengeId);
        expect(await statusOf(save)).toEqual({ status: 410, code: 'join_expired' });
    });

    it('refuses to save a key for a join approved for another device', async () => {
        const onedrive = new FakeOneDrive();
        await device(onedrive).setup(PASSPHRASE);
        const laptop = transport(onedrive);
        const { challengeId } = await laptop.createJoin(newRequest());
        await transport(onedrive).authorizeJoin(challengeId, SEALED, SEALED);

        const save = laptop.saveWrappedAek(crypto.randomUUID(), { wrappedKey: 'AA==', salt: 'AA==' }, undefined, challengeId);

        expect(await statusOf(save)).toEqual({ status: 403, code: 'join_mismatch' });
    });

    it('tells the joining device it was denied', async () => {
        const onedrive = new FakeOneDrive();
        const phone = device(onedrive);
        await phone.setup(PASSPHRASE);
        const session = await device(onedrive).startJoin();

        await phone.denyJoin((await onlyPendingJoin(phone)).challengeId);

        expect((await session.check()).scene).toBe('denied');
    });

    it('deletes the join request once the device has joined, and the ones left over', async () => {
        const onedrive = new FakeOneDrive();
        const { phone } = await phoneAndLaptop(onedrive);
        expect(onedrive.files(`${FOLDER}/circle/joins`)).toEqual([]);

        onedrive.now = () => Date.now() - 2 * SIX_MINUTES;
        await device(onedrive).startJoin();
        await phone.pendingJoins();

        expect(onedrive.files(`${FOLDER}/circle/joins`)).toEqual([]);
    });

    it('refuses to save a key for a join that wasn\'t approved', async () => {
        const onedrive = new FakeOneDrive();
        await device(onedrive).setup(PASSPHRASE);
        const laptop = transport(onedrive);
        const request = { deviceId: crypto.randomUUID(), ephemeralPublicKey: {}, createdAt: new Date().toISOString() };
        const { challengeId } = await laptop.createJoin(request);

        const save = laptop.saveWrappedAek(request.deviceId, { wrappedKey: 'AA==', salt: 'AA==' }, undefined, challengeId);

        expect(await statusOf(save)).toEqual({ status: 409, code: 'join_not_authorized' });
        expect(await laptop.getWrappedAek(request.deviceId)).toBeUndefined();
    });

    it('answers no_circle to a join on an account with no circle', async () => {
        const onedrive = new FakeOneDrive();
        const request = { deviceId: crypto.randomUUID(), ephemeralPublicKey: {}, createdAt: new Date().toISOString() };

        expect(await statusOf(transport(onedrive).createJoin(request))).toEqual({ status: 404, code: 'no_circle' });
        expect(await transport(onedrive).getCommitment()).toBeUndefined();
    });

    it('recovers from the mnemonic on a new device, as the circle\'s files allow', async () => {
        const onedrive = new FakeOneDrive();
        const phone = device(onedrive);
        const { mnemonic, aekCommitment } = await phone.setup(PASSPHRASE);
        const replacement = device(onedrive);

        const recovered = await replacement.recover(mnemonic, 'a new passphrase', { revokeOtherDevices: true });

        expect(recovered.aekCommitment).toBe(aekCommitment);
        expect(await phone.isRegistered()).toBe(false);
        expect((await replacement.devices()).map(d => d.deviceId)).toEqual([recovered.deviceId]);
    });
    it('writes each file the circle must not lose once, as a new file OneDrive refuses to write over', async () => {
        const onedrive = new FakeOneDrive();
        const urls: string[] = [];
        const link = new OneDriveCircleTransport({
            accessToken: async () => 'token-1',
            folder: `/${FOLDER}`,
            fetch: (url, init) => {
                if (init.method === 'PUT') urls.push(decodeURIComponent(url));
                return onedrive.fetch(url, init);
            },
        });
        const circle = new CircleClient({ transport: link, store: new MemoryCircleStore() });
        await circle.setup(PASSPHRASE, { name: 'phone' });
        const join = await link.createJoin(newRequest());
        await link.denyJoin(join.challengeId);

        const createOnly = urls.filter(url => url.includes('conflictBehavior=fail')).map(url => url.replace(/^.*approot:\//, '').replace(/:\/content.*$/, ''));
        const replaced = urls.filter(url => !url.includes('conflictBehavior=fail')).map(url => url.replace(/^.*approot:\//, '').replace(/:\/content.*$/, ''));
        expect(createOnly.map(path => path.replace(/[0-9a-f]{32}/, '<challenge>'))).toEqual([
            `${FOLDER}/circle/commitment.json`,
            `${FOLDER}/circle/joins/<challenge>.json`,
            `${FOLDER}/circle/joins/<challenge>.answer.json`,
        ]);
        expect(replaced).toEqual([`${FOLDER}/circle/devices/${await circle.deviceId()}.json`]);
    });

    it('answers a join request that was deleted, or never was, with 404, and takes a denial of it without an error', async () => {
        const onedrive = new FakeOneDrive();
        await device(onedrive).setup(PASSPHRASE);
        const link = transport(onedrive);
        const challengeId = 'f'.repeat(32);

        expect(await statusOf(link.authorizeJoin(challengeId, SEALED, SEALED))).toEqual({ status: 404, code: 'unknown_join' });
        await expect(link.denyJoin(challengeId)).resolves.toBeUndefined();
        expect(await link.getJoinStatus(challengeId)).toEqual({ status: 'expired' });
    });

    it('refuses an id that isn\'t a device\'s or a challenge\'s, and sends OneDrive nothing', async () => {
        const onedrive = new FakeOneDrive();
        const link = transport(onedrive);

        expect(await statusOf(link.getWrappedAek('../../x'))).toEqual({ status: 400, code: 'invalid_request' });
        expect(await statusOf(link.getJoinStatus('../x'))).toEqual({ status: 400, code: 'invalid_request' });
        expect(onedrive.calls).toEqual([]);
    });

    it('lists a circle that has no devices or joins folder yet as empty', async () => {
        const link = transport(new FakeOneDrive());

        expect(await link.listDevices()).toEqual([]);
        expect(await link.listPendingJoins()).toEqual([]);
        expect(await link.getCommitment()).toBeUndefined();
    });

    it('keeps the circle in the app folder itself when the folder is \'\'', async () => {
        const onedrive = new FakeOneDrive();
        const link = new OneDriveCircleTransport({ accessToken: async () => 'token-1', folder: '', fetch: onedrive.fetch });
        const circle = new CircleClient({ transport: link, store: new MemoryCircleStore() });

        await circle.setup(PASSPHRASE, { name: 'phone' });

        expect(onedrive.read('circle/commitment.json')).toBeDefined();
    });

    it('refuses a folder that isn\'t \'\' or a path', () => {
        for (const folder of ['conseal', '/conseal/', '/', '//conseal'])
        {
            expect(() => new OneDriveCircleTransport({ accessToken: async () => 'token-1', folder })).toThrow(TypeError);
        }
    });
});
