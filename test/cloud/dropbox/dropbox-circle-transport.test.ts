import { describe, expect, it } from 'vitest';
import { DropboxCircleTransport } from '../../../src/cloud/dropbox/dropbox-circle-transport.js';
import { CircleClient, type PendingJoin } from '../../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../../src/sync/circle-store.js';
import { SyncTransportError } from '../../../src/sync/errors.js';
import { FakeDropbox } from '../../support/fake-dropbox.js';

const PASSPHRASE = 'correct horse battery staple';
const FOLDER = '/conseal';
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

function transport(dropbox: FakeDropbox): DropboxCircleTransport
{
    return new DropboxCircleTransport({ accessToken: async () => 'token-1', folder: FOLDER, fetch: dropbox.fetch });
}

function device(dropbox: FakeDropbox): CircleClient
{
    return new CircleClient({ transport: transport(dropbox), store: new MemoryCircleStore() });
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
async function phoneAndLaptop(dropbox: FakeDropbox): Promise<{ phone: CircleClient; laptop: CircleClient }>
{
    const phone = device(dropbox);
    await phone.setup(PASSPHRASE, { name: 'phone' });
    const laptop = device(dropbox);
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

describe('DropboxCircleTransport', () => {
    it('joins a device through the ceremony, with the circle as files in the app folder', async () => {
        const dropbox = new FakeDropbox();
        const { phone, laptop } = await phoneAndLaptop(dropbox);

        expect(await laptop.status()).toBe('unlocked');
        expect((await laptop.devices()).map(d => d.name).sort()).toEqual(['laptop', 'phone']);
        expect(dropbox.files(`${FOLDER}/circle`)).toEqual([
            `${FOLDER}/circle/commitment.json`,
            `${FOLDER}/circle/devices/${await laptop.deviceId()}.json`,
            `${FOLDER}/circle/devices/${await phone.deviceId()}.json`,
        ].sort());
    });

    it('keeps each device\'s name and platform sealed: no file in the circle holds them in plain text', async () => {
        const dropbox = new FakeDropbox();
        const phone = device(dropbox);
        await phone.setup(PASSPHRASE, { name: 'My phone', platform: 'Phone OS' });
        const laptop = device(dropbox);
        const session = await laptop.startJoin({ name: 'My laptop', platform: 'Laptop OS' });
        const join = await onlyPendingJoin(phone);
        const files = [text(dropbox.read(joinPath(join.challengeId)))];
        await phone.approveJoin(join, PASSPHRASE, true);
        await session.check();
        await session.finish(PASSPHRASE);
        files.push(...dropbox.files(`${FOLDER}/circle`).map(path => text(dropbox.read(path))));

        for (const file of files) expect(file).not.toMatch(/My phone|My laptop|Phone OS|Laptop OS/);
        const laptopFile = JSON.parse(text(dropbox.read(`${FOLDER}/circle/devices/${session.deviceId}.json`))) as object;
        expect(Object.keys(laptopFile).sort()).toEqual(['registeredAt', 'sealedMeta', 'wrappedAek']);
        expect((await phone.devices()).map(d => `${d.name} · ${d.platform}`).sort()).toEqual(['My laptop · Laptop OS', 'My phone · Phone OS']);
    });

    it('keeps a device\'s sealed name and the time it joined when it saves its key again without a name', async () => {
        const dropbox = new FakeDropbox();
        const phone = device(dropbox);
        const { mnemonic } = await phone.setup(PASSPHRASE, { name: 'phone' });
        const path = `${FOLDER}/circle/devices/${await phone.deviceId()}.json`;
        const before = JSON.parse(text(dropbox.read(path))) as { sealedMeta: unknown; registeredAt: string };

        await phone.recover(mnemonic, 'a new passphrase');

        const after = JSON.parse(text(dropbox.read(path))) as { sealedMeta: unknown; registeredAt: string };
        expect(after.sealedMeta).toEqual(before.sealedMeta);
        expect(after.registeredAt).toBe(before.registeredAt);
        expect((await phone.devices()).map(d => d.name)).toEqual(['phone']);
    });

    it('revokes a device: its file goes, and the circle no longer lists it', async () => {
        const dropbox = new FakeDropbox();
        const { phone, laptop } = await phoneAndLaptop(dropbox);
        const laptopId = await laptop.deviceId();

        await phone.revokeDevice(laptopId as string);

        expect(await laptop.isRegistered()).toBe(false);
        expect((await phone.devices()).map(d => d.name)).toEqual(['phone']);
        expect(dropbox.read(`${FOLDER}/circle/devices/${laptopId}.json`)).toBeUndefined();
    });

    it('refuses to revoke the last device, and takes a revoke of a device already gone, so a retry is safe', async () => {
        const dropbox = new FakeDropbox();
        const { phone, laptop } = await phoneAndLaptop(dropbox);
        const laptopId = await laptop.deviceId() as string;
        await phone.revokeDevice(laptopId);

        await phone.revokeDevice(laptopId);

        expect(await statusOf(phone.revokeDevice(await phone.deviceId() as string))).toEqual({ status: 409, code: 'last_device' });
        expect((await phone.devices()).map(d => d.name)).toEqual(['phone']);
    });

    it('leaves a device or join file that doesn\'t parse out of the listings, and lists the oldest join first', async () => {
        const dropbox = new FakeDropbox();
        const { phone } = await phoneAndLaptop(dropbox);
        const garbage = new TextEncoder().encode('not json');
        dropbox.write(`${FOLDER}/circle/devices/${crypto.randomUUID()}.json`, garbage);
        dropbox.write(joinPath('0'.repeat(32)), garbage);
        const link = transport(dropbox);
        const ids = [(await link.createJoin(newRequest())).challengeId, (await link.createJoin(newRequest())).challengeId].sort();
        // The join whose name sorts last was received first.
        const [named, older] = ids as [string, string];
        dropbox.now = () => Date.now() - 60_000;
        dropbox.write(joinPath(older), dropbox.read(joinPath(older)) as Uint8Array);
        dropbox.now = () => Date.now();

        expect((await phone.devices()).map(d => d.name).sort()).toEqual(['laptop', 'phone']);
        expect((await link.listPendingJoins()).map(join => join.challengeId)).toEqual([older, named]);
    });

    it('writes the commitment once: a second circle is refused, and leaves no device behind', async () => {
        const dropbox = new FakeDropbox();
        await device(dropbox).setup(PASSPHRASE);
        const before = dropbox.read(`${FOLDER}/circle/commitment.json`);

        expect(await statusOf(device(dropbox).setup(PASSPHRASE))).toEqual({ status: 409, code: 'circle_exists' });
        expect(dropbox.read(`${FOLDER}/circle/commitment.json`)).toEqual(before);
        expect(dropbox.files(`${FOLDER}/circle/devices`)).toHaveLength(1);
    });

    it('takes a join request\'s time from Dropbox\'s clock, and expires it 5 minutes after', async () => {
        const dropbox = new FakeDropbox();
        const phone = device(dropbox);
        await phone.setup(PASSPHRASE);
        dropbox.now = () => Date.now() - SIX_MINUTES;
        const session = await device(dropbox).startJoin();

        expect(await phone.pendingJoins()).toEqual([]);
        expect((await session.check()).scene).toBe('expired');
    });

    it('gives the request\'s receipt by Dropbox\'s clock, not the request\'s own', async () => {
        const dropbox = new FakeDropbox();
        const phone = device(dropbox);
        await phone.setup(PASSPHRASE);
        const received = Date.now() - 60_000;
        dropbox.now = () => received;
        await device(dropbox).startJoin();

        const join = await onlyPendingJoin(phone);

        expect(join.receivedAt).toBe(Math.floor(received / 1000) * 1000);
    });

    it('answers a join once: a second answer is refused', async () => {
        const dropbox = new FakeDropbox();
        const phone = device(dropbox);
        await phone.setup(PASSPHRASE);
        await device(dropbox).startJoin();
        const join = await onlyPendingJoin(phone);
        await phone.denyJoin(join.challengeId);

        const answer = transport(dropbox).authorizeJoin(join.challengeId, SEALED, SEALED);

        expect(await statusOf(answer)).toEqual({ status: 409, code: 'join_not_pending' });
    });

    it('answers a join once when two devices answer at once: the answer written second conflicts', async () => {
        const dropbox = new FakeDropbox();
        const phone = device(dropbox);
        await phone.setup(PASSPHRASE);
        await device(dropbox).startJoin();
        const join = await onlyPendingJoin(phone);
        // The tablet reads the request while it waits, and the phone denies it before the tablet's answer is written.
        let deniedMeanwhile = false;
        const tablet = new DropboxCircleTransport({
            accessToken: async () => 'token-1',
            folder: FOLDER,
            fetch: async (url, init) => {
                if (!deniedMeanwhile && url.endsWith('/files/upload'))
                {
                    deniedMeanwhile = true;
                    await phone.denyJoin(join.challengeId);
                }
                return dropbox.fetch(url, init);
            },
        });

        expect(await statusOf(tablet.authorizeJoin(join.challengeId, SEALED, SEALED))).toEqual({ status: 409, code: 'join_not_pending' });
        expect(await transport(dropbox).getJoinStatus(join.challengeId)).toEqual({ status: 'denied' });
    });

    it('gives the joining device 5 minutes from the approval to finish', async () => {
        const dropbox = new FakeDropbox();
        await device(dropbox).setup(PASSPHRASE);
        const laptop = transport(dropbox);
        const request = newRequest();
        const { challengeId } = await laptop.createJoin(request);
        dropbox.now = () => Date.now() - SIX_MINUTES;
        await transport(dropbox).authorizeJoin(challengeId, SEALED, SEALED);

        expect(await laptop.getJoinStatus(challengeId)).toEqual({ status: 'expired' });
        const save = laptop.saveWrappedAek(request.deviceId, { wrappedKey: 'AA==', salt: 'AA==' }, undefined, challengeId);
        expect(await statusOf(save)).toEqual({ status: 410, code: 'join_expired' });
    });

    it('refuses to save a key for a join approved for another device', async () => {
        const dropbox = new FakeDropbox();
        await device(dropbox).setup(PASSPHRASE);
        const laptop = transport(dropbox);
        const { challengeId } = await laptop.createJoin(newRequest());
        await transport(dropbox).authorizeJoin(challengeId, SEALED, SEALED);

        const save = laptop.saveWrappedAek(crypto.randomUUID(), { wrappedKey: 'AA==', salt: 'AA==' }, undefined, challengeId);

        expect(await statusOf(save)).toEqual({ status: 403, code: 'join_mismatch' });
    });

    it('tells the joining device it was denied', async () => {
        const dropbox = new FakeDropbox();
        const phone = device(dropbox);
        await phone.setup(PASSPHRASE);
        const session = await device(dropbox).startJoin();

        await phone.denyJoin((await onlyPendingJoin(phone)).challengeId);

        expect((await session.check()).scene).toBe('denied');
    });

    it('deletes the join request once the device has joined, and the ones left over', async () => {
        const dropbox = new FakeDropbox();
        const { phone } = await phoneAndLaptop(dropbox);
        expect(dropbox.files(`${FOLDER}/circle/joins`)).toEqual([]);

        dropbox.now = () => Date.now() - 2 * SIX_MINUTES;
        await device(dropbox).startJoin();
        await phone.pendingJoins();

        expect(dropbox.files(`${FOLDER}/circle/joins`)).toEqual([]);
    });

    it('refuses to save a key for a join that wasn\'t approved', async () => {
        const dropbox = new FakeDropbox();
        await device(dropbox).setup(PASSPHRASE);
        const laptop = transport(dropbox);
        const request = { deviceId: crypto.randomUUID(), ephemeralPublicKey: {}, createdAt: new Date().toISOString() };
        const { challengeId } = await laptop.createJoin(request);

        const save = laptop.saveWrappedAek(request.deviceId, { wrappedKey: 'AA==', salt: 'AA==' }, undefined, challengeId);

        expect(await statusOf(save)).toEqual({ status: 409, code: 'join_not_authorized' });
        expect(await laptop.getWrappedAek(request.deviceId)).toBeUndefined();
    });

    it('answers no_circle to a join on an account with no circle', async () => {
        const dropbox = new FakeDropbox();
        const request = { deviceId: crypto.randomUUID(), ephemeralPublicKey: {}, createdAt: new Date().toISOString() };

        expect(await statusOf(transport(dropbox).createJoin(request))).toEqual({ status: 404, code: 'no_circle' });
        expect(await transport(dropbox).getCommitment()).toBeUndefined();
    });

    it('recovers from the mnemonic on a new device, as the circle\'s files allow', async () => {
        const dropbox = new FakeDropbox();
        const phone = device(dropbox);
        const { mnemonic, aekCommitment } = await phone.setup(PASSPHRASE);
        const replacement = device(dropbox);

        const recovered = await replacement.recover(mnemonic, 'a new passphrase', { revokeOtherDevices: true });

        expect(recovered.aekCommitment).toBe(aekCommitment);
        expect(await phone.isRegistered()).toBe(false);
        expect((await replacement.devices()).map(d => d.deviceId)).toEqual([recovered.deviceId]);
    });
});
