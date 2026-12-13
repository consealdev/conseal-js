import { describe, expect, it } from 'vitest';
import { DropboxCircleTransport } from '../../../src/cloud/dropbox/dropbox-circle-transport.js';
import { CircleClient, type PendingJoin } from '../../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../../src/sync/circle-store.js';
import { SyncTransportError } from '../../../src/sync/errors.js';
import { FakeDropbox } from '../../support/fake-dropbox.js';

const PASSPHRASE = 'correct horse battery staple';
const FOLDER = '/conseal';
const SIX_MINUTES = 6 * 60 * 1000;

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

    it('revokes a device: its file goes, and the circle no longer lists it', async () => {
        const dropbox = new FakeDropbox();
        const { phone, laptop } = await phoneAndLaptop(dropbox);
        const laptopId = await laptop.deviceId();

        await phone.revokeDevice(laptopId as string);

        expect(await laptop.isRegistered()).toBe(false);
        expect((await phone.devices()).map(d => d.name)).toEqual(['phone']);
        expect(dropbox.read(`${FOLDER}/circle/devices/${laptopId}.json`)).toBeUndefined();
    });

    it('refuses to revoke the last device, and a device it doesn\'t know', async () => {
        const dropbox = new FakeDropbox();
        const phone = device(dropbox);
        await phone.setup(PASSPHRASE);

        expect(await statusOf(phone.revokeDevice(await phone.deviceId() as string))).toEqual({ status: 400, code: 'last_device' });
        expect(await statusOf(phone.revokeDevice(crypto.randomUUID()))).toEqual({ status: 404, code: 'unknown_device' });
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

        const answer = transport(dropbox).authorizeJoin(join.challengeId, { ciphertext: '', iv: '', ephemeralPublicKey: {} }, { ciphertext: '', iv: '', ephemeralPublicKey: {} });

        expect(await statusOf(answer)).toEqual({ status: 409, code: 'join_not_pending' });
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

        const save = laptop.saveWrappedAek(request.deviceId, { wrappedKey: 'AA==', salt: 'AA==' }, {}, challengeId);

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
