import { describe, expect, it } from 'vitest';
import { OneDriveCircleTransport } from '../../../src/cloud/onedrive/onedrive-circle-transport.js';
import { toBase64 } from '../../../src/core/index.js';
import { CircleClient, type PendingJoin } from '../../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../../src/sync/circle-store.js';
import type { NewRotation } from '../../../src/sync/circle-transport.js';
import { historyFileStem } from '../../../src/sync/cloud-files.js';
import { CommitmentMismatchError, KeyHistoryError, SyncProtocolError, SyncTransportError } from '../../../src/sync/errors.js';
import { openRecord, sealRecord } from '../../../src/sync/record-envelope.js';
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

    describe('rotating the circle\'s key', () => {
        const COLLECTION = '7f3a9c21';
        const RECORD = '3b2f6c1e-8d4a-4f0b-9c7e-5a1d2e3f4b6c';

        /** A rotation the transport can take, with a commitment of its own: the server can't open what it carries. */
        function rotation(generation: number): NewRotation
        {
            return {
                generation,
                aekCommitment: toBase64(crypto.getRandomValues(new Uint8Array(32))),
                wrappedAek: { wrappedKey: 'd3JhcHBlZA==', salt: 'c2FsdA==' },
                rotationProof: toBase64(crypto.getRandomValues(new Uint8Array(32))),
                rotationVerifier: toBase64(crypto.getRandomValues(new Uint8Array(32))),
                sealedHistory: { ciphertext: toBase64(crypto.getRandomValues(new Uint8Array(40))), iv: toBase64(crypto.getRandomValues(new Uint8Array(12))) },
            };
        }

        function historyFile(next: NewRotation): string
        {
            return `${FOLDER}/circle/history/${historyFileStem(next.aekCommitment)}.json`;
        }

        function commitmentPath(generation: number): string
        {
            return `${FOLDER}/circle/${generation === 0 ? 'commitment.json' : `commitment.${generation}.json`}`;
        }

        /** The commitment file of the highest generation, which is the circle's commitment. */
        function commitmentFile(onedrive: FakeOneDrive): { aekCommitment: string; generation: number }
        {
            const newest = onedrive.files(`${FOLDER}/circle`)
                .map(path => /commitment(?:\.(\d+))?\.json$/.exec(path))
                .flatMap(match => (match === null ? [] : [Number(match[1] ?? 0)]))
                .reduce((highest, generation) => Math.max(highest, generation), 0);
            return JSON.parse(text(onedrive.read(commitmentPath(newest)))) as { aekCommitment: string; generation: number };
        }

        it('writes the commitment as a file of generation 0, and gives no history for a circle that was never rotated', async () => {
            const onedrive = new FakeOneDrive();
            const phone = device(onedrive);
            await phone.setup(PASSPHRASE, { name: 'phone' });

            expect(commitmentFile(onedrive).generation).toBe(0);
            expect(await transport(onedrive).getHistory((await phone.deviceId())!)).toEqual({ generation: 0, sealedHistory: undefined });
        });

        it('adds a commitment file for the generation, keeps the history in a file named for the commitment, and removes every other device and join', async () => {
            const onedrive = new FakeOneDrive();
            const { phone, laptop } = await phoneAndLaptop(onedrive);
            await device(onedrive).startJoin({ name: 'tablet' });
            const next = rotation(1);
            const phoneId = (await phone.deviceId())!;

            await transport(onedrive).rotateCircle(next, phoneId);

            expect(commitmentFile(onedrive)).toEqual({ aekCommitment: next.aekCommitment, generation: 1 });
            expect(await transport(onedrive).getCommitment()).toBe(next.aekCommitment);
            expect(onedrive.files(`${FOLDER}/circle`)).toEqual([
                `${FOLDER}/circle/commitment.json`,
                `${FOLDER}/circle/commitment.1.json`,
                historyFile(next),
                `${FOLDER}/circle/devices/${phoneId}.json`,
            ].sort());
            expect(await transport(onedrive).getWrappedAek(phoneId)).toEqual(next.wrappedAek);
            expect(await transport(onedrive).getWrappedAek((await laptop.deviceId())!)).toBeUndefined();
            expect(await transport(onedrive).getHistory(phoneId)).toEqual({ generation: 1, sealedHistory: next.sealedHistory });
        });

        it('keeps the caller\'s sealed name and the time it joined', async () => {
            const onedrive = new FakeOneDrive();
            const { phone } = await phoneAndLaptop(onedrive);
            const phoneId = (await phone.deviceId())!;
            const path = `${FOLDER}/circle/devices/${phoneId}.json`;
            const before = JSON.parse(text(onedrive.read(path))) as { sealedMeta: unknown; registeredAt: string };

            await transport(onedrive).rotateCircle(rotation(1), phoneId);

            const after = JSON.parse(text(onedrive.read(path))) as { sealedMeta: unknown; registeredAt: string };
            expect(after.sealedMeta).toEqual(before.sealedMeta);
            expect(after.registeredAt).toBe(before.registeredAt);
        });

        it('refuses a rotation that doesn\'t name the next generation, and writes nothing', async () => {
            const onedrive = new FakeOneDrive();
            const { phone } = await phoneAndLaptop(onedrive);
            const before = onedrive.files(`${FOLDER}/circle`);

            for (const generation of [0, 2, 7])
            {
                expect(await statusOf(transport(onedrive).rotateCircle(rotation(generation), (await phone.deviceId())!)))
                    .toEqual({ status: 409, code: 'stale_rotation' });
            }

            expect(onedrive.files(`${FOLDER}/circle`)).toEqual(before);
            expect(commitmentFile(onedrive).generation).toBe(0);
        });

        it('refuses a rotation from a device the circle doesn\'t have, and writes nothing', async () => {
            const onedrive = new FakeOneDrive();
            await phoneAndLaptop(onedrive);
            const before = onedrive.files(`${FOLDER}/circle`);

            expect(await statusOf(transport(onedrive).rotateCircle(rotation(1), crypto.randomUUID())))
                .toEqual({ status: 403, code: 'unknown_device' });
            expect(await statusOf(transport(onedrive).getHistory(crypto.randomUUID()))).toEqual({ status: 403, code: 'unknown_device' });

            expect(onedrive.files(`${FOLDER}/circle`)).toEqual(before);
        });

        it('refuses a rotation on an account with no circle, whose devices it can\'t know', async () => {
            const onedrive = new FakeOneDrive();

            expect(await statusOf(transport(onedrive).rotateCircle(rotation(1), crypto.randomUUID())))
                .toEqual({ status: 403, code: 'unknown_device' });
        });

        it('lets one of two rotations that start together take, and leaves the other a stale rotation', async () => {
            const onedrive = new FakeOneDrive();
            const { phone, laptop } = await phoneAndLaptop(onedrive);
            const [a, b] = [rotation(1), rotation(1)];

            const results = await Promise.allSettled([
                transport(onedrive).rotateCircle(a, (await phone.deviceId())!),
                transport(onedrive).rotateCircle(b, (await laptop.deviceId())!),
            ]);

            const taken = results.filter(result => result.status === 'fulfilled');
            const refused = results.filter(result => result.status === 'rejected');
            expect(taken).toHaveLength(1);
            expect(refused).toHaveLength(1);
            expect(refused[0]).toMatchObject({ reason: { status: 409, code: 'stale_rotation' } });
            const winner = commitmentFile(onedrive).aekCommitment === a.aekCommitment ? a : b;
            const winnerId = winner === a ? (await phone.deviceId())! : (await laptop.deviceId())!;
            expect(await transport(onedrive).getHistory(winnerId)).toEqual({ generation: 1, sealedHistory: winner.sealedHistory });
        });

        it('goes on from the commitment when the same rotation is sent again, which finishes what a cut-short one left', async () => {
            const onedrive = new FakeOneDrive();
            const { phone, laptop } = await phoneAndLaptop(onedrive);
            const next = rotation(1);
            const phoneId = (await phone.deviceId())!;
            await transport(onedrive).rotateCircle(next, phoneId);
            // As if the first call stopped after the commitment: another device's file and a join are still there.
            onedrive.write(`${FOLDER}/circle/devices/${await laptop.deviceId()}.json`, new TextEncoder().encode(JSON.stringify({ wrappedAek: { wrappedKey: 'AA==', salt: 'AA==' } })));
            onedrive.write(`${FOLDER}/circle/joins/${'0'.repeat(32)}.json`, new TextEncoder().encode('{}'));

            await transport(onedrive).rotateCircle(next, phoneId);

            expect(onedrive.files(`${FOLDER}/circle`)).toEqual([
                `${FOLDER}/circle/commitment.json`,
                `${FOLDER}/circle/commitment.1.json`,
                historyFile(next),
                `${FOLDER}/circle/devices/${phoneId}.json`,
            ].sort());
            expect(commitmentFile(onedrive)).toEqual({ aekCommitment: next.aekCommitment, generation: 1 });
        });

        it('refuses another rotation for the generation that took', async () => {
            const onedrive = new FakeOneDrive();
            const { phone } = await phoneAndLaptop(onedrive);
            const phoneId = (await phone.deviceId())!;
            const first = rotation(1);
            await transport(onedrive).rotateCircle(first, phoneId);

            expect(await statusOf(transport(onedrive).rotateCircle(rotation(1), phoneId))).toEqual({ status: 409, code: 'stale_rotation' });

            expect(commitmentFile(onedrive).aekCommitment).toBe(first.aekCommitment);
            expect(onedrive.files(`${FOLDER}/circle/history`)).toEqual([historyFile(first)]);
        });

        it('keeps one history file: a rotation that took deletes the earlier ones', async () => {
            const onedrive = new FakeOneDrive();
            const { phone } = await phoneAndLaptop(onedrive);
            const phoneId = (await phone.deviceId())!;
            await transport(onedrive).rotateCircle(rotation(1), phoneId);
            const second = rotation(2);

            await transport(onedrive).rotateCircle(second, phoneId);

            expect(onedrive.files(`${FOLDER}/circle/history`)).toEqual([historyFile(second)]);
            expect(await transport(onedrive).getHistory(phoneId)).toEqual({ generation: 2, sealedHistory: second.sealedHistory });
        });

        it('keeps the earlier commitment files, so a rotation that is late can\'t make the file of a generation again', async () => {
            const onedrive = new FakeOneDrive();
            const { phone } = await phoneAndLaptop(onedrive);
            const phoneId = (await phone.deviceId())!;
            await transport(onedrive).rotateCircle(rotation(1), phoneId);
            const second = rotation(2);
            await transport(onedrive).rotateCircle(second, phoneId);

            expect(onedrive.files(`${FOLDER}/circle`).filter(path => path.includes('/commitment'))).toEqual([
                `${FOLDER}/circle/commitment.1.json`,
                `${FOLDER}/circle/commitment.2.json`,
                `${FOLDER}/circle/commitment.json`,
            ]);
            expect(await transport(onedrive).getCommitment()).toBe(second.aekCommitment);
            expect(await statusOf(transport(onedrive).rotateCircle(rotation(1), phoneId))).toEqual({ status: 409, code: 'stale_rotation' });
            expect(commitmentFile(onedrive)).toEqual({ aekCommitment: second.aekCommitment, generation: 2 });
        });

        it('refuses a commitment file that holds another generation than its name gives', async () => {
            const onedrive = new FakeOneDrive();
            const { phone } = await phoneAndLaptop(onedrive);
            const next = rotation(1);
            await transport(onedrive).rotateCircle(next, (await phone.deviceId())!);

            onedrive.write(commitmentPath(1), new TextEncoder().encode(JSON.stringify({ aekCommitment: next.aekCommitment, generation: 4 })));

            await expect(transport(onedrive).getCommitment()).rejects.toThrow(SyncProtocolError);
        });

        it('gives no history while the commitment names a generation whose history file isn\'t there', async () => {
            const onedrive = new FakeOneDrive();
            const { phone } = await phoneAndLaptop(onedrive);
            const next = rotation(1);
            await transport(onedrive).rotateCircle(next, (await phone.deviceId())!);

            onedrive.remove(historyFile(next));

            expect(await transport(onedrive).getHistory((await phone.deviceId())!)).toEqual({ generation: 1, sealedHistory: undefined });
        });

        it('gives no history from a file written for another generation', async () => {
            const onedrive = new FakeOneDrive();
            const { phone } = await phoneAndLaptop(onedrive);
            const next = rotation(1);
            await transport(onedrive).rotateCircle(next, (await phone.deviceId())!);

            onedrive.write(historyFile(next), new TextEncoder().encode(JSON.stringify({ generation: 5, sealedHistory: next.sealedHistory })));

            expect(await transport(onedrive).getHistory((await phone.deviceId())!)).toEqual({ generation: 1, sealedHistory: undefined });
        });

        it('rotates through a client: the others join again by the ceremony, and the newest words recover everything', async () => {
            const onedrive = new FakeOneDrive();
            const { phone, laptop } = await phoneAndLaptop(onedrive);
            const oldAek = await laptop.aek();
            const before = await sealRecord(await phone.aek(), COLLECTION, RECORD, { title: 'written before' });
            const pending = await phone.startRotation(PASSPHRASE);

            await pending.confirm();
            const after = await sealRecord(await phone.aek(), COLLECTION, RECORD, { title: 'written after' });

            // The laptop, revoked, holds the AEK it had: it opens what was written before, and nothing written after.
            await expect(openRecord(oldAek, COLLECTION, RECORD, after.sealed)).rejects.toThrow();
            expect(await openRecord(oldAek, COLLECTION, RECORD, before.sealed)).toEqual({ title: 'written before' });
            expect(await laptop.isRegistered()).toBe(false);
            const session = await laptop.startJoin({ name: 'laptop' });
            const join = await onlyPendingJoin(phone);
            expect(join.verificationCode).toBe(session.verificationCode);
            await phone.approveJoin(join, PASSPHRASE, true);
            await session.check();
            await session.finish(PASSPHRASE);
            const recovered = device(onedrive);
            await recovered.recover(pending.mnemonic, 'a new passphrase');

            for (const client of [laptop, recovered])
            {
                expect(await client.generation()).toBe(1);
                const keys = [await client.aek(), ...await client.pastAeks()];
                expect(await openRecord(keys, COLLECTION, RECORD, before.sealed)).toEqual({ title: 'written before' });
                expect(await openRecord(keys, COLLECTION, RECORD, after.sealed)).toEqual({ title: 'written after' });
            }
        });

        it('refuses the old key from a device that holds it and approves a join after a rotation: its code differs, and the key isn\'t the circle\'s', async () => {
            const onedrive = new FakeOneDrive();
            const { phone, laptop } = await phoneAndLaptop(onedrive);
            await (await phone.startRotation(PASSPHRASE)).confirm();
            const joining = device(onedrive);
            const session = await joining.startJoin({ name: 'tablet' });

            // The revoked laptop still reaches the user's storage, so nothing but the ceremony refuses it as an approver.
            const forged = await onlyPendingJoin(laptop);
            expect(forged.verificationCode).not.toBe(session.verificationCode);
            await laptop.approveJoin(forged, PASSPHRASE, true);
            await session.check();

            await expect(session.finish(PASSPHRASE)).rejects.toBeInstanceOf(CommitmentMismatchError);
            expect(await joining.status()).toBe('unregistered');
        });

        it('refuses the old words after a rotation, and a history that doesn\'t open under the new key', async () => {
            const onedrive = new FakeOneDrive();
            const phone = device(onedrive);
            const { mnemonic } = await phone.setup(PASSPHRASE, { name: 'phone' });
            const pending = await phone.startRotation(PASSPHRASE);
            await pending.confirm();

            await expect(device(onedrive).recover(mnemonic, 'a new passphrase')).rejects.toBeInstanceOf(CommitmentMismatchError);

            const path = onedrive.files(`${FOLDER}/circle/history`)[0]!;
            const file = JSON.parse(text(onedrive.read(path))) as { generation: number; sealedHistory: { ciphertext: string; iv: string } };
            onedrive.write(path, new TextEncoder().encode(JSON.stringify({ ...file, sealedHistory: { ...file.sealedHistory, iv: toBase64(new Uint8Array(12)) } })));
            await expect(device(onedrive).recover(pending.mnemonic, 'a new passphrase')).rejects.toBeInstanceOf(KeyHistoryError);
        });
    });
});
