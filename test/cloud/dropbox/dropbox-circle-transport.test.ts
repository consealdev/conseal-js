import { describe, expect, it } from 'vitest';
import { DropboxCircleTransport } from '../../../src/cloud/dropbox/dropbox-circle-transport.js';
import { toBase64 } from '../../../src/core/index.js';
import { CircleClient, type PendingJoin } from '../../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../../src/sync/circle-store.js';
import type { NewRotation } from '../../../src/sync/circle-transport.js';
import { historyFileStem } from '../../../src/sync/cloud-files.js';
import { CommitmentMismatchError, KeyHistoryError, SyncTransportError } from '../../../src/sync/errors.js';
import { openRecord, sealRecord } from '../../../src/sync/record-envelope.js';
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

        /** The commitment the circle has: the file of its highest generation. */
        function commitmentFile(dropbox: FakeDropbox): { aekCommitment: string; generation: number }
        {
            const read = (path: string): { aekCommitment: string; generation: number } => JSON.parse(text(dropbox.read(path))) as { aekCommitment: string; generation: number };
            const files = dropbox.files(`${FOLDER}/circle`).filter(path => /\/commitment(\.\d+)?\.json$/.test(path));
            return files.map(read).sort((a, b) => b.generation - a.generation)[0]!;
        }

        it('writes the commitment with generation 0, and gives no history for a circle that was never rotated', async () => {
            const dropbox = new FakeDropbox();
            const phone = device(dropbox);
            await phone.setup(PASSPHRASE, { name: 'phone' });

            expect(commitmentFile(dropbox).generation).toBe(0);
            expect(await transport(dropbox).getHistory((await phone.deviceId())!)).toEqual({ generation: 0, sealedHistory: undefined });
        });

        it('replaces the commitment and the generation, keeps the history in a file named for the commitment, and removes every other device and join', async () => {
            const dropbox = new FakeDropbox();
            const { phone, laptop } = await phoneAndLaptop(dropbox);
            await device(dropbox).startJoin({ name: 'tablet' });
            const next = rotation(1);
            const phoneId = (await phone.deviceId())!;

            await transport(dropbox).rotateCircle(next, phoneId);

            expect(commitmentFile(dropbox)).toEqual({ aekCommitment: next.aekCommitment, generation: 1 });
            expect(await transport(dropbox).getCommitment()).toBe(next.aekCommitment);
            expect(dropbox.files(`${FOLDER}/circle`)).toEqual([
                `${FOLDER}/circle/commitment.1.json`,
                `${FOLDER}/circle/commitment.json`,
                historyFile(next),
                `${FOLDER}/circle/devices/${phoneId}.json`,
            ].sort());
            expect(await transport(dropbox).getWrappedAek(phoneId)).toEqual(next.wrappedAek);
            expect(await transport(dropbox).getWrappedAek((await laptop.deviceId())!)).toBeUndefined();
            expect(await transport(dropbox).getHistory(phoneId)).toEqual({ generation: 1, sealedHistory: next.sealedHistory });
        });

        it('keeps the caller\'s sealed name and the time it joined', async () => {
            const dropbox = new FakeDropbox();
            const { phone } = await phoneAndLaptop(dropbox);
            const phoneId = (await phone.deviceId())!;
            const path = `${FOLDER}/circle/devices/${phoneId}.json`;
            const before = JSON.parse(text(dropbox.read(path))) as { sealedMeta: unknown; registeredAt: string };

            await transport(dropbox).rotateCircle(rotation(1), phoneId);

            const after = JSON.parse(text(dropbox.read(path))) as { sealedMeta: unknown; registeredAt: string };
            expect(after.sealedMeta).toEqual(before.sealedMeta);
            expect(after.registeredAt).toBe(before.registeredAt);
        });

        it('refuses a rotation that doesn\'t name the next generation, and writes nothing', async () => {
            const dropbox = new FakeDropbox();
            const { phone } = await phoneAndLaptop(dropbox);
            const before = dropbox.files(`${FOLDER}/circle`);

            for (const generation of [0, 2, 7])
            {
                expect(await statusOf(transport(dropbox).rotateCircle(rotation(generation), (await phone.deviceId())!)))
                    .toEqual({ status: 409, code: 'stale_rotation' });
            }

            expect(dropbox.files(`${FOLDER}/circle`)).toEqual(before);
            expect(commitmentFile(dropbox).generation).toBe(0);
        });

        it('refuses a rotation from a device the circle doesn\'t have, and writes nothing', async () => {
            const dropbox = new FakeDropbox();
            await phoneAndLaptop(dropbox);
            const before = dropbox.files(`${FOLDER}/circle`);

            expect(await statusOf(transport(dropbox).rotateCircle(rotation(1), crypto.randomUUID())))
                .toEqual({ status: 403, code: 'unknown_device' });
            expect(await statusOf(transport(dropbox).getHistory(crypto.randomUUID()))).toEqual({ status: 403, code: 'unknown_device' });

            expect(dropbox.files(`${FOLDER}/circle`)).toEqual(before);
        });

        it('refuses a rotation on an account with no circle, whose devices it can\'t know', async () => {
            const dropbox = new FakeDropbox();

            expect(await statusOf(transport(dropbox).rotateCircle(rotation(1), crypto.randomUUID())))
                .toEqual({ status: 403, code: 'unknown_device' });
        });

        it('lets one of two rotations that start together take, and leaves the other a stale rotation', async () => {
            const dropbox = new FakeDropbox();
            const { phone, laptop } = await phoneAndLaptop(dropbox);
            const [a, b] = [rotation(1), rotation(1)];

            const results = await Promise.allSettled([
                transport(dropbox).rotateCircle(a, (await phone.deviceId())!),
                transport(dropbox).rotateCircle(b, (await laptop.deviceId())!),
            ]);

            const taken = results.filter(result => result.status === 'fulfilled');
            const refused = results.filter(result => result.status === 'rejected');
            expect(taken).toHaveLength(1);
            expect(refused).toHaveLength(1);
            expect(refused[0]).toMatchObject({ reason: { status: 409, code: 'stale_rotation' } });
            const winner = commitmentFile(dropbox).aekCommitment === a.aekCommitment ? a : b;
            const winnerId = winner === a ? (await phone.deviceId())! : (await laptop.deviceId())!;
            expect(await transport(dropbox).getHistory(winnerId)).toEqual({ generation: 1, sealedHistory: winner.sealedHistory });
        });

        it('goes on from the commitment when the same rotation is sent again, which finishes what a cut-short one left', async () => {
            const dropbox = new FakeDropbox();
            const { phone, laptop } = await phoneAndLaptop(dropbox);
            const next = rotation(1);
            const phoneId = (await phone.deviceId())!;
            await transport(dropbox).rotateCircle(next, phoneId);
            // As if the first call stopped after the commitment: another device's file and a join are still there.
            dropbox.write(`${FOLDER}/circle/devices/${await laptop.deviceId()}.json`, new TextEncoder().encode(JSON.stringify({ wrappedAek: { wrappedKey: 'AA==', salt: 'AA==' } })));
            dropbox.write(`${FOLDER}/circle/joins/${'0'.repeat(32)}.json`, new TextEncoder().encode('{}'));

            await transport(dropbox).rotateCircle(next, phoneId);

            expect(dropbox.files(`${FOLDER}/circle`)).toEqual([
                `${FOLDER}/circle/commitment.1.json`,
                `${FOLDER}/circle/commitment.json`,
                historyFile(next),
                `${FOLDER}/circle/devices/${phoneId}.json`,
            ].sort());
            expect(commitmentFile(dropbox)).toEqual({ aekCommitment: next.aekCommitment, generation: 1 });
        });

        it('refuses another rotation for the generation that took', async () => {
            const dropbox = new FakeDropbox();
            const { phone } = await phoneAndLaptop(dropbox);
            const phoneId = (await phone.deviceId())!;
            const first = rotation(1);
            await transport(dropbox).rotateCircle(first, phoneId);

            expect(await statusOf(transport(dropbox).rotateCircle(rotation(1), phoneId))).toEqual({ status: 409, code: 'stale_rotation' });

            expect(commitmentFile(dropbox).aekCommitment).toBe(first.aekCommitment);
            expect(dropbox.files(`${FOLDER}/circle/history`)).toEqual([historyFile(first)]);
        });

        it('keeps one history file: a rotation that took deletes the earlier ones', async () => {
            const dropbox = new FakeDropbox();
            const { phone } = await phoneAndLaptop(dropbox);
            const phoneId = (await phone.deviceId())!;
            await transport(dropbox).rotateCircle(rotation(1), phoneId);
            const second = rotation(2);

            await transport(dropbox).rotateCircle(second, phoneId);

            expect(dropbox.files(`${FOLDER}/circle/history`)).toEqual([historyFile(second)]);
            expect(await transport(dropbox).getHistory(phoneId)).toEqual({ generation: 2, sealedHistory: second.sealedHistory });
        });

        it('gives no history while the commitment names a generation whose history file isn\'t there', async () => {
            const dropbox = new FakeDropbox();
            const { phone } = await phoneAndLaptop(dropbox);
            const next = rotation(1);
            await transport(dropbox).rotateCircle(next, (await phone.deviceId())!);

            dropbox.remove(historyFile(next));

            expect(await transport(dropbox).getHistory((await phone.deviceId())!)).toEqual({ generation: 1, sealedHistory: undefined });
        });

        it('gives no history from a file written for another generation', async () => {
            const dropbox = new FakeDropbox();
            const { phone } = await phoneAndLaptop(dropbox);
            const next = rotation(1);
            await transport(dropbox).rotateCircle(next, (await phone.deviceId())!);

            dropbox.write(historyFile(next), new TextEncoder().encode(JSON.stringify({ generation: 5, sealedHistory: next.sealedHistory })));

            expect(await transport(dropbox).getHistory((await phone.deviceId())!)).toEqual({ generation: 1, sealedHistory: undefined });
        });

        it('rotates through a client: the others join again by the ceremony, and the newest words recover everything', async () => {
            const dropbox = new FakeDropbox();
            const { phone, laptop } = await phoneAndLaptop(dropbox);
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
            const recovered = device(dropbox);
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
            const dropbox = new FakeDropbox();
            const { phone, laptop } = await phoneAndLaptop(dropbox);
            await (await phone.startRotation(PASSPHRASE)).confirm();
            const joining = device(dropbox);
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
            const dropbox = new FakeDropbox();
            const phone = device(dropbox);
            const { mnemonic } = await phone.setup(PASSPHRASE, { name: 'phone' });
            const pending = await phone.startRotation(PASSPHRASE);
            await pending.confirm();

            await expect(device(dropbox).recover(mnemonic, 'a new passphrase')).rejects.toBeInstanceOf(CommitmentMismatchError);

            const path = dropbox.files(`${FOLDER}/circle/history`)[0]!;
            const file = JSON.parse(text(dropbox.read(path))) as { generation: number; sealedHistory: { ciphertext: string; iv: string } };
            dropbox.write(path, new TextEncoder().encode(JSON.stringify({ ...file, sealedHistory: { ...file.sealedHistory, iv: toBase64(new Uint8Array(12)) } })));
            await expect(device(dropbox).recover(pending.mnemonic, 'a new passphrase')).rejects.toBeInstanceOf(KeyHistoryError);
        });
    });
});
