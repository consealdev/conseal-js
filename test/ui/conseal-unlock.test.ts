import { generateMnemonic } from '../../src/core/index.js';
import { describe, expect, it } from 'vitest';
import { fixture, html, oneEvent, waitUntil } from '../support/dom.js';
import { CircleClient } from '../../src/sync/circle-client.js';
import { MemoryCircleStore } from '../../src/sync/circle-store.js';
import { DeviceNotRegisteredError } from '../../src/sync/errors.js';
import { FakeCircleServer } from '../support/fake-circle-server.js';
import { press, textOf, type } from '../support/shadow.js';
import type { ConsealUnlock, UnlockDoneDetail } from '../../src/ui/conseal-unlock.js';
import '../../src/ui/conseal-unlock.js';

const PASSPHRASE = 'Correct horse 42 battery';
const NEW_PASSPHRASE = 'Another horse 7 staple';

function device(server: FakeCircleServer): CircleClient
{
    return new CircleClient({ transport: server.transport(), store: new MemoryCircleStore() });
}

/** The unlock screen for a device, once it has asked the server where the device stands. */
async function unlock(circle: CircleClient, recovery = false): Promise<ConsealUnlock>
{
    const element = await fixture<ConsealUnlock>(html`<conseal-unlock app-name="Pinner" ?recovery=${recovery} .circle=${circle}></conseal-unlock>`);
    await waitUntil(() => !textOf(element).includes('Checking this device'), 'The unlock screen kept checking the device.');
    return element;
}

async function recover(element: ConsealUnlock, mnemonic: string): Promise<void>
{
    await type(element, '#mnemonic', mnemonic);
    await type(element, '#new-passphrase', NEW_PASSPHRASE);
    await type(element, '#confirm-passphrase', NEW_PASSPHRASE);
    await press(element, 'Recover');
}

describe('<conseal-unlock>', () => {
    it('unlocks a locked device with its passphrase', async () => {
        const laptop = device(new FakeCircleServer());
        await laptop.setup(PASSPHRASE);
        await laptop.lock();
        const element = await unlock(laptop);

        await type(element, '#passphrase', PASSPHRASE);
        const done = oneEvent(element, 'unlock-done');
        await press(element, 'Unlock');

        expect(((await done) as CustomEvent<UnlockDoneDetail>).detail).to.deep.equal({ recovered: false });
        expect(await laptop.status()).to.equal('unlocked');
    });

    it('says so when the passphrase is wrong, and stays locked', async () => {
        const laptop = device(new FakeCircleServer());
        await laptop.setup(PASSPHRASE);
        await laptop.lock();
        const element = await unlock(laptop);

        await type(element, '#passphrase', 'Not the passphrase 1');
        await press(element, 'Unlock');
        await waitUntil(() => textOf(element).includes('Wrong passphrase'), 'No wrong-passphrase message.');

        expect(await laptop.status()).to.equal('locked');
    });

    it('offers a device with no keys the two ways in, and asks the app to show the join', async () => {
        const server = new FakeCircleServer();
        await device(server).setup(PASSPHRASE);
        const element = await unlock(device(server));

        expect(textOf(element)).to.include('This device isn\'t in your circle');
        const needsJoin = oneEvent(element, 'needs-join');
        await press(element, 'Add this device from another one');
        await needsJoin;
    });

    it('offers a revoked device the two ways in, though it still holds its keys', async () => {
        const server = new FakeCircleServer();
        const laptop = device(server);
        const { mnemonic } = await laptop.setup(PASSPHRASE);
        const tablet = device(server);
        await tablet.recover(mnemonic, PASSPHRASE);
        await laptop.revokeDevice(await tablet.deviceId() ?? '');
        await tablet.lock();

        expect(textOf(await unlock(tablet))).to.include('This device isn\'t in your circle');
    });

    it('recovers from the recovery phrase, and removes the other devices', async () => {
        const server = new FakeCircleServer();
        const laptop = device(server);
        const { mnemonic, deviceId: laptopId } = await laptop.setup(PASSPHRASE);
        const tablet = device(server);
        const element = await unlock(tablet);

        await press(element, 'I\'ve lost all my devices: use my recovery phrase');
        expect(textOf(element)).to.include('Recovering removes your other devices');
        const done = oneEvent(element, 'unlock-done');
        await recover(element, mnemonic);
        const { detail } = (await done) as CustomEvent<UnlockDoneDetail>;

        expect(detail).to.deep.include({ recovered: true, aekCommitment: server.commitment });
        expect(await tablet.status()).to.equal('unlocked');
        expect(server.devices.get(laptopId)?.revoked).to.equal(true);
    });

    it('refuses the recovery phrase of another circle', async () => {
        const server = new FakeCircleServer();
        await device(server).setup(PASSPHRASE);
        const element = await unlock(device(server));
        await press(element, 'I\'ve lost all my devices: use my recovery phrase');

        await recover(element, generateMnemonic());
        await waitUntil(() => textOf(element).includes('doesn\'t belong to your account'), 'No commitment mismatch message.');
    });

    it('opens on the recovery form when the app asks, and recovers from there', async () => {
        const server = new FakeCircleServer();
        const laptop = device(server);
        const { mnemonic } = await laptop.setup(PASSPHRASE);
        await laptop.lock();
        const element = await unlock(laptop, true);

        expect(textOf(element)).to.include('Recover your account');
        const done = oneEvent(element, 'unlock-done');
        await recover(element, mnemonic);

        expect(((await done) as CustomEvent<UnlockDoneDetail>).detail).to.deep.include({ recovered: true });
        expect(await laptop.status()).to.equal('unlocked');
    });

    it('asks the app for its passphrase screen when the user goes back from the recovery form it opened on', async () => {
        const laptop = device(new FakeCircleServer());
        await laptop.setup(PASSPHRASE);
        await laptop.lock();
        const element = await unlock(laptop, true);

        const needsPassphrase = oneEvent(element, 'needs-passphrase');
        await press(element, 'Back to the passphrase');
        await needsPassphrase;
        expect(textOf(element)).to.include('Recover your account');
    });

    it('still offers a device with no keys the two ways in when the app asks for the recovery form', async () => {
        const server = new FakeCircleServer();
        await device(server).setup(PASSPHRASE);

        expect(textOf(await unlock(device(server), true))).to.include('This device isn\'t in your circle');
    });

    it('opens a device with no keys on the recovery form, with no join, when the circle has none', async () => {
        const server = new FakeCircleServer();
        const { mnemonic } = await device(server).setup(PASSPHRASE);
        const circle = device(server);
        const element = await fixture<ConsealUnlock>(html`<conseal-unlock app-name="Pinner" no-join .circle=${circle}></conseal-unlock>`);
        await waitUntil(() => textOf(element).includes('Recover your account'), 'The recovery form didn\'t open.');

        expect(textOf(element)).not.to.include('Add this device from another one');
        expect(textOf(element)).not.to.include('other devices');
        expect(textOf(element)).not.to.include('Back');
        const done = oneEvent(element, 'unlock-done');
        await recover(element, mnemonic);
        await done;
        expect(await circle.status()).to.equal('unlocked');
    });

    it('turns to the recovery form, with no join, when the device is found to be out of the circle on unlock', async () => {
        const circle = device(new FakeCircleServer());
        await circle.setup(PASSPHRASE);
        await circle.lock();
        circle.unlock = () => Promise.reject(new DeviceNotRegisteredError('This device isn\'t in the circle.'));
        const element = await fixture<ConsealUnlock>(html`<conseal-unlock app-name="Pinner" no-join .circle=${circle}></conseal-unlock>`);
        await waitUntil(() => element.shadowRoot!.querySelector('#passphrase') !== null, 'No passphrase screen.');

        await type(element, '#passphrase', PASSPHRASE);
        await press(element, 'Unlock');
        await waitUntil(() => textOf(element).includes('Recover your account'), 'The recovery form didn\'t open.');

        expect(textOf(element)).not.to.include('Add this device from another one');
        expect(textOf(element)).not.to.include('Back');
    });

    it('offers the passphrase of a device in the circle when the circle can\'t be read, as with a folder that is gone', async () => {
        const server = new FakeCircleServer();
        const transport = server.transport();
        const circle = new CircleClient({ transport, store: new MemoryCircleStore() });
        await circle.setup(PASSPHRASE);
        await circle.lock();
        transport.getWrappedAek = () => Promise.reject(new DOMException('The folder is gone.', 'NotFoundError'));

        const element = await unlock(circle);

        expect(element.shadowRoot!.querySelector('#passphrase')).to.exist;
    });

    it('says the recovery failed, not that the phrase is wrong, when the circle can\'t be read', async () => {
        const server = new FakeCircleServer();
        const { mnemonic } = await device(server).setup(PASSPHRASE);
        const transport = server.transport();
        const element = await unlock(new CircleClient({ transport, store: new MemoryCircleStore() }));
        transport.getCommitment = () => Promise.reject(new DOMException('No access to the folder.', 'NotAllowedError'));

        await press(element, 'I\'ve lost all my devices: use my recovery phrase');
        await recover(element, mnemonic);

        await waitUntil(() => textOf(element).includes('Recovery failed'), 'No failure message.');
        expect(textOf(element)).not.to.include('valid recovery phrase');
    });

    it('goes back to the two ways in from a recovery form reached through them', async () => {
        const server = new FakeCircleServer();
        await device(server).setup(PASSPHRASE);

        for (const recovery of [false, true])
        {
            const element = await unlock(device(server), recovery);
            await press(element, 'I\'ve lost all my devices: use my recovery phrase');
            await press(element, 'Back');
            await waitUntil(() => textOf(element).includes('This device isn\'t in your circle'), 'Back didn\'t show the two ways in again.');
        }
    });

    it('refuses words that aren\'t a recovery phrase', async () => {
        const server = new FakeCircleServer();
        await device(server).setup(PASSPHRASE);
        const element = await unlock(device(server));
        await press(element, 'I\'ve lost all my devices: use my recovery phrase');

        await recover(element, 'these are not the words of any phrase at all');
        await waitUntil(() => textOf(element).includes('That isn\'t a valid recovery phrase'), 'No invalid phrase message.');
    });
});
