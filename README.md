# Conseal for JavaScript

The browser side of [Conseal](https://github.com/consealdev/conseal), end-to-end encryption for web apps. It seals data on
the user's device before it leaves it, shares the user's key between their devices only when they approve a new device on
one that already holds it, and shares a key between users in channels. It syncs the user's records between their devices,
and has the circle's screens as Lit components. The server stores and orders ciphertext it can't open.

The server is [Conseal for ASP.NET Core](https://github.com/consealdev/conseal-dotnet), or any backend built to the same
[contract](https://github.com/consealdev/conseal/tree/main/spec). With no server, the records and the circle are files
on the user's own Dropbox or personal OneDrive, or in a folder on their computer. The files hold what a server would:
ciphertext and wrapped keys.

## Installation

```bash
npm install @consealdev/conseal
```

The package has six entry points:

| Import | Holds |
|---|---|
| `@consealdev/conseal` | The crypto core: sealing, passphrase key wrapping, ECDH and ECDSA, the recovery phrase, the circle and channels that share keys, and pairing a device outside the circle for one sealed session |
| `@consealdev/conseal/sync` | `CircleClient`, which joins a device to the user's circle, and `SyncEngine`, which syncs their records between devices, with the transports and stores they use |
| `@consealdev/conseal/cloud/dropbox` | The sync and circle transports on the user's own Dropbox, with no server, and the Dropbox sign-in |
| `@consealdev/conseal/cloud/onedrive` | The sync and circle transports on the user's own personal OneDrive, with no server, and the Microsoft sign-in |
| `@consealdev/conseal/cloud/folder` | The sync and circle transports on a folder of the user's computer, with no server, in Chrome and Edge on desktop |
| `@consealdev/conseal/ui` | The circle's screens, as Lit components. Needs `lit` |

It is ESM only. It runs in browsers and in Node.js 20 or newer, anything with `crypto.subtle`. Key storage needs IndexedDB.

## Sealing data

```ts
import { generateAesKey, seal, unseal } from '@consealdev/conseal';

const key = await generateAesKey();
const { ciphertext, iv } = await seal(key, plaintext);

const opened = await unseal(key, ciphertext, iv);   // throws on a wrong key or altered data
```

The core makes no network calls: the app owns the transport and the storage of every payload.

## Syncing a user's devices

The first device creates the circle, and every record the app saves is sealed before it leaves the device:

```ts
import {
    CircleClient, FetchCircleTransport, FetchSyncTransport, MemoryRecordStore,
    SyncEngine, defineCollections, newRecordId,
} from '@consealdev/conseal/sync';

type Notes = { notes: { title: string } };

const circle = new CircleClient({ transport: new FetchCircleTransport({ baseUrl: '/api/circle' }) });
const { mnemonic } = await circle.setup(passphrase);   // show the mnemonic once, and never store it

const sync = new SyncEngine<Notes>({
    collections: defineCollections<Notes>({ notes: { id: '7f3a9c21', schemaVersion: 1 } }),
    transport: new FetchSyncTransport({ baseUrl: '/api/sync', circle }),   // names this device on every request
    store: new MemoryRecordStore(),   // the app's own RecordStore in production
    keyring: circle,
});

await sync.save('notes', newRecordId(), { title: 'groceries' });
await sync.sync();
```

A new device asks to join, and a device that is already in the circle approves it. Each shows a verification code, and the
user approves only when the two match:

```ts
const session = await newDevice.startJoin({ name: 'Laptop' });   // show session.verificationCode

const [join] = await trustedDevice.pendingJoins();               // show join.verificationCode
await trustedDevice.approveJoin(join, passphrase, true);         // only once the user confirms the codes match

await session.check();                                           // poll until the state is 'authorized'
await session.finish(passphrase);                                // the new device is in the circle and unlocked
```

A device that is lost or stolen is revoked by replacing the circle's key. The user gets 24 new words, writes them down,
and confirms; every other device is revoked, and joins again with the steps above:

```ts
const rotation = await trustedDevice.startRotation(passphrase);  // nothing is sent yet; show rotation.mnemonic once
await rotation.confirm();                                        // once the user confirms the words are written down
```

Records written before the rotation stay under the old key and still open: the devices keep the old keys, sealed under
the new one, and a record moves to the new key the next time it is written. A device that holds only an old key opens
nothing written after the rotation. The new words recover everything; the old words are refused.

## Syncing through the user's Dropbox

The browser signs in to the user's Dropbox, with no app secret, and keeps the tokens on the device. The transports read and
write the sealed records and the circle's files in the app's folder there:

```ts
import {
    DropboxCircleTransport, DropboxSyncTransport, dropboxTokenSource, finishDropboxSignIn, startDropboxSignIn,
} from '@consealdev/conseal/cloud/dropbox';

const app = { appKey: 'your-app-key', redirectUri: 'https://app.example/dropbox' };

location.assign(await startDropboxSignIn(app));                    // "Connect Dropbox"
await saveTokens(await finishDropboxSignIn(app, location.href));   // on the page Dropbox sends the user back to

const accessToken = dropboxTokenSource({ appKey: app.appKey, load: loadTokens, save: saveTokens });
const circle = new CircleClient({ transport: new DropboxCircleTransport({ accessToken, folder: '' }) });
const sync = new SyncEngine<Notes>({
    collections,
    transport: new DropboxSyncTransport({ accessToken, folder: '', collections }),
    store,
    keyring: circle,
});
```

## Syncing through the user's OneDrive

The browser signs in to the user's personal Microsoft account, with no app secret, and keeps the tokens on the device.
The app asks for access to its own folder only. The transports read and write the sealed records and the circle's files
there:

```ts
import {
    OneDriveCircleTransport, OneDriveSyncTransport, onedriveTokenSource, finishOneDriveSignIn, startOneDriveSignIn,
} from '@consealdev/conseal/cloud/onedrive';

const app = { clientId: 'your-application-id', redirectUri: 'https://app.example/onedrive' };

location.assign(await startOneDriveSignIn(app));                    // "Connect OneDrive"
await saveTokens(await finishOneDriveSignIn(app, location.href));  // on the page Microsoft sends the user back to

const accessToken = onedriveTokenSource({ clientId: app.clientId, load: loadTokens, save: saveTokens });
const circle = new CircleClient({ transport: new OneDriveCircleTransport({ accessToken, folder: '' }) });
const sync = new SyncEngine<Notes>({
    collections,
    transport: new OneDriveSyncTransport({ accessToken, folder: '', collections }),
    store,
    keyring: circle,
});
```

Microsoft ends a browser app's sign-in 24 hours after it starts. `onedriveTokenSource` then throws a `401`, and the app
signs in again with `startOneDriveSignIn(app, { loginHint: tokens.loginHint })`, which asks the user to confirm, not
to pick an account.

## Keeping data in a folder

In Chrome and Edge on a desktop computer, the user can choose a folder that holds the sealed records and the circle's
files, with no account at a provider. Every storage keeps the same files in the same folders, so data copied into the
folder from a Dropbox or a OneDrive opens as it is, with the same recovery phrase.

```ts
import { FolderCircleTransport, FolderSyncTransport } from '@consealdev/conseal/cloud/folder';

const directory = await showDirectoryPicker({ mode: 'readwrite' });  // on a click
const circle = new CircleClient({ transport: new FolderCircleTransport({ directory }) });
const sync = new SyncEngine<Notes>({
    collections,
    transport: new FolderSyncTransport({ directory, collections }),
    store,
    keyring: circle,
});
```

A folder is for one browser on one computer. Don't use it from another browser or browser profile, or keep it in a
folder that a sync client copies: writes made at once may be lost. There is no join, so a browser that didn't set the
folder up recovers with the recovery phrase: `<conseal-unlock no-join>` opens on it. Keep the handle, in IndexedDB, to
use the folder again: the browser may ask the user for access again, with `requestPermission` on a click.

## The circle's screens

```ts
import '@consealdev/conseal/ui';   // registers the elements

html`
    <conseal-setup
        app-name="My app"
        .circle=${circle}
        @setup-done=${(event: CustomEvent) => showPhrase(event.detail.mnemonic)}
    ></conseal-setup>
`;
```

`<conseal-setup>`, `<conseal-phrase>`, `<conseal-unlock>`, `<conseal-join>`, `<conseal-approve-join>` and
`<conseal-devices>` call only `CircleClient`, and fire a DOM event when a step is done: `setup-done`, `phrase-confirmed`,
`unlock-done`, `join-done`, `approve-done` or `device-revoked`. The app decides which screen comes next.

## Docs

[conseal.dev/docs](https://conseal.dev/docs/) has every call of the crypto core with its signature, the sync pages, each
element, and the [threat model](https://conseal.dev/docs/security/threat-model/), which says what Conseal protects, against
whom, and what it relies on.

---

Licensed under the GNU Affero General Public License, version 3 or any later version, or the Conseal Commercial License. See
[LICENSE](https://github.com/consealdev/conseal-js/blob/main/LICENSE) and
[COMMERCIAL-LICENSE.md](https://github.com/consealdev/conseal-js/blob/main/COMMERCIAL-LICENSE.md) for full terms.
