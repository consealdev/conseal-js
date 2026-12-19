// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { FileCircleTransport } from '../../sync/file-circle-transport.js';
import { checkedFolder, DropboxClient } from './dropbox-client.js';
import { DropboxStore } from './dropbox-store.js';
import type { DropboxTransportOptions } from './dropbox-sync-transport.js';

/**
 * A `CircleTransport` on the user's own Dropbox, with no server: the circle is files in `circle/` in the app's folder,
 * which the devices read and write with the user's own access token.
 *
 * The files and the circle's rules are `FileCircleTransport`'s, the same on every storage. Nothing refuses a revoked
 * device: it keeps the access its sign-ins on Dropbox give it, and the AEK it holds, until the user cuts every one of
 * them in Dropbox: Dropbox's own apps on the device, its dropbox.com sessions, and the app's tokens.
 *
 * A `401` means the user has to sign in to Dropbox again. A call Dropbox doesn't answer in time throws a `DOMException`
 * named `TimeoutError`: a minute, plus a second for each 10 kB it moves.
 */
export class DropboxCircleTransport extends FileCircleTransport
{
    /** @throws TypeError when the folder isn't one Dropbox takes. */
    constructor(options: DropboxTransportOptions)
    {
        super(new DropboxStore(new DropboxClient(options.accessToken, options.fetch), checkedFolder(options.folder)));
    }
}
