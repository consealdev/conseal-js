// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Commercial

import { FileCircleTransport } from '../../sync/file-circle-transport.js';
import { checkedFolder, OneDriveClient } from './onedrive-client.js';
import { OneDriveStore } from './onedrive-store.js';
import type { OneDriveTransportOptions } from './onedrive-sync-transport.js';

/**
 * A `CircleTransport` on the user's own OneDrive, with no server: the circle is files in `circle/` in the app's folder,
 * which the devices read and write with the user's own access token.
 *
 * The files and the circle's rules are `FileCircleTransport`'s, the same on every storage. Nothing refuses a revoked
 * device: it keeps the access its sign-ins to Microsoft give it, and the AEK it holds, until the user cuts every one of
 * them.
 *
 * A `401` means the user has to sign in again. A call OneDrive doesn't answer in time throws a `DOMException` named
 * `TimeoutError`: a minute, plus a second for each 10 kB it moves.
 */
export class OneDriveCircleTransport extends FileCircleTransport
{
    /** @throws TypeError when the folder isn't one OneDrive takes. */
    constructor(options: OneDriveTransportOptions)
    {
        super(new OneDriveStore(new OneDriveClient(options.accessToken, options.fetch), checkedFolder(options.folder)));
    }
}
