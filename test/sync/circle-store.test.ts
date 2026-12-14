import 'fake-indexeddb/auto';
import { describe, expect, it } from 'vitest';
import { IndexedDbCircleStore } from '../../src/sync/circle-store.js';

describe('IndexedDbCircleStore', () => {
    it('keeps, returns and deletes entries', async () => {
        const store = new IndexedDbCircleStore('circle-store-test');
        const secretKey = crypto.getRandomValues(new Uint8Array(16));

        await store.put('deviceId', 'device-1');
        await store.put('secretKey', secretKey);
        await store.put('wrappedAek', { wrappedKey: 'AAAA', salt: 'BBBB' });

        expect(await store.get('deviceId')).toBe('device-1');
        expect(await store.get('secretKey')).toEqual(secretKey);
        expect(await store.get('wrappedAek')).toEqual({ wrappedKey: 'AAAA', salt: 'BBBB' });

        await store.delete('deviceId');
        expect(await store.get('deviceId')).toBeUndefined();
    });

    it('lets another page delete its database while it is open, and opens it again on its next call', async () => {
        const store = new IndexedDbCircleStore('circle-store-deleted');
        await store.put('deviceId', 'device-3');

        await deleteDatabase('circle-store-deleted');

        expect(await store.get('deviceId')).toBeUndefined();
        await store.put('deviceId', 'device-4');
        expect(await store.get('deviceId')).toBe('device-4');
    });

    it('reads what another instance wrote to the same database', async () => {
        await new IndexedDbCircleStore('circle-store-shared').put('deviceId', 'device-2');

        expect(await new IndexedDbCircleStore('circle-store-shared').get('deviceId')).toBe('device-2');
    });
});

/** Deletes a database as another page would: it fails when an open connection blocks it, rather than wait. */
function deleteDatabase(name: string): Promise<void>
{
    return new Promise((resolve, reject) => {
        const request = indexedDB.deleteDatabase(name);
        request.onsuccess = () => resolve();
        request.onerror = () => reject(request.error);
        request.onblocked = () => reject(new Error(`An open connection blocks the deletion of ${name}.`));
    });
}
