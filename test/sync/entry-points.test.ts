import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const SRC = fileURLToPath(new URL('../../src/', import.meta.url));

/** The package's own source files in a folder of `src/`. */
function sources(folder: string): string[]
{
    return readdirSync(join(SRC, folder), { recursive: true, encoding: 'utf8' })
        .filter(file => file.endsWith('.ts'))
        .map(file => join(SRC, folder, file));
}

/** Every module a file imports, by the specifier it names. */
function importsOf(file: string): string[]
{
    const text = readFileSync(file, 'utf8');
    return [...text.matchAll(/^\s*(?:import|export)\b[^'"]*?from\s+'([^']+)'|^\s*import\s+'([^']+)'/gm)]
        .map(match => match[1] ?? match[2] ?? '');
}

/** The imports of `files` that match none of `allowed`, as `file: specifier`. */
function outside(files: string[], allowed: RegExp[]): string[]
{
    return files.flatMap(file => importsOf(file)
        .filter(specifier => !allowed.some(pattern => pattern.test(specifier)))
        .map(specifier => `${relative(SRC, file)}: ${specifier}`));
}

describe('the root entry point', () => {
    it('loads in Node, with no DOM', async () => {
        expect(typeof document).toBe('undefined');

        const root = await import('../../src/core/index.js');

        expect(root.seal).toBeTypeOf('function');
        expect(root.initCircle).toBeTypeOf('function');
    });

    it('imports only its own modules and @scure/bip39', () => {
        const core = sources('core');

        expect(core.length).toBeGreaterThan(10);
        expect(outside(core, [/^\.\/[a-z0-9-]+\.js$/, /^@scure\/bip39(\/.*)?$/])).toEqual([]);
    });
});

describe('the sync entry point', () => {
    it('loads in Node, with no DOM', async () => {
        expect(typeof document).toBe('undefined');

        const sync = await import('../../src/sync/index.js');

        expect(sync.CircleClient).toBeTypeOf('function');
        expect(sync.SyncEngine).toBeTypeOf('function');
    });

    it('imports nothing from lit or the components', () => {
        const engine = sources('sync');

        const leaks = engine.flatMap(file => importsOf(file)
            .filter(specifier => specifier === 'lit' || specifier.startsWith('lit/') || specifier.includes('/ui/'))
            .map(specifier => `${relative(SRC, file)}: ${specifier}`));

        expect(engine.length).toBeGreaterThan(10);
        expect(leaks).toEqual([]);
    });

    it('imports nothing from the cloud providers, so an app that imports only /sync loads none of their code', () => {
        const engine = sources('sync');

        const leaks = engine.flatMap(file => importsOf(file)
            .filter(specifier => specifier.includes('/cloud/'))
            .map(specifier => `${relative(SRC, file)}: ${specifier}`));

        expect(leaks).toEqual([]);
    });
});

describe('the Dropbox entry point', () => {
    it('loads in Node, with no DOM', async () => {
        expect(typeof document).toBe('undefined');

        const dropbox = await import('../../src/cloud/dropbox/index.js');

        expect(dropbox.DropboxSyncTransport).toBeTypeOf('function');
        expect(dropbox.DropboxCircleTransport).toBeTypeOf('function');
        expect(dropbox.startDropboxSignIn).toBeTypeOf('function');
    });

    it('imports only its own modules, the core and the sync modules', () => {
        const cloud = sources('cloud/dropbox');
        const allowed = [/^\.\/[a-z-]+\.js$/, /^\.\.\/\.\.\/core\/index\.js$/, /^\.\.\/\.\.\/sync\/[a-z-]+\.js$/];

        expect(cloud.length).toBeGreaterThanOrEqual(4);
        expect(outside(cloud, allowed)).toEqual([]);
    });
});

describe('the OneDrive entry point', () => {
    it('loads in Node, with no DOM', async () => {
        expect(typeof document).toBe('undefined');

        const onedrive = await import('../../src/cloud/onedrive/index.js');

        expect(onedrive.OneDriveSyncTransport).toBeTypeOf('function');
        expect(onedrive.OneDriveCircleTransport).toBeTypeOf('function');
        expect(onedrive.startOneDriveSignIn).toBeTypeOf('function');
        expect(onedrive.finishOneDriveSignIn).toBeTypeOf('function');
        expect(onedrive.onedriveTokenSource).toBeTypeOf('function');
    });

    it('imports only its own modules, the core and the sync modules, none of the Dropbox entry point\'s', () => {
        const cloud = sources('cloud/onedrive');
        const allowed = [/^\.\/[a-z-]+\.js$/, /^\.\.\/\.\.\/core\/index\.js$/, /^\.\.\/\.\.\/sync\/[a-z-]+\.js$/];

        expect(cloud.length).toBeGreaterThanOrEqual(5);
        expect(outside(cloud, allowed)).toEqual([]);
    });

    it('is imported by nothing but itself, so an app that uses another storage loads none of its code', () => {
        const others = [...sources('core'), ...sources('sync'), ...sources('ui'), ...sources('cloud/dropbox')];

        const leaks = others.flatMap(file => importsOf(file)
            .filter(specifier => specifier.includes('onedrive'))
            .map(specifier => `${relative(SRC, file)}: ${specifier}`));

        expect(leaks).toEqual([]);
    });
});

describe('the folder entry point', () => {
    it('loads in Node, with no DOM', async () => {
        expect(typeof document).toBe('undefined');

        const folder = await import('../../src/cloud/folder/index.js');

        expect(folder.FolderSyncTransport).toBeTypeOf('function');
        expect(folder.FolderCircleTransport).toBeTypeOf('function');
    });

    it('imports only its own modules, the core and the sync modules, none of another storage\'s', () => {
        const cloud = sources('cloud/folder');
        const allowed = [/^\.\/[a-z-]+\.js$/, /^\.\.\/\.\.\/core\/index\.js$/, /^\.\.\/\.\.\/sync\/[a-z-]+\.js$/];

        expect(cloud.length).toBeGreaterThanOrEqual(4);
        expect(outside(cloud, allowed)).toEqual([]);
    });

    it('is imported by nothing but itself, so an app that uses another storage loads none of its code', () => {
        const others = [...sources('core'), ...sources('sync'), ...sources('ui'), ...sources('cloud/dropbox'), ...sources('cloud/onedrive')];

        const leaks = others.flatMap(file => importsOf(file)
            .filter(specifier => specifier.includes('/folder/'))
            .map(specifier => `${relative(SRC, file)}: ${specifier}`));

        expect(leaks).toEqual([]);
    });
});

describe('the components', () => {
    const components = sources('ui');

    it('import only lit, each other, and the client\'s types and errors', () => {
        const allowed = [/^lit(\/.*)?$/, /^\.\/[a-z-]+\.js$/, /^\.\.\/sync\/(circle-client|circle-transport|errors|join-session)\.js$/];

        expect(components.length).toBeGreaterThanOrEqual(6);
        expect(outside(components, allowed)).toEqual([]);
    });

    it('do no crypto or HTTP of their own', () => {
        const calls = components.filter(file => /\bfetch\(|crypto\.subtle|XMLHttpRequest/.test(readFileSync(file, 'utf8')));

        expect(calls.map(file => relative(SRC, file))).toEqual([]);
    });
});
