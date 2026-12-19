import { playwright } from '@vitest/browser-playwright';
import { configDefaults, defineConfig } from 'vitest/config';

export default defineConfig({
    test: {
        hookTimeout: 60_000,
        testTimeout: 60_000,
        projects: [
            {
                extends: true,
                test: {
                    name: 'node',
                    environment: 'node',
                    include: ['test/core/**/*.test.ts', 'test/sync/**/*.test.ts', 'test/cloud/**/*.test.ts'],
                    exclude: [...configDefaults.exclude, 'test/cloud/folder/**'],
                    setupFiles: ['./test/support/setup.ts'],
                },
            },
            // Core and the components in each browser engine: WebCrypto differs between them.
            {
                extends: true,
                test: {
                    name: 'browser',
                    include: ['test/core/**/*.test.ts', 'test/ui/**/*.test.ts'],
                    browser: {
                        enabled: true,
                        provider: playwright(),
                        headless: true,
                        screenshotFailures: false,
                        instances: [
                            { browser: 'chromium' },
                            { browser: 'firefox' },
                            { browser: 'webkit' },
                        ],
                    },
                },
            },
            // The folder transports, on the browser's private file system: only Chromium has the access they're for.
            {
                extends: true,
                test: {
                    name: 'folder',
                    include: ['test/cloud/folder/**/*.test.ts'],
                    browser: {
                        enabled: true,
                        provider: playwright(),
                        headless: true,
                        screenshotFailures: false,
                        instances: [{ browser: 'chromium' }],
                    },
                },
            },
        ],
    },
});
