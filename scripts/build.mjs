// npm run build        writes dist/browser.min.js (defines window.LACERTA) and dist/index.min.js (an ES module)
import { build } from 'esbuild';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const { version, license } = JSON.parse(await readFile(new URL('../package.json', import.meta.url)));
const shared = {
    absWorkingDir: root,
    bundle: true,
    minify: true,
    target: 'chrome100',
    legalComments: 'none',
    banner: { js: `/* LacertaDB ${version} | ${license} | https://github.com/pixagram-blockchain/LacertaDB */` }
};
await Promise.all([
    build({ ...shared, entryPoints: ['browser.js'], format: 'iife', outfile: 'dist/browser.min.js' }),
    build({ ...shared, entryPoints: ['index.js'], format: 'esm', outfile: 'dist/index.min.js' })
]);
