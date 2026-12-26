// npm test            the whole suite in Node, on fake-indexeddb
// npm test -- index   only the tests whose name contains "index"
import 'fake-indexeddb/auto';
import { readFile } from 'node:fs/promises';
import { runSuite } from './suite.js';

const store = new Map();
globalThis.localStorage = {
    get length() { return store.size; }, key: i => [...store.keys()][i] ?? null,
    getItem: k => store.get(k) ?? null, setItem: (k, v) => { store.set(k, String(v)); }, removeItem: k => { store.delete(k); }, clear: () => store.clear()
};
const library = await import(process.env.LACERTA || '../index.js');
const results = await runSuite(library, {
    only: process.argv[2],
    fixture: async name => { try { return JSON.parse(await readFile(new URL(`./fixtures/${name}`, import.meta.url))); } catch (e) { return null; } },
    report: r => console.log(`${r.ok ? (r.note ? '-' : '✓') : '✗'} ${r.name} (${r.ms} ms)${r.note ? ` — ${r.note}` : ''}${r.error ? `\n    ${r.error.replace(/\n/g, '\n    ')}` : ''}`)
});
const failed = results.filter(r => !r.ok).length;
console.log(`\n${results.length - failed} passed, ${failed} failed`);
process.exit(failed || !results.length ? 1 : 0);
