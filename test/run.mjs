// npm test            the whole suite in Node, on fake-indexeddb
// npm test -- index   only the tests whose name contains "index"
// npm test -- --packed [index]   the same with all collections packed
import 'fake-indexeddb/auto';
import { readFile } from 'node:fs/promises';
import { runSuite } from './suite.js';

const store = new Map();
globalThis.localStorage = {
    get length() { return store.size; }, key: i => [...store.keys()][i] ?? null,
    getItem: k => store.get(k) ?? null, setItem: (k, v) => { store.set(k, String(v)); }, removeItem: k => { store.delete(k); }, clear: () => store.clear()
};
/** As much of the Origin Private File System as attachments need. */
class Directory {
    constructor() { this.entries = new Map(); }
    async open(name, create, make) {
        if (this.gone) throw new DOMException('The directory was removed', 'NotFoundError');
        if (!this.entries.has(name)) { if (!create) throw new DOMException(`${name} does not exist`, 'NotFoundError'); this.entries.set(name, make()); }
        return this.entries.get(name);
    }
    getDirectoryHandle(name, { create } = {}) { return this.open(name, create, () => new Directory()); }
    getFileHandle(name, { create } = {}) { return this.open(name, create, () => new FileHandle()); }
    async removeEntry(name, { recursive } = {}) {
        const entry = this.entries.get(name);
        if (!entry) throw new DOMException(`${name} does not exist`, 'NotFoundError');
        if (entry.entries && entry.entries.size > 0 && !recursive) throw new DOMException(`${name} is not empty`, 'InvalidModificationError');
        entry.gone = true;
        this.entries.delete(name);
    }
    async *keys() { yield* this.entries.keys(); }
}
class FileHandle {
    blob = new Blob([]);
    async getFile() { return this.blob; }
    async createWritable() { let blob = this.blob; return { write: async b => { blob = b; }, close: async () => { this.blob = blob; } }; }
}
const root = new Directory();
Object.defineProperty(globalThis.navigator, 'storage', { value: { getDirectory: async () => root }, configurable: true });

const library = await import(process.env.LACERTA || '../index.js');
const words = process.argv.slice(2).filter(word => word !== '--packed');
const results = await runSuite(library, {
    only: words[0],
    packed: process.argv.includes('--packed'),
    fixture: async name => { try { return JSON.parse(await readFile(new URL(`./fixtures/${name}`, import.meta.url))); } catch (e) { return null; } },
    report: r => console.log(`${r.ok ? (r.note ? '-' : '✓') : '✗'} ${r.name} (${r.ms} ms)${r.note ? ` — ${r.note}` : ''}${r.error ? `\n    ${r.error.replace(/\n/g, '\n    ')}` : ''}`)
});
const failed = results.filter(r => !r.ok).length;
console.log(`\n${results.length - failed} passed, ${failed} failed`);
process.exit(failed || !results.length ? 1 : 0);
