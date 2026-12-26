// The LacertaDB test suite. Environment-neutral: test/run.mjs runs it in Node on fake-indexeddb,
// test/index.html runs it in a browser on the real thing.

export const tests = [];
const test = (name, fn) => tests.push({ name, fn });

// ---- assertions ----

export class AssertionError extends Error {}
const show = v => {
    try {
        const s = JSON.stringify(v, (k, x) => typeof x === 'bigint' ? `${x}n` : x instanceof Map ? ['Map', ...x] : x instanceof Set ? ['Set', ...x] : x);
        return s && s.length > 400 ? s.slice(0, 400) + '…' : String(s);
    } catch (e) { return String(v); }
};
function ok(cond, msg) { if (!cond) throw new AssertionError(msg || 'expected a truthy value'); }
function same(a, b) {
    if (Object.is(a, b)) return true;
    if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) return false;
    if (Object.getPrototypeOf(a) !== Object.getPrototypeOf(b)) return false;
    if (a instanceof Date) return Object.is(a.getTime(), b.getTime());
    if (a instanceof RegExp) return String(a) === String(b);
    if (a instanceof Map) return a.size === b.size && same([...a], [...b]);
    if (a instanceof Set) return a.size === b.size && same([...a], [...b]);
    if (ArrayBuffer.isView(a)) return a.byteLength === b.byteLength && [...new Uint8Array(a.buffer, a.byteOffset, a.byteLength)].every((x, i) => x === new Uint8Array(b.buffer, b.byteOffset, b.byteLength)[i]);
    const ka = Object.keys(a), kb = Object.keys(b);
    return ka.length === kb.length && ka.every(k => Object.prototype.hasOwnProperty.call(b, k) && same(a[k], b[k]));
}
function eq(actual, expected, msg) {
    if (!same(actual, expected)) throw new AssertionError(`${msg ? msg + ': ' : ''}got ${show(actual)}, expected ${show(expected)}`);
}
async function rejects(promise, code, msg) {
    let error;
    try { await (typeof promise === 'function' ? promise() : promise); } catch (e) { error = e; }
    if (!error) throw new AssertionError(`${msg || 'call'} should have failed${code ? ` with ${code}` : ''}`);
    if (code && error.code !== code) throw new AssertionError(`${msg || 'call'} failed with ${error.code || error}, expected ${code}`);
    return error;
}

// ---- helpers ----

let L, lacerta, seq = 0;
const sleep = ms => new Promise(r => setTimeout(r, ms));
function rng(seed) {
    let s = seed >>> 0;
    const next = () => { s = (s + 0x6D2B79F5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
    next.int = n => Math.floor(next() * n);
    next.pick = a => a[next.int(a.length)];
    return next;
}
const uid = p => `${p}_${++seq}`;
const byId = (a, b) => (a._id < b._id ? -1 : a._id > b._id ? 1 : 0);
const ids = docs => docs.map(d => d._id);
async function freshDb(options) { return lacerta.getDatabase(uid('db'), options); }
async function freshCollection(options) {
    const db = await freshDb({ collections: ['c'], ...options });
    return db.getCollection('c');
}
const request = r => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
const txDone = tx => new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onabort = tx.onerror = () => reject(tx.error); });

/** What a killed tab does: nothing that is pending gets written. */
function crash(instance) {
    for (const db of instance._databases.values()) {
        for (const c of db._collections.values()) {
            const im = c._indexManager;
            clearTimeout(im._persistTimer);
            im._persistTimer = 1;           // truthy: schedules nothing any more
            im._persistDirty = im._persistNow = () => Promise.resolve();
            if (c._metadata) { c._metadata._cancelTimer(); c._metadata._persistToStorage = () => Promise.resolve(); }
        }
        for (const m of [db._metadata, db._settings]) { m._cancelTimer(); m._persistToStorage = () => Promise.resolve(); }
        db._quickStore._cancelTimer();
        db._quickStore._persistDirty = () => Promise.resolve();
        db._closed = true;
        if (db._db) db._db.close();
        db._db = null;
    }
    instance._databases.clear();
}
async function quietly(fn) {
    const saved = [console.warn, console.error, console.log];
    console.warn = console.error = console.log = () => {};
    try { return await fn(); } finally { [console.warn, console.error, console.log] = saved; }
}

const WORDS = 'pixel art sketch dragon forest ocean neon castle robot flower mountain river sunset portrait city night light'.split(' ');
function randomDoc(r, i) {
    const d = {
        n: r.int(50), f: r() * 10, s: r.pick(WORDS), cat: 'c' + r.int(5),
        text: `${r.pick(WORDS)} ${r.pick(WORDS)} ${r.pick(WORDS)}`,
        tags: Array.from({ length: r.int(4) }, () => r.pick(WORDS)),
        when: new Date(1.7e12 + r.int(1000) * 1000), deep: { a: { b: r.int(10) }, on: r() > 0.5 },
        pos: { lat: r() * 2 + 46, lng: r() * 2 + 6 }, i
    };
    if (r() < 0.1) delete d.n;
    if (r() < 0.05) d.n = null;
    if (r() < 0.05) d.n = String(d.n);
    return d;
}

// ======================== data structures ========================

const KEYS = r => r.pick([
    () => r.int(40), () => r.int(40) - 20.5, () => r.pick(WORDS), () => r.pick(WORDS) + r.int(9), () => r() > 0.5,
    () => new Date(1.7e12 + r.int(20)), () => BigInt(r.int(40)), () => NaN, () => -0
])();

for (const mixed of [false, true]) test(`BTreeIndex behaves like a sorted multimap (${mixed ? 'mixed keys' : 'numbers'})`, () => {
    const { BTreeIndex, _btreeCmp: cmp } = L, r = rng(mixed ? 11 : 12);
    const tree = new BTreeIndex(), model = [];                 // [[key, Set]]
    const at = k => model.findIndex(e => cmp(e[0], k) === 0);
    const sorted = () => model.slice().sort((a, b) => cmp(a[0], b[0]));
    const check = () => {
        eq(tree.size, model.reduce((n, e) => n + e[1].size, 0), 'size');
        eq(tree.toSortedEntries().map(([k, v]) => [k, v.slice().sort()]), sorted().map(([k, v]) => [k, [...v].sort()]), 'entries');
        ok(tree.verify().healthy, 'verify');
    };
    for (let step = 0; step < 6000; step++) {
        const k = mixed ? KEYS(r) : r.int(1500), id = 'd' + r.int(mixed ? 30 : 6);
        const i = at(k);
        if (r() < (step < 3500 ? 0.75 : 0.3)) {
            tree.insert(k, id);
            if (i < 0) model.push([k, new Set([id])]); else model[i][1].add(id);
        } else {
            tree.remove(k, id);
            if (i >= 0) { model[i][1].delete(id); if (model[i][1].size === 0) model.splice(i, 1); }
        }
        if (step % 500 === 499) check();
        if (step % 50 === 0) {
            const probe = mixed ? KEYS(r) : r.int(1500), j = at(probe);
            eq(tree.find(probe).sort(), j < 0 ? [] : [...model[j][1]].sort(), 'find');
            eq(tree.contains(probe), j >= 0, 'contains');
            const a = mixed ? KEYS(r) : r.int(1500), b = mixed ? KEYS(r) : r.int(1500), xa = r() > 0.5, xb = r() > 0.5;
            const inRange = (lo, hi) => sorted().filter(([key]) => (lo === null || (xa ? cmp(key, lo) > 0 : cmp(key, lo) >= 0)) && (hi === null || (xb ? cmp(key, hi) < 0 : cmp(key, hi) <= 0))).flatMap(e => [...e[1]]);
            eq(tree.range(a, b, xa, xb).sort(), inRange(a, b).sort(), 'range');
            eq(tree.rangeFrom(a, xa).sort(), inRange(a, null).sort(), 'rangeFrom');
            eq(tree.rangeTo(b, xb).sort(), inRange(null, b).sort(), 'rangeTo');
        }
    }
    const copy = BTreeIndex.fromPersistable(tree.toPersistable());
    eq(copy.toSortedEntries(), tree.toSortedEntries(), 'fromPersistable'); eq(copy.size, tree.size, 'restored size');
    const copy2 = BTreeIndex.fromSortedEntries(tree.toSortedEntries());
    eq(copy2.toSortedEntries(), tree.toSortedEntries(), 'fromSortedEntries');
    copy.insert(3.25, 'new'); eq(copy.find(3.25), ['new']); copy.remove(3.25, 'new'); eq(copy.find(3.25), []);
    tree.clear(); eq([tree.size, tree.range(null, null)], [0, []]);
});

test('BTreeIndex ignores null keys, sorts damaged input and loads any size', () => {
    const { BTreeIndex } = L;
    const t = new BTreeIndex(); t.insert(null, 'a'); t.insert(undefined, 'a'); eq(t.size, 0);
    eq(BTreeIndex.fromSortedEntries([[3, ['c']], [1, ['a']], [3, ['d']], [null, ['x']]]).toSortedEntries(), [[1, ['a']], [3, ['c', 'd']]]);
    eq(BTreeIndex.fromPersistable({ nope: 1 }), null);
    for (const n of [0, 1, 7, 8, 9, 63, 64, 65, 500, 512, 513, 5000]) {
        const e = Array.from({ length: n }, (_, i) => [i * 2, ['d' + i]]);
        const x = BTreeIndex.fromSortedEntries(e);
        eq([x.size, x.verify().healthy, x.range(null, null).length], [n, true, n]);
        for (let i = 0; i < n; i += 1 + (n >> 6)) { eq(x.find(i * 2), ['d' + i]); eq(x.find(i * 2 + 1), []); }
    }
});

test('HashIndex behaves like a multimap and round-trips', () => {
    const { HashIndex } = L, r = rng(5), h = new HashIndex(), m = new Map();
    for (let i = 0; i < 3000; i++) {
        const k = r.pick([r.int(50), 'k' + r.int(50), true, NaN]), id = 'd' + r.int(8);
        if (r() < 0.6) { h.insert(k, id); if (!m.has(k)) m.set(k, new Set()); m.get(k).add(id); }
        else { h.remove(k, id); if (m.has(k)) { m.get(k).delete(id); if (!m.get(k).size) m.delete(k); } }
    }
    const check = x => {
        eq(x.size, [...m.values()].reduce((n, s) => n + s.size, 0));
        for (const [k, s] of m) { eq(x.find(k).sort(), [...s].sort()); ok(x.has(k)); }
        eq(x.find('missing'), []); ok(!x.has('missing')); ok(x.verify().healthy);
    };
    check(h); check(HashIndex.fromSerialized(h.toSerializable()));
    h.insert(null, 'x'); check(h);
});

test('TextIndex matches a naive search through adds, updates and removals', () => {
    const { TextIndex } = L, r = rng(9), t = new TextIndex(), docs = new Map();
    const sentence = () => Array.from({ length: 1 + r.int(6) }, () => r() < 0.05 ? 'Éclair' : r.pick(WORDS)).join(r.pick([' ', ', ', '-']));
    for (let i = 0; i < 2500; i++) {
        const id = 'd' + r.int(120), old = docs.get(id), x = r();
        if (x < 0.6) { const s = sentence(); t.updateDocument(id, s, old); docs.set(id, s); }
        else if (old !== undefined) { t.removeDocument(id, x < 0.95 ? old : undefined); docs.delete(id); }
        if (i % 100 === 0) {
            const q = `${r.pick(WORDS)} ${r.pick(WORDS).toUpperCase()}`;
            const need = TextIndex.tokenize(q);
            const expect = [...docs].filter(([, s]) => need.every(w => TextIndex.tokenize(s).includes(w))).map(e => e[0]).sort();
            eq(t.search(q).sort(), expect); eq(TextIndex.fromSerialized(t.toSerializable()).search(q).sort(), expect);
            eq(t.size, docs.size); ok(t.verify().healthy);
        }
    }
    eq(TextIndex.tokenize('Hello, WORLD_1 a 北京 x'), ['hello', 'world_1', ...TextIndex.tokenize('北京')]);
});

test('GeoIndex matches brute force', () => {
    const { GeoIndex } = L, r = rng(21), g = new GeoIndex(), pts = new Map();
    for (let i = 0; i < 1500; i++) { const p = { lat: r() * 4 + 44, lng: r() * 4 + 4 }; g.addPoint(p, 'p' + i); pts.set('p' + i, p); }
    for (let i = 0; i < 200; i++) { g.removePoint('p' + i); pts.delete('p' + i); }
    for (const x of [g, GeoIndex.fromSerialized(g.toSerializable())]) for (let k = 0; k < 30; k++) {
        const c = { lat: r() * 4 + 44, lng: r() * 4 + 4 }, max = r() * 60000;
        const near = [...pts].map(([id, p]) => [g._haversine(c, p), id]).filter(e => e[0] <= max).sort((a, b) => a[0] - b[0]).map(e => e[1]);
        eq(x.findNear(c, max), near);
        const b = { minLat: c.lat - 0.3, maxLat: c.lat + 0.2, minLng: c.lng - 0.1, maxLng: c.lng + 0.5 };
        eq(x.findWithin(b).sort(), [...pts].filter(([, p]) => p.lat >= b.minLat && p.lat <= b.maxLat && p.lng >= b.minLng && p.lng <= b.maxLng).map(e => e[0]).sort());
    }
});

test('GeoIndex finds points across the 180th meridian, at the poles and far away', () => {
    const { GeoIndex } = L, r = rng(22), g = new GeoIndex(), pts = [];
    for (let i = 0; i < 3000; i++) {
        const p = i % 3 === 0 ? { lat: r() * 180 - 90, lng: r() * 360 - 180 } : i % 3 === 1 ? { lat: r() * 6 - 20, lng: (r() < 0.5 ? 178 : -180) + r() * 2 } : { lat: 88 + r() * 2, lng: r() * 360 - 180 };
        g.addPoint(p, 'p' + i); pts.push(['p' + i, p]);
    }
    for (const c of [{ lat: -17, lng: 179.9 }, { lat: -17, lng: -179.95 }, { lat: 89.9, lng: 10 }, { lat: 70, lng: 20 }, { lat: 47, lng: 7 }, { lat: -90, lng: 0 }]) for (const max of [5000, 40000, 300000, 2e6, 1.5e7, Infinity]) {
        const near = pts.map(([id, p]) => [g._haversine(c, p), id]).filter(e => e[0] <= max).map(e => e[1]).sort();
        eq(g.findNear(c, max).sort(), near, `${show(c)} within ${max}`);
    }
    eq(g.findWithin({ minLat: -Infinity, maxLat: Infinity, minLng: -Infinity, maxLng: Infinity }).length, 3000);
});

test('LRU, LFU and TTL caches respect their limits', async () => {
    const lru = new L.LRUCache(2); lru.set('a', 1); lru.set('b', 2); lru.get('a'); lru.set('c', 3);
    eq([lru.get('a'), lru.get('b'), lru.get('c'), lru.size], [1, null, 3, 2]);
    const lfu = new L.LFUCache(3);
    for (let i = 0; i < 200; i++) { lfu.set('k' + i, i); if (i % 3 === 0) { lfu.get('k' + i); lfu.get('k' + i); } if (i % 7 === 0) lfu.delete('k' + i); ok(lfu.size <= 3, 'LFU outgrew its limit'); }
    const ttl = new L.TTLCache(30); ttl.set('a', 1); eq(ttl.get('a'), 1); await sleep(60); eq(ttl.get('a'), null); ttl.destroy();
});

test('a TTL cache does not keep the event loop busy while idle', async () => {
    const real = globalThis.requestIdleCallback, saved = globalThis.setTimeout; let wakeups = 0;
    globalThis.requestIdleCallback = fn => saved(() => { wakeups++; fn({ didTimeout: false, timeRemaining: () => 10 }); }, 1);
    try { const c = new L.TTLCache(60000); c.set('a', 1); await sleep(80); c.destroy(); ok(wakeups <= 2, `${wakeups} sweeps in 80 ms`); }
    finally { if (real) globalThis.requestIdleCallback = real; else delete globalThis.requestIdleCallback; }
});

// ======================== query engine ========================

const FILTERS = r => r.pick([
    () => ({ n: r.int(50) }), () => ({ n: { $gte: r.int(50) } }), () => ({ n: { $gt: r.int(30), $lt: 20 + r.int(30) } }), () => ({ n: null }),
    () => ({ n: { $in: [r.int(50), r.int(50), String(r.int(50))] } }), () => ({ n: { $ne: r.int(50) } }), () => ({ n: { $exists: r() > 0.5 } }),
    () => ({ s: r.pick(WORDS) }), () => ({ s: { $regex: '^' + r.pick(WORDS)[0] } }), () => ({ s: new RegExp(r.pick(WORDS).slice(1, 3)) }),
    () => ({ cat: 'c' + r.int(5) }), () => ({ cat: 'c' + r.int(5), n: { $lte: r.int(50) } }), () => ({ cat: { $in: ['c1', 'c3'] }, s: { $gt: 'm' } }),
    () => ({ tags: r.pick(WORDS) }), () => ({ tags: { $all: [r.pick(WORDS)] } }), () => ({ tags: { $size: r.int(4) } }), () => ({ tags: { $in: [r.pick(WORDS), r.pick(WORDS)] } }),
    () => ({ when: { $gte: new Date(1.7e12 + r.int(1000) * 1000) } }), () => ({ 'deep.a.b': r.int(10) }), () => ({ 'deep.on': true, f: { $lt: r() * 10 } }),
    () => ({ $or: [{ n: r.int(50) }, { s: r.pick(WORDS) }] }), () => ({ $and: [{ n: { $gt: 5 } }, { cat: 'c2' }] }), () => ({ $nor: [{ cat: 'c1' }, { cat: 'c2' }] }),
    () => ({ text: { $search: r.pick(WORDS) } }), () => ({ text: { $search: `${r.pick(WORDS)} ${r.pick(WORDS)}` }, n: { $lt: 40 } }),
    () => ({ pos: { $near: { coordinates: { lat: 46 + r() * 2, lng: 6 + r() * 2 }, maxDistance: r() * 90000 } } }),
    () => ({ _id: 'd' + String(r.int(800)).padStart(5, '0') }), () => ({ _id: { $in: Array.from({ length: 9 }, () => 'd' + String(r.int(800)).padStart(5, '0')) }, n: { $gt: 9 } }),
    () => ({ tags: { $search: r.pick(WORDS) } }), () => ({ tags: { $search: `${r.pick(WORDS)} ${r.pick(WORDS)}` } }), () => ({ cat: 'c1', $and: [{ n: { $gte: 9 } }, { $and: [{ s: { $lt: 'n' } }] }] }), () => ({ n: { $gte: 9, $ne: 11 }, s: { $gte: 'm', $exists: true }, 'deep.a.b': { $in: [1, 2, 3] } }),
    () => ({ pos: { $near: { coordinates: { lat: 47, lng: 7 }, maxDistance: 40000 } }, n: { $gt: 9 }, tags: r.pick(WORDS) }), () => ({ $not: { cat: 'c1' } }), () => ({ when: new Date(1.7e12 + r.int(1000) * 1000) }), () => ({ cat: { $eq: 'c' + r.int(5) }, n: r.int(50) }),
    () => ({ pos: { $within: { minLat: 46.2, maxLat: 47.5, minLng: 6.2, maxLng: 7.1 } }, cat: 'c1' }), () => ({})
])();

test('compiled predicates agree with the interpreter', () => {
    const r = rng(31), docs = Array.from({ length: 300 }, (_, i) => randomDoc(r, i));
    for (let k = 0; k < 400; k++) { const f = FILTERS(r), p = L.queryEngine.compile(f); for (const d of docs) if (p(d) !== L.queryEngine.evaluateSlow(d, f)) throw new AssertionError(`${show(f)} on ${show(d)}`); }
});

test('cache keys tell different queries apart', () => {
    const k = L._stableCacheKey, when = new Date(1.7e12);
    ok(k({ a: 1, b: 2 }, {}) === k({ b: 2, a: 1 }, {}), 'key order in a filter is irrelevant');
    const all = [
        [{ d: when }, {}], [{ d: when.toISOString() }, {}], [{ d: when.getTime() }, {}], [{ a: 1 }, {}], [{ a: '1' }, {}], [{ a: 1n }, {}], [{ a: true }, {}], [{ a: null }, {}], [{ a: undefined }, {}],
        [{ a: NaN }, {}], [{ a: Infinity }, {}], [{ a: [1, 2] }, {}], [{ a: [[1], 2] }, {}], [{ a: ['1,2'] }, {}], [{ a: /x/ }, {}], [{ a: /x/i }, {}], [{ a: '/x/' }, {}], [{ a: {} }, {}], [{ a: [] }, {}],
        [{ a: new Map([[1, 2]]) }, {}], [{ a: new Set([1, 2]) }, {}], [{ a: new Uint8Array([1, 2]) }, {}],
        [{}, { sort: { a: 1, b: 1 } }], [{}, { sort: { b: 1, a: 1 } }], [{}, { limit: 1 }], [{}, { skip: 1 }]
    ].map(a => k(...a));
    eq(new Set(all).size, all.length);
});

// ======================== CRUD ========================

test('add, get, update, upsert, delete', async () => {
    const c = await freshCollection();
    const id = await c.add({ a: 1, nested: { x: [1, 2] } });
    const d = await c.get(id);
    eq([d._id, d.a, d.nested, d._permanent], [id, 1, { x: [1, 2] }, false]); ok(typeof d._created === 'number' && typeof d._modified === 'number');
    eq(Object.keys(d), ['_id', '_created', '_modified', '_permanent', 'a', 'nested']);
    eq(await c.update(id, { b: 2 }), id);
    c.clearCache();
    const u = await c.get(id); eq([u.a, u.b, u._created], [1, 2, d._created]);
    eq(await c.add({ v: 1 }, { id: 'mine' }), 'mine'); eq(await c.add({ _id: 'yours', v: 1 }), 'yours');
    eq((await c.get('yours')).v, 1);
    eq(await c.upsert('mine', { w: 2 }), 'mine'); eq(await c.upsert('new', { w: 3 }), 'new');
    eq([(await c.get('mine')).v, (await c.get('mine')).w, (await c.get('new')).w], [1, 2, 3]);
    await c.delete('mine');
    await rejects(c.get('mine'), 'DOCUMENT_NOT_FOUND'); await rejects(c.update('mine', {}), 'DOCUMENT_NOT_FOUND'); await rejects(c.delete('mine'), 'DOCUMENT_NOT_FOUND');
    eq(c.metadata.length, 3); eq((await c.getAll()).length, 3); eq((await c.getAll({ limit: 2 })).length, 2);
    await rejects(c.add([1]), 'INVALID_DOCUMENT'); await rejects(c.add(null), 'INVALID_DOCUMENT');
});

test('a duplicate id is refused, quickly, and the first document survives', async () => {
    const c = await freshCollection();
    await c.add({ v: 1 }, { id: 'x' });
    const t = performance.now();
    await rejects(c.add({ v: 2 }, { id: 'x' }), 'TRANSACTION_FAILED');
    ok(performance.now() - t < 200, 'no pointless retries');
    c.clearCache(); eq((await c.get('x')).v, 1); eq(c.metadata.length, 1);
    const out = await c.batchAdd([{ _id: 'y', v: 1 }, { _id: 'x', v: 9 }, { _id: 'z', v: 1 }]);
    eq(out.map(o => [o.id, o.success]), [['y', true], ['x', false], ['z', true]]); eq((await c.get('x')).v, 1); eq(c.metadata.length, 3);
});

test('one bad write among concurrent ones fails alone', async () => {
    const c = await freshCollection();
    await c.add({ v: 0 }, { id: 'k5' });
    const out = await Promise.allSettled(Array.from({ length: 20 }, (_, i) => c.add({ v: i }, { id: 'k' + i })));
    eq(out.map(o => o.status === 'fulfilled'), Array.from({ length: 20 }, (_, i) => i !== 5));
    c.clearCache(); eq((await c.getAll()).length, 20); eq((await c.get('k5')).v, 0); eq((await c.get('k6')).v, 6);
});

test('permanent documents need force', async () => {
    const c = await freshCollection();
    const id = await c.add({ a: 1 }, { permanent: true });
    await rejects(c.delete(id), 'PERMANENT_DOCUMENT_PROTECTION');
    eq((await c.batchDelete([id]))[0].success, false);
    await c.update(id, { a: 2 }); eq((await c.get(id))._permanent, true);
    await c.clear(); eq((await c.getAll()).length, 1);
    await quietly(() => c.delete(id, { force: true })); eq((await c.getAll()).length, 0);
});

test('batch operations report per item and keep counts', async () => {
    const c = await freshCollection();
    const out = await c.batchAdd(Array.from({ length: 250 }, (_, i) => ({ _id: 'd' + String(i).padStart(4, '0'), i, keep: 'x' })));
    ok(out.every((o, i) => o.success && o.id === 'd' + String(i).padStart(4, '0'))); eq(c.metadata.length, 250);
    for (const n of [5, 100]) {
        const up = await c.batchUpdate([...Array.from({ length: n }, (_, i) => ({ id: 'd' + String(i).padStart(4, '0'), data: { j: n } })), { id: 'nope', data: {} }]);
        eq([up.length, up.filter(o => o.success).length, up.find(o => o.id === 'nope').success], [n + 1, n, false]);
        c.clearCache(); const d = await c.get('d0003'); eq([d.i, d.j, d.keep], [3, n, 'x']);
    }
    const again = await c.batchUpdate([{ id: 'd0001', data: { p: 1 } }, { id: 'd0001', data: { q: 2 } }]);
    eq(again.length, 2); c.clearCache(); eq([(await c.get('d0001')).p, (await c.get('d0001')).q], [1, 2]);
    for (const n of [5, 100]) { const del = await c.batchDelete((await c.getAll({ limit: n })).map(d => d._id).concat('nope')); eq(del.filter(o => o.success).length, n); }
    eq((await c.getAll()).length, 145); eq(c.metadata.length, 145);
    eq((await c.batchDelete([{ id: 'd0200' }])).map(o => o.success), [true]);
    await c.clear({ force: true }); eq([(await c.getAll()).length, c.metadata.length], [0, 0]);
    eq(await c.batchAdd([]), []); eq(await c.batchDelete([]), []); eq(await c.batchUpdate([]), []);
});

test('every value type survives, through the cache and through storage', async () => {
    const c = await freshCollection();
    const v = { d: new Date(5), m: new Map([['a', { b: 1 }]]), s: new Set([1, 'x']), u8: new Uint8Array([1, 2, 3]), f: new Float64Array([1.5, -0]), big: 12345678901234567890n, nan: NaN, neg: -0, inf: -Infinity,
        und: undefined, nul: null, re: /a+/gi, arr: [1, [2, { z: 3 }]], uni: 'héllo 北京 🎨', empty: {}, long: 'x'.repeat(5000), nums: Array.from({ length: 50 }, (_, i) => i * 1.5) };
    const id = await c.add(v);
    const strip = ({ _id, _created, _modified, _permanent, ...rest }) => rest;
    eq(strip(await c.get(id)), v, 'after add'); eq(strip(await c.get(id)), v, 'cached');
    c.clearCache(); eq(strip(await c.get(id)), v, 'stored'); eq(strip((await c.query({}))[0]), v, 'query'); eq(strip((await c.query({}))[0]), v, 'cached query'); eq(strip((await c.getAll())[0]), v, 'getAll');
    const odd = await c.add(JSON.parse('{"__proto__": {"evil": 1}, "ok": {"__proto__": [1]}}'));
    for (let i = 0; i < 2; i++) { const o = await c.get(odd); eq(o.evil, undefined); ok(Object.prototype.hasOwnProperty.call(o.ok, '__proto__')); eq(Object.getPrototypeOf(o.ok), Object.prototype); }
});

test('nobody can corrupt the cache from outside', async () => {
    const c = await freshCollection();
    const input = { list: [1], o: { a: 1 } };
    const id = await c.add(input); input.list.push(2); input.o.a = 9;
    eq((await c.get(id)).list, [1], 'mutated input after add');
    const got = await c.get(id); got.list.push(3); got.o.a = 7; eq((await c.get(id)).o, { a: 1 }, 'mutated get result');
    const q = await c.query({ 'o.a': 1 }); q[0].list.push(4); q.length = 0; eq((await c.query({ 'o.a': 1 }))[0].list, [1], 'mutated query result');
    const patch = { o: { a: 5 } }; await c.update(id, patch); patch.o.a = 6; eq((await c.get(id)).o, { a: 5 }, 'mutated patch after update');
    const batch = [{ _id: 'b', l: [1] }]; await c.batchAdd(batch); batch[0].l.push(2); eq((await c.get('b')).l, [1], 'mutated input after batchAdd');
    const agg = await c.aggregate([{ $match: { 'o.a': 5 } }]); agg[0].o.a = 0; eq((await c.get(id)).o, { a: 5 }, 'mutated aggregate result');
    const grp = await c.aggregate([{ $match: { 'o.a': 5 } }, { $group: { _id: null, o: { $first: '$o' } } }]); grp[0].o.a = 0; eq((await c.get(id)).o, { a: 5 }, 'mutated group result');
});

test('concurrent updates of one document all land', async () => {
    const c = await freshCollection();
    const id = await c.add({ base: 1 });
    await Promise.all(Array.from({ length: 20 }, (_, i) => c.update(id, { ['f' + i]: i })));
    c.clearCache(); const d = await c.get(id); eq(Object.keys(d).filter(k => k[0] === 'f').length, 20); eq(d.base, 1);
    await Promise.all([c.update(id, { a: 1 }), c.batchUpdate([{ id, data: { b: 2 } }]), c.upsert(id, { c: 3 })]);
    c.clearCache(); const e = await c.get(id); eq([e.a, e.b, e.c], [1, 2, 3]);
    await Promise.all([c.upsert('u', { a: 1 }), c.upsert('u', { b: 2 }), c.upsert('u', { c: 3 })]);
    c.clearCache(); const u = await c.get('u'); eq([u.a, u.b, u.c], [1, 2, 3]);
});

test('hooks run, before* can veto, after* cannot break a write', async () => {
    const c = await freshCollection(); const log = [];
    for (const e of ['beforeAdd', 'afterAdd', 'beforeUpdate', 'afterUpdate', 'beforeDelete', 'afterDelete', 'afterGet']) c.on(e, () => { log.push(e); });
    const id = await c.add({ a: 1 }); await c.update(id, { a: 2 }); c.clearCache(); await c.get(id); await c.delete(id);
    eq(log, ['beforeAdd', 'afterAdd', 'beforeUpdate', 'afterUpdate', 'afterGet', 'beforeDelete', 'afterDelete']);
    const veto = () => { throw new Error('no'); };
    c.on('beforeAdd', veto); await rejects(c.add({}));
    c.off('beforeAdd', veto); c.on('afterAdd', veto); await quietly(() => c.add({ ok: 1 })); eq((await c.getAll()).length, 1);
    let inner; c.on('afterUpdate', async doc => { if (!inner) { inner = true; await c.update(doc._id, { nested: 1 }); } });
    const x = (await c.getAll())[0]._id; await c.update(x, { v: 1 }); eq((await c.get(x)).nested, 1);
});

// ======================== queries and indexes ========================

async function twins(r, n, indexes) {
    const db = await freshDb({ collections: ['plain', 'indexed'] });
    const plain = await db.getCollection('plain'), indexed = await db.getCollection('indexed');
    const docs = Array.from({ length: n }, (_, i) => ({ _id: 'd' + String(i).padStart(5, '0'), ...randomDoc(r, i) }));
    await plain.batchAdd(docs); await indexed.batchAdd(docs.slice(0, n >> 1));
    for (const [f, o] of indexes) await indexed.createIndex(f, o);
    await indexed.batchAdd(docs.slice(n >> 1));
    return { db, plain, indexed, docs };
}
const INDEXES = [['n', { type: 'btree' }], ['s', { type: 'btree' }], ['cat', { type: 'hash' }], ['tags', { type: 'btree' }], ['when', { type: 'btree' }], ['when', { type: 'hash', name: 'when_h' }], ['tags', { type: 'text', name: 'tags_t' }], ['text', { type: 'text' }], ['pos', { type: 'geo' }], ['deep.a.b', { type: 'hash' }]];
const strip = docs => docs.map(({ _created, _modified, ...d }) => d);

test('indexed queries return exactly what a scan returns, through random edits', async () => {
    const r = rng(77), { plain, indexed, docs } = await twins(r, 700, INDEXES);
    for (let k = 0; k < 160; k++) {
        const f = FILTERS(r);
        const [a, b] = [await plain.query(f), await indexed.query(f)];
        eq(strip(b.slice().sort(byId)), strip(a.slice().sort(byId)), show(f));
        const sort = r.pick([{ n: 1 }, { n: -1 }, { s: 1 }, { s: -1 }, { when: -1 }, { cat: 1, n: -1 }, { tags: 1 }, { f: 1 }]), limit = 1 + r.int(30), skip = r.pick([0, 0, 5, 40]);
        const [c, d] = [await plain.query(f, { sort, limit, skip }), await indexed.query(f, { sort, limit, skip })];
        eq(ids(d), ids(c), `${show(f)} sort ${show(sort)} skip ${skip} limit ${limit}`);
        const e = await indexed.query(f, { limit }); eq(e.length, Math.min(limit, a.length), `limit ${show(f)}`);
        const all = new Set(ids(a)); ok(e.every(x => all.has(x._id)) && new Set(ids(e)).size === e.length);
        if (k % 4 === 0) {
            const id = r.pick(docs)._id, patch = randomDoc(r, k), x = r();
            for (const col of [plain, indexed]) {
                if (x < 0.6) await col.update(id, patch).catch(() => {}); else if (x < 0.8) await col.delete(id).catch(() => {}); else await col.upsert(id, patch);
            }
        }
    }
    const report = await indexed.verifyIndexes(); ok(Object.values(report).every(v => v.healthy)); 
});

test('$near orders by distance with and without an index', async () => {
    const r = rng(3), { plain, indexed } = await twins(r, 300, [['pos', { type: 'geo' }], ['cat', { type: 'hash' }]]);
    const f = { pos: { $near: { coordinates: { lat: 47, lng: 7 }, maxDistance: 60000 } } };
    eq(ids(await indexed.query(f)), ids(await plain.query(f))); ok((await plain.query(f)).length > 5);
    eq(ids(await indexed.query({ ...f, cat: 'c1' })), ids(await plain.query({ ...f, cat: 'c1' })));
    const narrow = { pos: { $near: { coordinates: { lat: 47, lng: 7 }, maxDistance: 35000 } }, cat: { $in: ['c1', 'c2', 'c3', 'c4'] } }; eq(ids(await indexed.query(narrow)), ids(await plain.query(narrow)));
    eq(ids(await indexed.query(f, { limit: 3 })), ids(await plain.query(f)).slice(0, 3)); eq(ids(await plain.query(f, { limit: 3 })), ids(await plain.query(f)).slice(0, 3));
});

test('$near across the 180th meridian', async () => {
    const r = rng(5), c = await freshCollection();
    await c.batchAdd(Array.from({ length: 900 }, (_, i) => ({ _id: 'd' + i, pos: { lat: -17 + r(), lng: (i % 2 ? 179.5 : -180) + r() * 0.5 } })));
    const f = { pos: { $near: { coordinates: { lat: -16.5, lng: 179.9 }, maxDistance: 30000 } } };
    const scan = ids(await c.query(f)); await c.createIndex('pos', { type: 'geo' }); eq(ids(await c.query(f)), scan);
    ok(scan.some(id => id[1] && +id.slice(1) % 2 === 0) && scan.some(id => +id.slice(1) % 2 === 1));
});

test('aggregation gives the same with and without indexes', async () => {
    const r = rng(78), { plain, indexed } = await twins(r, 500, INDEXES);
    for (let k = 0; k < 120; k++) {
        const stages = [];
        if (r() < 0.8) stages.push({ $match: FILTERS(r) }); if (r() < 0.3) stages.push({ $match: FILTERS(r) });
        if (r() < 0.6) stages.push({ $sort: r.pick([{ n: 1, _id: 1 }, { when: -1, _id: 1 }, { s: 1, _id: -1 }, { f: -1 }]) }); else stages.push({ $sort: { _id: 1 } });
        if (r() < 0.4) stages.push({ $skip: r.int(9) }); if (r() < 0.5) stages.push({ $limit: 1 + r.int(40) });
        if (r() < 0.3) stages.push({ $match: { n: { $gt: 9 } } });
        if (r() < 0.5) stages.push({ $group: { _id: r.pick(['$cat', null, { c: '$cat', s: '$s' }]), n: { $sum: 1 }, f: { $avg: '$f' }, top: { $max: '$n' }, low: { $min: '$when' }, all: { $push: '$_id' }, s: { $addToSet: '$s' } } });
        else stages.push({ $project: { _id: 1, n: 1, 'deep.a.b': 1, t: '$text' } });
        let all = strip(await plain.getAll()); for (const st of stages) all = await reference(all, st);
        eq(strip(await plain.aggregate(stages)), all, show(stages)); eq(strip(await indexed.aggregate(stages)), all, show(stages));
    }
});

/** One aggregation stage, the slow and obvious way. */
function reference(docs, stage) {
    const [op] = Object.keys(stage), arg = stage[op], get = (d, p) => p.split('.').reduce((v, k) => (v == null ? undefined : v[k]), d);
    const value = (d, e) => (typeof e === 'string' && e[0] === '$' ? get(d, e.slice(1)) : e && typeof e === 'object' ? Object.fromEntries(Object.keys(e).map(k => [k, value(d, e[k])])) : e);
    if (op === '$match') return docs.filter(d => L.queryEngine.evaluateSlow(d, arg));
    if (op === '$skip') return docs.slice(arg);
    if (op === '$limit') return docs.slice(0, arg);
    if (op === '$sort') return docs.slice().sort((a, b) => { for (const k in arg) { const c = L._btreeCmp(get(a, k), get(b, k)); if (c) return c * arg[k]; } return 0; });
    if (op === '$project') return docs.map(d => Object.fromEntries(Object.keys(arg).map(k => [k, arg[k] === 1 ? get(d, k) : value(d, arg[k])])));
    const groups = new Map(), nums = l => l.filter(v => typeof v === 'number'), best = (l, sign) => l.filter(v => v != null).reduce((a, b) => (a === null || sign * L._btreeCmp(b, a) > 0 ? b : a), null);
    for (const d of docs) { const id = value(d, arg._id), k = JSON.stringify(id) + typeof id; if (!groups.has(k)) groups.set(k, { id, docs: [] }); groups.get(k).docs.push(d); }
    return [...groups.values()].map(g => {
        const out = { _id: g.id };
        for (const f in arg) {
            if (f === '_id') continue; const [acc] = Object.keys(arg[f]), l = g.docs.map(d => value(d, arg[f][acc]));
            out[f] = acc === '$sum' ? nums(l).reduce((a, b) => a + b, 0) : acc === '$avg' ? (nums(l).length ? nums(l).reduce((a, b) => a + b, 0) / nums(l).length : null) : acc === '$max' ? best(l, 1) : acc === '$min' ? best(l, -1) : acc === '$push' ? l : [...new Set(l)];
        }
        return out;
    });
}

test('a filter object can be changed and used again', async () => {
    const { plain, indexed } = await twins(rng(4), 200, [['cat', { type: 'hash' }]]);
    for (const c of [plain, indexed]) {
        const f = { cat: 'c1' }; const a = await c.query(f); f.cat = 'c2'; const b = await c.query(f);
        ok(a.length && a.every(d => d.cat === 'c1')); ok(b.length && b.every(d => d.cat === 'c2'), 'second query used the first filter');
    }
});

test('dates and their ISO strings are different queries', async () => {
    const c = await freshCollection(); const when = new Date(1.7e12);
    await c.batchAdd([{ _id: 'date', w: when }, { _id: 'text', w: when.toISOString() }]);
    eq(ids(await c.query({ w: when })), ['date']); eq(ids(await c.query({ w: when.toISOString() })), ['text']);
    eq(ids(await c.query({ w: { $gte: when } })), ['date']); eq(ids(await c.query({ w: { $gte: when.toISOString() } })), ['text']);
});

test('sort order matters to the query cache', async () => {
    const c = await freshCollection();
    await c.batchAdd([{ _id: '1', a: 1, b: 2 }, { _id: '2', a: 2, b: 1 }]);
    eq(ids(await c.query({}, { sort: { a: 1, b: 1 } })), ['1', '2']); eq(ids(await c.query({}, { sort: { b: 1, a: 1 } })), ['2', '1']);
});

test('query options: sort, skip, limit, projection', async () => {
    const c = await freshCollection();
    await c.batchAdd(Array.from({ length: 30 }, (_, i) => ({ _id: 'd' + i, v: (i * 7) % 30, g: i % 3, o: { p: i } })));
    eq((await c.query({ g: 1 }, { sort: { v: -1 }, limit: 3 })).map(d => d.v), [28, 25, 22]);
    eq((await c.query({}, { sort: { g: 1, v: -1 }, skip: 9, limit: 2 })).map(d => [d.g, d.v]), (await c.getAll()).map(d => [d.g, d.v]).sort((a, b) => a[0] - b[0] || b[1] - a[1]).slice(9, 11));
    eq(await c.query({ _id: 'd4' }, { projection: { v: 1, 'o.p': 1, alias: '$g' } }), [{ v: 28, 'o.p': 4, alias: 1 }]);
    eq(Object.keys((await c.query({ _id: 'd4' }, { projection: { o: 0, v: false } }))[0]).sort(), ['_created', '_id', '_modified', '_permanent', 'g']);
});

test('unique indexes hold, also under concurrency', async () => {
    const c = await freshCollection();
    await c.createIndex('email', { type: 'hash', unique: true });
    const a = await c.add({ email: 'a' }); await rejects(c.add({ email: 'a' }), 'UNIQUE_CONSTRAINT_VIOLATION');
    const b = await c.add({ email: 'b' }); await rejects(c.update(b, { email: 'a' }), 'UNIQUE_CONSTRAINT_VIOLATION');
    await c.update(a, { email: 'a', x: 1 }); await c.add({}); await c.add({});
    const out = await c.batchAdd([{ email: 'c' }, { email: 'c' }, { email: 'a' }, { email: 'd' }]); eq(out.map(o => o.success), [true, false, false, true]);
    const up = await c.batchUpdate([{ id: a, data: { email: 'e' } }, { id: b, data: { email: 'e' } }]); eq(up.filter(o => o.success).length, 1);
    const race = await Promise.allSettled([c.add({ email: 'r' }), c.add({ email: 'r' }), c.add({ email: 'r' })]);
    eq(race.filter(o => o.status === 'fulfilled').length, 1, 'concurrent adds of one value'); eq((await c.query({ email: 'r' })).length, 1);
    await c.delete(a); await c.add({ email: 'e' });
    const d = await freshCollection(); await d.batchAdd([{ k: 1 }, { k: 1 }]);
    await quietly(() => rejects(d.createIndex('k', { unique: true }), 'UNIQUE_CONSTRAINT_VIOLATION'));
    await rejects(async () => { await d.createIndex('z'); await d.createIndex('z'); }, 'INDEX_EXISTS');
});

test('hashed, sparse and dotted indexes', async () => {
    const { plain, indexed } = await twins(rng(8), 200, [['s', { type: 'hash', hashed: true, name: 'hs' }], ['n', { type: 'btree', sparse: true, name: 'sn' }], ['deep.a.b', { type: 'btree' }]]);
    for (const f of [{ s: 'pixel' }, { s: { $in: ['pixel', 'art'] } }, { n: 4 }, { 'deep.a.b': { $gt: 6 } }]) eq(ids(await indexed.query(f)).sort(), ids(await plain.query(f)).sort(), show(f));
    eq(Object.keys(await indexed.getIndexes()).sort(), ['deep.a.b', 'hs', 'sn']); await indexed.dropIndex('hs'); eq((await indexed.query({ s: 'pixel' })).length, (await plain.query({ s: 'pixel' })).length);
});

test('writes made while an index is being built are not missed', async () => {
    const c = await freshCollection(), r = rng(1);
    await c.batchAdd(Array.from({ length: 900 }, (_, i) => ({ _id: 'd' + String(i).padStart(4, '0'), v: i % 10, t: r.pick(WORDS) })));
    const build = Promise.all([c.createIndex('v', { type: 'btree' }), c.createIndex('t', { type: 'text' })]);
    await Promise.all([build, c.add({ _id: 'zz', v: 3, t: 'pixel' }), c.update('d0003', { v: 4 }), c.delete('d0013'), c.batchAdd([{ _id: 'zy', v: 3, t: 'ocean' }]), c.update('d0800', { t: 'castle' })]);
    const all = await c.getAll();
    for (const f of [{ v: 3 }, { v: 4 }, { t: { $search: 'pixel' } }, { t: { $search: 'castle' } }]) eq(ids(await c.query(f)).sort(), ids(all.filter(d => L.queryEngine.evaluateSlow(d, f))).sort(), show(f));
});

test('a document updated again and again while an index is being built ends up right', async () => {
    const c = await freshCollection(); await c.batchAdd(Array.from({ length: 3500 }, (_, i) => ({ _id: 'd' + String(i).padStart(4, '0'), v: 1000 + i })));
    let building = true; const build = c.createIndex('v').then(() => { building = false; });
    for (let k = 0; building; k++) await Promise.all(['d0001', 'd1700', 'd3499'].map((id, i) => c.update(id, { v: k * 3 + i })));
    await build; ok(Object.values(await c.verifyIndexes()).every(v => v.healthy)); const all = await c.getAll(), index = c._indexManager._indexData.get('v');
    eq(index.range(null, null).length, 3500); eq(ids(await c.query({ v: { $lt: 1000 } })), ids(all.filter(d => d.v < 1000))); for (const d of all) eq(index.find(d.v), [d._id]);
});

test('an index created while a write is on its way includes it', async () => {
    for (const options of [{}, { compressed: true }]) for (let k = 0; k < 12; k++) {
        const c = await freshCollection(), adds = [c.add({ _id: 'a', v: 1 }, options)]; for (let i = 0; i < k; i++) await Promise.resolve();
        adds.push(c.createIndex('v')); adds.push(c.add({ _id: 'b', v: 1 }, options)); await Promise.all(adds); await c.indexesReady(); eq(ids(await c.query({ v: 1 })), ['a', 'b'], `after ${k} ticks`); eq(c._indexManager._indexData.get('v').find(1).length, 2);
    }
});

test('a unique index being built already refuses duplicates', async () => {
    const c = await freshCollection(); await c.batchAdd(Array.from({ length: 1500 }, (_, i) => ({ k: i })));
    const build = c.createIndex('k', { unique: true }); await rejects(c.add({ k: 1499 }), 'UNIQUE_CONSTRAINT_VIOLATION'); await build; eq((await c.query({ k: 1499 })).length, 1);
});

test('queries that overlap with writes return matches only and do not leave old results in a cache', async () => {
    for (const options of [{}, { pin: '1' }]) {
        const r = rng(6), c = await freshCollection(options); await c.batchAdd(Array.from({ length: 300 }, (_, i) => ({ _id: 'd' + i, v: i % 3, t: 'pixel art ' + i, n: i }))); await c.createIndex('t', { type: 'text' }); await c.createIndex('n');
        for (let k = 0; k < 30; k++) {
            c.clearCache(); const id = 'd' + r.int(40), jobs = [
                () => c.query({ t: { $search: 'pixel' } }).then(l => ok(l.every(d => d.t.includes('pixel')), 'not a match (text)')), () => c.query({ v: 1 }).then(l => ok(l.every(d => d.v === 1), 'not a match')),
                () => c.query({ n: { $gte: 0 } }, { sort: { n: 1 }, limit: 60 }).then(l => ok(l.every((d, i) => d.n >= 0 && (!i || l[i - 1].n <= d.n)), 'not in order')), () => c.get(id), () => c.update(id, k % 2 ? { t: 'ocean', v: 1, n: r.int(300) } : { t: 'pixel', v: 2, n: -5 })
            ].sort(() => r() - 0.5);
            const running = []; for (const job of jobs) { running.push(job()); for (let i = r.int(6); i > 0; i--) await Promise.resolve(); if (r() < 0.2) await sleep(0); } await Promise.all(running);
            const all = await c.getAll(); eq(await c.get(id), all.find(d => d._id === id)); for (const f of [{ t: { $search: 'pixel' } }, { v: 1 }]) eq(ids((await c.query(f)).sort(byId)), ids(all.filter(d => L.queryEngine.evaluateSlow(d, f))), show(f));
            const o = { sort: { n: 1 }, limit: 60 }, f = { n: { $gte: 0 } }; eq((await c.query(f, o)).map(d => d.n), all.map(d => d.n).filter(n => n >= 0).sort((a, b) => a - b).slice(0, 60));
        }
    }
});

test('a transaction that fails for no reason of ours is repeated, once and completely', async () => {
    const c = await freshCollection(); await c.createIndex('k', { unique: true }); await c.batchAdd([{ _id: 'a', k: 1 }, { _id: 'b', k: 2 }]);
    const db = c._db, real = db.transaction; let aborted = 0;
    const abortNext = () => { db.transaction = (...args) => { const tx = real.apply(db, args); if (args[1] === 'readwrite') { delete db.transaction; aborted++; Object.defineProperty(tx, 'commit', { value: undefined }); const s = tx.objectStore('c'); s.get('x').onsuccess = () => { s.get('x').onsuccess = () => { s.get('x').onsuccess = () => tx.abort(); }; }; } return tx; }; };
    abortNext(); await c.update('a', { k: 5 }); abortNext(); await c.add({ _id: 'c', k: 1 }); abortNext(); await c.delete('b'); abortNext(); await c.batchAdd([{ k: 2 }, { k: 9 }]);
    eq(aborted, 4); eq((await c.getAll()).map(d => d.k).sort(), [1, 2, 5, 9]); await c.update('c', { k: 7 }); await c.add({ k: 1 }); eq(c.metadata.length, 5); for (const k of [1, 2, 5, 7, 9]) eq((await c.query({ k })).length, 1);
});

test('aggregation pipeline', async () => {
    const c = await freshCollection(), r = rng(55), docs = Array.from({ length: 400 }, (_, i) => ({ _id: 'd' + String(i).padStart(3, '0'), ...randomDoc(r, i) }));
    await c.batchAdd(docs);
    const num = v => typeof v === 'number', groups = {}; for (const d of docs) (groups[d.cat] = groups[d.cat] || []).push(d);
    const out = await c.aggregate([{ $group: { _id: '$cat', n: { $count: 1 }, sum: { $sum: '$n' }, avg: { $avg: '$n' }, max: { $max: '$f' }, min: { $min: '$f' }, first: { $first: '$i' }, last: { $last: '$i' }, all: { $push: '$i' }, set: { $addToSet: '$deep.a.b' }, ones: { $sum: 1 } } }, { $sort: { _id: 1 } }]);
    eq(out, Object.keys(groups).sort().map(k => { const g = groups[k], ns = g.map(d => d.n).filter(num), s = ns.reduce((a, b) => a + b, 0); return { _id: k, n: g.length, sum: s, avg: s / ns.length, max: Math.max(...g.map(d => d.f)), min: Math.min(...g.map(d => d.f)), first: g[0].i, last: g[g.length - 1].i, all: g.map(d => d.i), set: [...new Set(g.map(d => d.deep.a.b))], ones: g.length }; }));
    eq(ids(await c.aggregate([{ $match: { cat: 'c1' } }, { $sort: { f: -1 } }, { $skip: 2 }, { $limit: 5 }])), ids(groups.c1.slice().sort((a, b) => b.f - a.f).slice(2, 7)));
    eq(ids(await c.aggregate([{ $match: {} }, { $limit: 5 }, { $sort: { f: 1 } }])), ids(docs.slice(0, 5).sort((a, b) => a.f - b.f)));
    eq((await c.aggregate([{ $match: { cat: 'c1' } }, { $group: { _id: { c: '$cat', b: '$deep.on' }, k: { $sum: 1 } } }])).reduce((a, g) => a + g.k, 0), groups.c1.length);
    eq((await c.aggregate([{ $match: { cat: 'zz' } }])).length, 0); eq((await c.aggregate([])).length, 400);
    const cats = await c.database.createCollection('cats'); await cats.batchAdd([{ _id: 'c1', name: 'One' }, { _id: 'c2', name: 'Two' }]);
    const joined = await c.aggregate([{ $match: { cat: { $in: ['c1', 'c3'] } } }, { $lookup: { from: 'cats', localField: 'cat', foreignField: '_id', as: 'info' } }, { $project: { cat: 1, info: 1 } }]);
    ok(joined.length && joined.every(d => d.cat === 'c1' ? d.info[0].name === 'One' : d.info.length === 0));
    await rejects(c.aggregate([{ $nope: 1 }]), 'UNKNOWN_STAGE'); await rejects(c.aggregate([{ $group: { _id: null, x: { $nope: 1 } } }]), 'UNKNOWN_ACCUMULATOR');
});

// ======================== persistence ========================

test('documents, metadata, settings, indexes and QuickStore survive a reopen', async () => {
    const name = uid('db'); let db = await lacerta.getDatabase(name, { collections: ['c'] }); let c = await db.getCollection('c');
    const r = rng(6), docs = Array.from({ length: 500 }, (_, i) => ({ _id: 'd' + String(i).padStart(4, '0'), ...randomDoc(r, i) }));
    for (const [f, o] of INDEXES) await c.createIndex(f, o);
    await c.batchAdd(docs); await c.delete('d0007'); db.quickStore.add('theme', { dark: true }); await db.updateSettings({ sizeLimitKB: 5000 });
    await db.close(); await rejects(async () => db.getCollection('c').then(x => x.getAll()));
    db = await lacerta.getDatabase(name); c = await db.getCollection('c');
    eq([c.metadata.length, db.settings.sizeLimitKB, db.quickStore.get('theme')], [499, 5000, { dark: true }]); eq(db.listCollections(), ['c']);
    await c.indexesReady(); ok(Object.values(await c.getIndexes()).every(i => i.state === 'ready'));
    const kept = docs.filter(d => d._id !== 'd0007');
    for (let k = 0; k < 60; k++) { const f = FILTERS(r); eq(ids(await c.query(f)).sort(), ids(kept.filter(d => L.queryEngine.evaluateSlow(d, f))).sort(), show(f)); }
    eq(ids(await c.query({}, { sort: { when: -1 }, limit: 10 })), ids(kept.slice().sort((a, b) => b.when - a.when || byId(a, b)).slice(0, 10)));
    eq(ids(await c.query({}, { sort: { n: 1 }, limit: 30 })), ids(kept.slice().sort((a, b) => L._btreeCmp(a.n, b.n) || byId(a, b)).slice(0, 30)));
});

test('a tab closed right after a write does not leave a stale index behind', async () => {
    const name = uid('db'); const tab = new L.LacertaDB(); let db = await tab.getDatabase(name, { collections: ['c'] }); let c = await db.getCollection('c');
    await c.createIndex('k', { type: 'hash' }); await c.createIndex('n', { type: 'btree' });
    await c.batchAdd([{ _id: 'a', k: 1, n: 1 }, { _id: 'b', k: 1, n: 2 }, { _id: 'x', k: 1, n: 3 }]);
    await db.flush();
    await c.add({ k: 1, n: 4 }, { id: 'late' }); await c.update('b', { k: 2 }); await c.delete('x'); await c.batchAdd([{ _id: 'later', k: 1, n: 5 }]);
    crash(tab);
    db = await lacerta.getDatabase(name); c = await db.getCollection('c'); await c.indexesReady();
    eq(ids(await c.query({ k: 1 })).sort(), ['a', 'late', 'later']); eq(ids(await c.query({ k: 2 })), ['b']); eq(ids(await c.query({ n: { $gte: 3 } })), ['late', 'later']);
    await db.close(); db = await lacerta.getDatabase(name); c = await db.getCollection('c'); await c.indexesReady(); eq(ids(await c.query({ k: 1 })).sort(), ['a', 'late', 'later']);
});

test('no kind of write is missing from an index after a crash', async () => {
    for (const [what, write] of Object.entries({
        add: c => c.add({ k: 2 }), named: c => c.add({ _id: 'n', k: 2 }), batchAdd: c => c.batchAdd([{ k: 2 }]), update: c => c.update('a', { k: 2 }), compressed: c => c.update('a', { k: 2 }, { compressed: true }),
        batchUpdate: c => c.batchUpdate([{ id: 'a', data: { k: 2 } }]), delete: c => c.delete('a'), batchDelete: c => c.batchDelete(['a']), clear: c => c.clear({ force: true }), both: c => Promise.all([c.add({ k: 2 }), c.delete('a')])
    })) {
        const name = uid('db'), tab = new L.LacertaDB(); let c = await (await tab.getDatabase(name, { collections: ['c'] })).getCollection('c');
        await c.batchAdd([{ _id: 'a', k: 1 }, { _id: 'b', k: 1 }]); await c.createIndex('k'); await c.database.flush(); await write(c); crash(tab);
        c = await (await lacerta.getDatabase(name)).getCollection('c'); await c.indexesReady(); const all = await c.getAll(); for (const k of [1, 2]) eq(ids(await c.query({ k })), ids(all.filter(d => d.k === k)), `${what}, k = ${k}`);
    }
});

test('indexes defined before init and several at once', async () => {
    const db = await freshDb({ collections: ['c'] }); const c = db.ensureCollection('c');
    await c.createIndex('a', { type: 'hash' }); await c.createIndex('b');
    await c.batchAdd(Array.from({ length: 50 }, (_, i) => ({ a: i % 5, b: i }))); await c.indexesReady();
    eq([(await c.query({ a: 2 })).length, (await c.query({ b: { $lt: 7 } })).length], [10, 7]);
});

test('collections can be created while others are busy', async () => {
    const db = await freshDb(); const a = await db.createCollection('a'); await a.init();
    const work = Array.from({ length: 30 }, (_, i) => a.add({ i }));
    const [b] = await Promise.all([db.createCollection('b'), ...work, db.createCollection('c2')]);
    await b.add({ x: 1 }); eq([(await a.getAll()).length, (await b.getAll()).length], [30, 1]);
    await db.dropCollection('a'); eq(db.listCollections().sort(), ['b', 'c2']); await rejects(db.getCollection('a'), 'COLLECTION_NOT_FOUND');
    const again = await db.createCollection('a'); eq((await again.getAll()).length, 0); await rejects(db.createCollection('a'), 'COLLECTION_EXISTS');
});

test('size limits evict the oldest documents', async () => {
    const db = await freshDb({ collections: ['c'] }); await db.updateSettings({ sizeLimitKB: 40, bufferLimitKB: 30, freeSpaceEvery: 0 });
    const c = await db.getCollection('c'); const keep = await c.add({ keep: 1 }, { permanent: true });
    for (let i = 0; i < 60; i++) await c.add({ i, pad: 'x'.repeat(1000) });
    ok(c.metadata.sizeKB <= 31, `${c.metadata.sizeKB} KB kept`); const all = await c.getAll(); ok(all.some(d => d._id === keep) && all.some(d => d.i === 59) && !all.some(d => d.i === 0)); eq(all.length, c.metadata.length);
});

test('QuickStore', async () => {
    const name = uid('db'); let db = await lacerta.getDatabase(name); const q = db.quickStore;
    ok(q.add('a', { v: 1 })); q.add('b', { v: 2, t: ['x'] }); q.update('a', { v: 3 }); eq([q.get('a'), q.get('zz'), q.size], [{ v: 3 }, null, 2]);
    eq(ids(q.query({ v: { $gt: 2 } })), ['a']); eq(q.getAll().length, 2); const f = { v: 3 }; q.query(f); f.v = 2; eq(ids(q.query(f)), ['b']);
    q.delete('b'); await q.flush(); await db.close(); db = await lacerta.getDatabase(name); eq(db.quickStore.getAll(), [{ _id: 'a', v: 3 }]);
    await db.quickStore.clear(); eq(db.quickStore.size, 0);
});

// ======================== compression, encryption, export ========================

test('compressed documents', async () => {
    const c = await freshCollection();
    const id = await c.add({ t: 'abc '.repeat(500) }, { compressed: true }); await c.add({ t: 'tiny' }, { id: 'small', compressed: true }); await c.add({ t: 'plain' }, { id: 'plain' });
    await c.batchAdd(Array.from({ length: 40 }, (_, i) => ({ _id: 'z' + String(i).padStart(2, '0'), i, t: 'xyz '.repeat(200) })), { compressed: true });
    ok(c.metadata.sizeKB < 10, 'stored compressed'); c.clearCache(); eq((await c.get(id)).t.length, 2000); eq((await c.get('small')).t, 'tiny');
    eq((await c.query({ i: { $gte: 35 } })).length, 5); eq((await c.getAll()).length, 43); await c.update('z01', { i: 100 }); await c.batchUpdate([{ id: 'z02', data: { i: 101 } }]);
    c.clearCache(); eq([(await c.get('z01')).i, (await c.get('z01')).t.length, (await c.get('z02')).i], [100, 800, 101]); await c.delete('z01');
    const u = new L.BrowserCompressionUtility(), data = new Uint8Array(100000).map((_, i) => (i * i) >> 7);
    eq(await u.decompress(await u.compress(data)), data); eq(await u.decompress(u.compressSync(data)), data); eq(u.decompressSync(u.compressSync(data)), data);
    await rejects(async () => u.decompressSync(await u.compress(data)), 'SYNC_DECOMPRESS_NOT_SUPPORTED'); await rejects(u.decompress(new Uint8Array([1, 9, 9, 9])), 'DECOMPRESS_FAILED');
});

test('encrypted databases', async () => {
    const name = uid('db'), cfg = { iterations: 1000 };
    let db = await lacerta.getSecureDatabase(name, '1234', null, cfg, { collections: ['c'] }); let c = await db.getCollection('c'); ok(db.isEncrypted);
    await c.createIndex('k', { type: 'hash' }); const id = await c.add({ secret: 'pixel-secret', k: 1, l: [1] }); await c.batchAdd(Array.from({ length: 60 }, (_, i) => ({ _id: 'e' + i, k: i % 3, i }))); await c.batchAdd([{ _id: 'cz', t: 'q'.repeat(3000) }], { compressed: true });
    await Promise.all([c.update(id, { a: 1 }), c.update(id, { b: 2 })]); await c.batchUpdate([{ id: 'e1', data: { x: 1 } }]); await c.delete('e2');
    const raw = await request(db._db.transaction('c').objectStore('c').get(id)); ok(raw._encrypted); ok(!new TextDecoder('latin1').decode(raw.packedData).includes('pixel-secret'), 'plaintext on disk');
    await db.storePrivateKey('w', 'the-key', 'aad'); eq(await db.getPrivateKey('w', 'aad'), 'the-key'); await rejects(db.getPrivateKey('w', 'bad'), 'AAD_MISMATCH');
    await rejects(db.changePin('nope', '5'), 'INVALID_PIN'); await db.changePin('1234', '5678'); await db.close();
    await rejects(lacerta.getSecureDatabase(name, '1234', null, cfg), 'INVALID_PIN');
    db = await lacerta.getSecureDatabase(name, '5678', null, cfg); c = await db.getCollection('c'); const d = await c.get(id); eq([d.secret, d.a, d.b, d.l], ['pixel-secret', 1, 2, [1]]);
    eq((await c.query({ k: 1 })).length, 21); eq((await c.query({ i: { $gte: 50 } })).length, 10); eq((await c.getAll()).length, 61); eq((await c.get('cz')).t.length, 3000); eq((await c.get('e1')).x, 1);
    const enc = db.encryption, box = await enc.encrypt(new Uint8Array([1, 2, 3])); eq(await enc.decrypt(box), new Uint8Array([1, 2, 3]));
    for (const at of [0, 14, box.length - 1]) { const bad = box.slice(); bad[at] ^= 1; await rejects(enc.decrypt(bad), 'HMAC_VERIFICATION_FAILED'); }
    await rejects((await freshCollection()).add({}, { encrypted: true }), 'ENCRYPTION_NOT_INITIALIZED');
});

test('an unreadable document is skipped by scans and never silently emptied', async () => {
    const c = await freshCollection(); await c.batchAdd([{ _id: 'a', v: 1 }, { _id: 'b', v: 1 }]);
    const tx = c._db.transaction('c', 'readwrite'), s = tx.objectStore('c'); const rec = await request(s.get('b')); rec.packedData = new Uint8Array([9, 9, 9]); s.put(rec); await txDone(tx); c.clearCache();
    await quietly(async () => {
        eq(ids(await c.query({ v: 1 })), ['a']); eq(ids(await c.getAll()), ['a']); await rejects(c.get('b'), 'UNPACK_FAILED'); await rejects(c.update('b', { w: 1 }), 'UNPACK_FAILED');
        eq((await c.batchUpdate([{ id: 'b', data: { w: 1 } }]))[0].success, false); await c.createIndex('v'); eq(ids(await c.query({ v: 1 })), ['a']); await c.delete('b');
    }); eq((await c.getAll()).length, 1);
});

test('export, import, backup and restore', async () => {
    const db = await freshDb({ collections: ['c'] }), c = await db.getCollection('c'); await c.batchAdd([{ _id: 'a', d: new Date(1), t: 'é' }, { _id: 'b', m: new Map([[1, 2]]) }]); const p = await c.add({ x: 1 }, { permanent: true });
    const before = (await c.getAll()).sort(byId);
    for (const [format, password] of [['json', null], ['encrypted', 'pw']]) {
        const text = await db.export(format, password); ok(typeof text === 'string'); const to = await freshDb(); const out = await to.import(text, format, password); eq([out.collections, out.documents, out.skipped], [1, 3, 0]);
        const got = await (await to.getCollection('c')).getAll(); eq(got.sort(byId), before); eq((await to.import(text, format, password)).skipped, 3); eq(got.find(d => d._id === p)._permanent, true);
    }
    await rejects(db.export('nope'), 'INVALID_FORMAT'); await rejects(db.import('!!!'), 'IMPORT_PARSE_FAILED');
    const other = new L.LacertaDB(); for (const n of await lacerta.listDatabases()) await lacerta.dropDatabase(n);
    const src = await other.getDatabase(uid('bk'), { collections: ['c'] }); await (await src.getCollection('c')).add({ z: 1 }, { id: 'z' }); const backup = await other.createBackup(); await other.dropDatabase(src.name);
    const res = await other.restoreBackup(backup); eq([res.databases, res.documents], [1, 1]); eq((await (await (await other.getDatabase(src.name)).getCollection('c')).get('z')).z, 1); await other.close();
});

test('attachments', async () => {
    if (typeof navigator === 'undefined' || !navigator.storage || !navigator.storage.getDirectory) return 'skipped: no OPFS here';
    const c = await freshCollection(); const file = new File([new Uint8Array([1, 2, 3])], 'a.bin', { type: 'application/x' });
    const id = await c.add({ n: 1 }, { attachments: [file] }); const d = await c.get(id, { includeAttachments: true }); eq([d._attachments.length, d._attachments[0].name, [...d._attachments[0].data]], [1, 'a.bin', [1, 2, 3]]);
    await c.update(id, { n: 2 }); eq((await c.get(id, { includeAttachments: true }))._attachments.length, 1); eq((await c.get(id))._attachments, undefined); await c.delete(id);
});

test('migrations', async () => {
    if (typeof localStorage === 'undefined') return 'skipped: no localStorage here';
    const c = await freshCollection(); await c.batchAdd([{ _id: 'a', v: 1 }, { _id: 'b', v: 2 }]); const m = new L.MigrationManager(c.database);
    m.addMigration({ version: '1.1.0', name: 'x', up: d => (d.v === 1 ? { v: 10 } : null), down: d => (d.v === 10 ? { v: 1 } : null) });
    await quietly(() => m.runMigrations('1.1.0')); eq((await c.get('a')).v, 10); await quietly(() => m.rollback('1.0.0')); eq((await c.get('a')).v, 1);
});

test('databases can be listed, dropped and reopened', async () => {
    const name = uid('db'), [a, b] = await Promise.all([lacerta.getDatabase(name), lacerta.getDatabase(name)]); ok(a === b); await a.createCollection('c'); ok((await lacerta.listDatabases()).includes(name));
    a.quickStore.add('k', { v: 1 }); await lacerta.dropDatabase(name); const again = await lacerta.getDatabase(name); eq([again.listCollections(), again.quickStore.size], [[], 0]);
    await again.createCollection('c'); await again.clearAll(); eq(again.listCollections(), []); await again.close(); await again.close();
});

test('dropping one thing leaves the others alone', async () => {
    const name = uid('db'), other = `${name}_x`, a = await lacerta.getDatabase(name), b = await lacerta.getSecureDatabase(other, 'pin');
    await (await b.createCollection('c')).add({ _id: 'k', v: 1 }); await a.createCollection('c'); await b.close();
    const before = typeof localStorage === 'undefined' ? null : localStorage.getItem(`lacertadb_${other}_encryption`);
    await lacerta.dropDatabase(name); if (before !== null) eq(localStorage.getItem(`lacertadb_${other}_encryption`), before);
    const again = await lacerta.getSecureDatabase(other, 'pin'); eq((await (await again.getCollection('c')).get('k')).v, 1);
    ok(!(await lacerta.listDatabases()).some(n => n.endsWith('_idb')), 'made-up databases are listed');
});

test('clearAll also empties collections that were not used yet', async () => {
    const name = uid('db'); let db = await lacerta.getDatabase(name);
    for (const n of ['a', 'b']) { const c = await db.createCollection(n); await c.createIndex('v'); await c.batchAdd([{ _id: '1', v: 1 }, { _id: '2', v: 1 }]); }
    await db.close(); db = await lacerta.getDatabase(name); await db.getCollection('a'); await db.clearAll(); eq(db.listCollections(), []);
    for (const n of ['a', 'b']) { const c = await db.createCollection(n); eq([(await c.getAll()).length, c.metadata.length, Object.keys(await c.getIndexes())], [0, 0, []], n); }
    const c = await db.getCollection('a'); await c.add({ _id: '1' }); await db.dropCollection('a'); eq(db.listCollections(), ['b']); const d = await db.createCollection('a'); eq((await d.getAll()).length, 0);
});

// ======================== everything at once ========================

/** What has to hold at any time when nothing is going on. */
async function consistent(c, r) {
    const all = await c.getAll(); eq(c.metadata.length, all.length, 'count');
    const records = await request(c._db.transaction(c.name).objectStore(c.name).getAll()), kb = records.reduce((n, x) => n + x.packedData.byteLength / 1024, 0);
    ok(Math.abs(kb - c.metadata.sizeKB) < 0.01, `size ${c.metadata.sizeKB} instead of ${kb}`);
    const cached = []; for (const d of all) cached.push(await c.get(d._id)); eq(cached, all, 'cached documents');
    for (let k = 0; k < 25; k++) { const f = FILTERS(r); eq(ids((await c.query(f)).sort(byId)), ids(all.filter(d => L.queryEngine.evaluateSlow(d, f))), show(f)); }
    ok(Object.values(await c.verifyIndexes()).every(v => v.healthy), 'damaged index'); eq(c._indexManager._reserved.size ? [...c._indexManager._reserved.values()].reduce((n, m) => n + m.size, 0) : 0, 0, 'reservations left'); eq(c._locks._tails.size, 0, 'locks left');
}
for (const [kind, options, add, indexes] of [
    ['plain', {}, {}, INDEXES], ['compressed', {}, { compressed: true }, INDEXES], ['encrypted', { pin: '1234' }, {}, INDEXES], ['hashed index', {}, {}, [...INDEXES, ['s', { type: 'hash', hashed: true, name: 'hs' }]]], ['no index', {}, {}, []]
]) test(`a storm of concurrent operations leaves everything consistent (${kind})`, async () => {
    const r = rng(kind.length * 7), c = await freshCollection(options), id = () => 'd' + String(r.int(60)).padStart(5, '0');
    for (const [f, o] of [...indexes, ['key', { type: 'btree', unique: true }]]) await c.createIndex(f, o);
    for (let round = 0; round < 6; round++) {
        const doc = () => ({ ...randomDoc(r, r.int(1000)), key: r.int(80) }), ops = [];
        for (let k = 0; k < 60; k++) ops.push(r.pick([
            () => c.add({ _id: id(), ...doc() }, add), () => c.add(doc(), add), () => c.update(id(), doc()), () => c.update(id(), { n: r.int(50) }, r() < 0.2 ? { compressed: r() < 0.5 } : {}), () => c.upsert(id(), doc(), add), () => c.delete(id()),
            () => c.batchAdd([doc(), { _id: id(), ...doc() }, { _id: id(), ...doc() }], add), () => { const x = id(); return c.batchUpdate([{ id: x, data: doc() }, { id: id(), data: doc() }, { id: x, data: { n: 1 } }]); }, () => { const x = id(); return c.batchDelete([x, id(), x]); },
            () => c.query(FILTERS(r), { limit: 9, sort: { n: -1 } }), () => c.query(FILTERS(r)), () => c.get(id()), () => sleep(r.int(4)), () => c.flush()
        ])().catch(e => { if (!['DOCUMENT_NOT_FOUND', 'UNIQUE_CONSTRAINT_VIOLATION', 'TRANSACTION_FAILED'].includes(e.code)) throw e; }));
        if (round === 3) { ops.push(c.clear(r() < 0.5 ? { force: true } : {})); ops.push(c._indexManager.rebuildIndex('key')); }
        const failed = (await Promise.allSettled(ops)).find(o => o.status === 'rejected'); if (failed) throw failed.reason;
        await consistent(c, r);
    }
    const before = await c.getAll(), name = c.database.name; await c.database.close();
    const again = await (await lacerta.getDatabase(name, options)).getCollection('c'); eq(await again.getAll(), before, 'after reopening'); await again.indexesReady(); await consistent(again, r);
});

test('two tabs do not undo each other', async () => {
    for (const [options, extra] of [[{}, {}], [{}, { compressed: true }], [{ pin: 'x' }, {}]]) {
        const name = uid('db'), other = new L.LacertaDB(), a = await (await lacerta.getDatabase(name, { ...options, collections: ['c'] })).getCollection('c');
        await a.add({ _id: 'd', n: 0, pad: 'x'.repeat(500) }, extra); await a.flush(); await a.database.flush();
        const b = await (await other.getDatabase(name, options)).getCollection('c'); await b.get('d');
        await Promise.all(Array.from({ length: 12 }, (_, i) => (i % 2 ? a : b).update('d', { ['f' + i]: i })));
        a.clearCache(); const d = await a.get('d'); eq(Object.keys(d).filter(k => /^f/.test(k)).length, 12, show([options, extra])); await other.close();
    }
});

test('shared references and cycles survive where they are asked for', async () => {
    const own = new L.LacertaDB({ turboSerial: { deduplication: true } }), c = await (await own.getDatabase(uid('db'), { collections: ['c'] })).getCollection('c');
    const shared = { v: 1 }, doc = { _id: 'x', a: shared, b: shared }; doc.self = { back: shared }; doc.loop = [1]; doc.loop.push(doc.loop); await c.add(doc);
    for (let i = 0; i < 2; i++) { const d = await c.get('x'); ok(d.a === d.b && d.self.back === d.a && d.loop[1] === d.loop, 'references'); c.clearCache(); }
    const plain = await freshCollection(); await rejects(plain.add(doc), 'PACK_FAILED'); eq((await plain.getAll()).length, 0); await own.close();
});

// ======================== data written by older releases ========================

const bytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));
function revive(v) {
    if (Array.isArray(v)) return v.map(revive);
    if (v && typeof v === 'object') return '$bytes' in v ? bytes(v.$bytes) : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, revive(x)]));
    return v;
}
/** Recreate the IndexedDB databases of a fixture file under their original names. */
async function install(fixture) {
    for (const [name, stores] of Object.entries(fixture.databases)) {
        await lacerta.dropDatabase(name); const open = indexedDB.open(`lacertadb_${name}`, 1);
        open.onupgradeneeded = () => { for (const s in stores) { const st = open.result.createObjectStore(s, { keyPath: '_id' }); if (s !== '__meta') st.createIndex('modified', '_modified'); } };
        const db = await request(open), tx = db.transaction(Object.keys(stores), 'readwrite'); for (const s in stores) for (const rec of stores[s]) tx.objectStore(s).put(revive(rec)); await txDone(tx); db.close();
    }
}
test('a database written by 0.16.0 opens unchanged', async env => {
    const fixture = await env.fixture('v0.16.0.json'); if (!fixture) return 'skipped: no fixture'; await install(fixture);
    const want = fixture.expect, db = await lacerta.getDatabase('fix'), c = await db.getCollection('posts');
    eq(ids(await c.getAll()), want.ids); const d = await c.get('p003'); eq([d.title, d.when.getTime(), d.tags, [...d.bin]], want.p003); eq(c.metadata.length, want.ids.length); eq([db.quickStore.get('q').theme, db.quickStore.get('q').at.getTime()], ['dark', 7]); eq(db.settings.sizeLimitKB, want.sizeLimitKB);
    for (let pass = 0; pass < 2; pass++) { for (const [f, o, expected] of want.queries) eq(ids(await c.query(f, o)).sort(), expected, show(f)); await c.indexesReady(); c.clearCache(); }
    eq(Object.keys(await c.getIndexes()).sort(), want.indexes); await c.update('p003', { n: 1000 }); eq(ids(await c.query({ n: 1000 })), ['p003']);
    const s = await lacerta.getSecureDatabase('fixsec', want.pin); const sc = await s.getCollection('vault'); eq((await sc.getAll()).map(x => x.v), want.vault); eq(await s.getPrivateKey('w', 'aad'), 'the-key');
});

export async function runSuite(library, env = {}) {
    L = library; const results = []; env.fixture = env.fixture || (async () => null);
    for (const t of tests) {
        if (env.only && !t.name.toLowerCase().includes(env.only.toLowerCase())) continue;
        lacerta = new L.LacertaDB(); const start = performance.now(); let error = null, note;
        try { note = await t.fn(env); } catch (e) { error = e; }
        try { for (const n of await lacerta.listDatabases()) await lacerta.dropDatabase(n); } catch (e) { error = error || e; }
        const res = { name: t.name, ok: !error, note: typeof note === 'string' ? note : undefined, ms: Math.round(performance.now() - start), error: error && `${error.message}${error instanceof AssertionError ? '' : '\n' + (error.stack || '')}` + (error.originalError ? `\n  caused by: ${error.originalError.stack || error.originalError}` : '') };
        results.push(res); if (env.report) env.report(res);
    }
    return results;
}
