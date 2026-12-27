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

let L, lacerta, packed, seq = 0; // packed: every collection is, in this run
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
/** A collection 'c' in this tab and in another one. */
async function twoTabs(docs, indexes = [], options) {
    const a = await freshCollection(options), b = await (await new L.LacertaDB().getDatabase(a.database.name, { collections: ['c'], ...options })).getCollection('c');
    if (docs.length > 0) await a.batchAdd(docs);
    for (const [field, o] of indexes) await a.createIndex(field, o);
    return [a, b];
}
const request = r => new Promise((resolve, reject) => { r.onsuccess = () => resolve(r.result); r.onerror = () => reject(r.error); });
const txDone = tx => new Promise((resolve, reject) => { tx.oncomplete = resolve; tx.onabort = tx.onerror = () => reject(tx.error); });

// Past LacertaDB: its records, whichever way they are stored
const storeName = () => (packed ? 'c\0packed' : 'c');
const rawGet = (c, id) => c._store.get(id);
const rawPut = (c, record) => c._store.bring([record], () => false);
async function rawAll(c) { const all = []; for await (const records of c._store.snapshot()) all.push(...records); return all; }
/** What 0.16.0 does when it stores a document and an index: it knows neither marks nor packed collections. */
async function writeAs016(name, record, field) {
    let db = await request(indexedDB.open(`lacertadb_${name}`)); const { version } = db;
    if (!db.objectStoreNames.contains('c')) { db.close(); const open = indexedDB.open(`lacertadb_${name}`, version + 1); open.onupgradeneeded = () => open.result.createObjectStore('c', { keyPath: '_id' }).createIndex('modified', '_modified'); db = await request(open); }
    const tx = db.transaction(['c', '__meta'], 'readwrite'); tx.objectStore('c').put({ _created: 1, _modified: 1, ...record }); if (field) tx.objectStore('__meta').put({ _id: `idx\0${name}\0c\0${field}`, _blob: new Uint8Array(3) }); await txDone(tx); db.close();
}
/** How large the records of packed collections may get. It is a constant, so this is for all of them. */
const pageSize = (c, bytes) => Object.defineProperty(c._store._pages.constructor, 'MAX_BYTES', { get: () => bytes, configurable: true });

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

test('BTreeIndex walks in both directions, within any bounds and through changes', () => {
    const { BTreeIndex, _btreeCmp: cmp } = L, r = rng(21), tree = new BTreeIndex(), held = [];
    for (let i = 0; i < 1400; i++) { const k = r.int(900) * 2, id = 'd' + i; tree.insert(k, id); held.push([k, id]); }
    const all = held.sort((a, b) => a[0] - b[0] || cmp(a[1], b[1]));
    for (let n = 0; n < 200; n++) {
        const reverse = r() > 0.5, bounds = {}, lo = r.pick([-5, r.int(1800), r.int(1800), 1798]), hi = r.pick([5000, 1799, r.int(1800), r.int(1800), 0]);
        if (r() > 0.3) bounds[r.pick(['$gt', '$gte'])] = lo; if (r() > 0.3) bounds[r.pick(['$lt', '$lte'])] = hi;
        const inside = all.filter(([k]) => (bounds.$gt === undefined || k > bounds.$gt) && (bounds.$gte === undefined || k >= bounds.$gte) && (bounds.$lt === undefined || k < bounds.$lt) && (bounds.$lte === undefined || k <= bounds.$lte));
        const want = reverse ? inside.slice().sort((a, b) => b[0] - a[0] || cmp(a[1], b[1])) : inside, walk = tree.walk(reverse, bounds), got = [];
        for (let some; (some = tree.next(walk, 1 + r.int(300))).length > 0;) got.push(...some);
        eq(got, want.map(e => e[1]), `${show(bounds)} ${reverse}`);
    }
    const walk = tree.walk(false), first = tree.next(walk, 10); for (const [k, id] of held.slice(0, 40)) tree.remove(k, id); ok(first.length >= 10 && tree.next(walk, 1e9).length <= 1400 - first.length, 'changed in between');
    const one = new BTreeIndex(); for (let i = 0; i < 130000; i++) one.insert('x', i); eq([one.next(one.walk(true), 10).length, one.range('x', 'x').length], [130000, 130000], 'many documents under one key');
});

test('BTreeIndex takes objects of every kind as keys', () => {
    const odd = [Object.create(null), Object.create(null), { toString: 1 }, { toString: null }, {}, [1], () => 1], tree = new L.BTreeIndex(); odd.forEach((k, i) => tree.insert(k, i)); ok(tree.verify().healthy); eq(tree.size, odd.length);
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

test('GeoIndex copes with coordinates that are none', () => {
    const r = rng(33), { GeoIndex } = L, geo = new GeoIndex(), points = [], haversine = new GeoIndex();
    for (let i = 0; i < 1500; i++) { const p = { lat: 40 + r(), lng: 5 + r() }; if (i % 100 === 0) [p.lat, p.lng] = r.pick([[-120, 5], [40.5, 365.5], [40.5, -354.5], [700, 5], [p.lng, -p.lat * 9], [1e9, 1e9]]); points.push(p); geo.addPoint(p, i); }
    for (const at of [{ lat: 40.5, lng: 5.5 }, { lat: 40.5, lng: 365.5 }, points[7], points[100]]) for (const far of [500, 20000]) {
        const want = points.map((p, i) => [haversine._haversine(at, p), i]).filter(x => x[0] <= far).sort((a, b) => a[0] - b[0]).map(x => x[1]);
        eq(geo.findNear(at, far).sort(), want.sort(), show(at)); const again = GeoIndex.fromSerialized(geo.toSerializable()); eq(again.findNear(at, far).sort(), want.sort());
    }
    for (const b of [{ minLat: 40, maxLat: 40.2, minLng: 5, maxLng: 5.2 }, { minLat: 300, maxLat: 800, minLng: 0, maxLng: 10 }]) eq(geo.findWithin(b).sort(), points.map((p, i) => [p, i]).filter(([p]) => p.lat >= b.minLat && p.lat <= b.maxLat && p.lng >= b.minLng && p.lng <= b.maxLng).map(x => x[1]).sort());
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

test('getAll and export see one moment, however many documents there are', async () => {
    const c = await freshCollection(); await c.batchAdd(Array.from({ length: 2400 }, (_, i) => ({ _id: 'd' + String(i).padStart(5, '0'), v: 0 })));
    for (let v = 1; v <= 4; v++) {
        const all = c.getAll(), writing = c.batchUpdate(Array.from({ length: 2400 }, (_, i) => ({ id: 'd' + String(i).padStart(5, '0'), data: { v } }))); const docs = await all; eq([docs.length, new Set(docs.map(d => d.v)).size], [2400, 1]); await writing;
    }
    const all = c.getAll(); await c.clear({ force: true }); eq((await all).length, 2400); eq((await c.getAll()).length, 0);
});

test('upsert of a document that another tab has deleted', async () => {
    const name = uid('db'), other = new L.LacertaDB(), a = await (await lacerta.getDatabase(name, { collections: ['c'] })).getCollection('c'), b = await (await other.getDatabase(name, { collections: ['c'] })).getCollection('c');
    await a.upsert('s', { v: 1 }); await b.delete('s'); eq(await a.upsert('s', { w: 2 }), 's'); a.clearCache(); const d = await a.get('s'); eq([d.v, d.w], [undefined, 2]); await b.delete('s'); await rejects(a.update('s', {}), 'DOCUMENT_NOT_FOUND'); await rejects(a.get('s'), 'DOCUMENT_NOT_FOUND'); await other.close();
});

test('ids that are not strings', async () => {
    for (const options of [{}, { pin: '1' }]) {
        const c = await freshCollection(options), day = new Date(5); await c.createIndex('k');
        await c.add({ k: 1 }, { id: 5 }); await c.update(5, { k: 2 }); await c.upsert(5, { k: 3 }); await c.upsert(6, { k: 3 }); await c.upsert(6, { k: 4 }); await c.add({ k: 9 }, { id: day }); await c.add({ k: 9 }, { id: 's' });
        eq((await c.batchUpdate([{ id: 5, data: { k: 5 } }])).map(r => r.success), [true]); eq([(await c.get(5)).k, ids(await c.query({ k: 4 })), ids(await c.query({ k: { $gte: 4 } }))], [5, [6], [5, 6, 's', day]]);
        eq((await c.batchDelete([6, day, { id: 7 }, NaN, true])).map(r => r.success), [true, true, false, false, false]); await c.delete(5); eq([ids(await c.getAll()), c.metadata.length], [['s'], 1]); await c.add({}, { id: 1 }); await c.clear(); eq(await c.getAll(), []);
        await rejects(c.update(NaN, {}), 'DOCUMENT_NOT_FOUND'); await rejects(c.delete(undefined), 'DOCUMENT_NOT_FOUND');
    }
});

test('an object can be used again as soon as it has been passed on', async () => {
    const c = await freshCollection(); await c.createIndex('k'); await c.createIndex('b');
    const doc = { k: 0, b: new Uint8Array(1) }, work = []; for (let i = 1; i <= 3; i++) { doc.k = i; doc.b[0] = i; work.push(c.add(doc)); } work.push(c.createIndex('other')); doc.k = 99; doc.b[0] = 99; await Promise.all(work);
    for (let i = 1; i <= 3; i++) eq([(await c.query({ k: i })).length, (await c.query({ b: new Uint8Array([i]) })).length], [1, 1]); eq([(await c.query({ k: 99 })).length, (await c.query({ b: doc.b })).length], [0, 0]);
    const day = new Date(1), found = []; await c.batchAdd([1, 2, 3].map(n => ({ _id: 'd' + n, at: new Date(n) }))); for (let i = 0; i < 3; i++) { found.push(c.query({ at: day })); day.setTime(day.getTime() + 1); } eq((await Promise.all(found)).map(r => ids(r)), [['d1'], ['d2'], ['d3']]); eq(ids(await c.query({ at: new Date(2) })), ['d2']);
    const db = c.database, late = db.ensureCollection('late'), docs = [{ _id: 'x', v: 1 }], updates = { v: 2 }, filter = { v: 2 };
    const steps = [late.batchAdd(docs), late.add(docs[0], { id: 'y' }), late.upsert('z', updates), late.query(filter)]; docs[0].v = updates.v = filter.v = 7; docs.push({}); await Promise.all(steps); eq((await late.getAll()).map(d => d.v), [1, 1, 2]);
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

test('listeners can close, drop and destroy what they listen to', async () => {
    for (const event of ['beforeAdd', 'afterAdd']) for (const [what, act, stored] of [['close', c => c.database.close(), event === 'afterAdd'], ['destroy', c => c.destroy(), true], ['drop', c => c.database.dropCollection('c'), event === 'beforeAdd']]) {
        const c = await freshCollection(), { name } = c.database; await c.add({ _id: 'first' }); c.on(event, () => act(c));
        const adding = c.add({ _id: 'x' }); if (what === 'close' && event === 'beforeAdd') await rejects(adding, 'DATABASE_CLOSED'); else eq(await adding, 'x', what);
        const again = (await lacerta.getDatabase(name)).ensureCollection('c'), all = ids(await again.getAll()); eq([all.includes('x'), all.includes('first'), again.metadata.length], [stored, what !== 'drop', all.length], `${event} ${what}`);
    }
    const c = await freshCollection(); await c.batchAdd([{ _id: 'a' }, { _id: 'b' }]); let once = true; c.on('afterGet', () => { if (once) { once = false; return c.destroy(); } }); eq(ids(await c.query({ _id: { $in: ['a', 'b'] } })), ['a', 'b']); eq(ids(await c.getAll()), ['a', 'b']);
});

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

test('$near orders by distance whatever else is in the query', async () => {
    const r = rng(8), { plain, indexed, docs } = await twins(r, 400, [['pos', { type: 'geo' }], ['cat', { type: 'hash' }], ['n', {}]]), only = await twins(rng(8), 400, [['cat', { type: 'hash' }]]);
    const near = { pos: { $near: { coordinates: { lat: 47, lng: 7 }, maxDistance: 90000 } } }, some = { _id: { $in: docs.slice(0, 150).map(d => d._id) } };
    const distance = d => { const x = Math.PI / 180, h = Math.sin((d.pos.lat - 47) * x / 2) ** 2 + Math.cos(47 * x) * Math.cos(d.pos.lat * x) * Math.sin((d.pos.lng - 7) * x / 2) ** 2; return Math.asin(Math.sqrt(h)); };
    for (const f of [{ ...near, ...some }, { ...some, ...near }, { cat: 'c1', ...near }, { n: { $gte: 10 }, ...near }, { $and: [near, { cat: 'c2' }] }, { $and: [some, near] }, { cat: 'c3', $and: [{ n: { $lt: 40 } }, near] }]) for (const limit of [undefined, 4]) {
        const want = ids((await plain.getAll()).filter(d => L.queryEngine.evaluateSlow(d, f)).sort((a, b) => distance(a) - distance(b))).slice(0, limit); ok(want.length > 3);
        for (const c of [plain, indexed, only.indexed]) eq(ids(await c.query(f, { limit })), want, show(f));
        for (const c of [plain, indexed]) eq(ids(await c.aggregate([{ $match: near }, { $match: some }, { $limit: 5 }])), ids(await plain.query({ ...near, ...some }, { limit: 5 })), 'aggregate');
    }
});

test('a range on an array field finds the same with an index', async () => {
    const c = await freshCollection(); await c.batchAdd([{ _id: 'a', v: [1, 9] }, { _id: 'b', v: 5 }, { _id: 'c', v: [4, 6] }, { _id: 'd', v: [9] }, { _id: 'e', v: [] }, { _id: 'f', v: [1, 2, 3] }]);
    const filters = [{ v: { $gt: 3, $lt: 7 } }, { v: { $gte: 3, $lte: 3 } }, { v: { $gt: 2 } }, { v: { $lt: 2 } }, { $and: [{ v: { $gt: 3 } }, { v: { $lt: 7 } }] }], scan = []; for (const f of filters) scan.push(ids(await c.query(f)));
    eq(scan[0], ['a', 'b', 'c']); await c.createIndex('v'); c.clearCache(); for (const [i, f] of filters.entries()) eq(ids(await c.query(f)), scan[i], show(f));
});

test('a text index splits every text of a list like the scan does', async () => {
    const c = await freshCollection(); await c.batchAdd([{ _id: 'a', t: ['a_b café', "rock'n'roll x"] }, { _id: 'b', t: ["don't", '日本語'] }, { _id: 'c', t: 'don t' }, { _id: 'd', t: ['1.5 kg', 'é'] }]);
    const words = ['a_b', "don't", 'don', 'roll', "rock'n'roll", 'café', '1.5', 'kg', 'é', '日本語'], scan = []; for (const w of words) scan.push(ids(await c.query({ t: { $search: w } })));
    await c.createIndex('t', { type: 'text' }); c.clearCache(); for (const [i, w] of words.entries()) eq(ids((await c.query({ t: { $search: w } })).sort(byId)), scan[i], w);
    await c.update('a', { t: 'plain' }); eq(ids(await c.query({ t: { $search: 'café' } })), []); ok((await c.verifyIndexes()).t.healthy);
});

test('$near across the 180th meridian', async () => {
    const r = rng(5), c = await freshCollection();
    await c.batchAdd(Array.from({ length: 900 }, (_, i) => ({ _id: 'd' + i, pos: { lat: -17 + r(), lng: (i % 2 ? 179.5 : -180) + r() * 0.5 } })));
    const f = { pos: { $near: { coordinates: { lat: -16.5, lng: 179.9 }, maxDistance: 30000 } } };
    const scan = ids(await c.query(f)); await c.createIndex('pos', { type: 'geo' }); c.clearCache(); eq(ids(await c.query(f)), scan);
    ok(scan.some(id => id[1] && +id.slice(1) % 2 === 0) && scan.some(id => +id.slice(1) % 2 === 1));
});

test('queries are right about documents that another tab has changed', async () => {
    const [a, b] = await twoTabs([{ _id: 'd', k: 0, t: 'red fox', p: { lat: 0, lng: 0 } }, { _id: 'e', k: 1, t: 'blue dog', p: { lat: 0, lng: 1 } }, { _id: 'f', k: 2, t: 'grey cat', p: { lat: 0, lng: 2 } }], [['k'], ['t', { type: 'text' }], ['p', { type: 'geo' }]]);
    const near = () => a.query({ p: { $near: { coordinates: { lat: 0, lng: 0 }, maxDistance: 1e6 } } }), search = w => a.query({ t: { $search: w } }), first = async (k, limit) => { a.clearCache(); return ids(await a.query({}, { sort: { k }, limit })); };
    await b.update('d', { k: 9, t: 'green owl', p: { lat: 0, lng: 3 } });          // this tab only reads
    eq([await first(1, 1), await first(1, 2), await first(-1, 1), await first(-1, 5)], [['e'], ['e', 'f'], ['d'], ['d', 'f', 'e']]); eq([ids(await search('red')), ids(await near())], [[], ['e', 'f', 'd']]); eq((await a.query({ _id: { $in: ['d', 'e'] } })).map(d => d.k), [9, 1]);
    await b.update('d', { k: 3 }); await a.update('d', { k: 5, t: 'gray owl', p: { lat: 0, lng: 4 } }); // and writes
    eq(ids(await a.query({ k: { $gte: 0 } })), ['d', 'e', 'f']); eq(ids(await a.query({ k: { $gte: 0 } }, { limit: 2 })), ['d', 'e']); eq([await first(1, 10), await first(-1, 2)], [['e', 'f', 'd'], ['d', 'f']]); eq([ids(await search('red')), ids(await search('green')), ids(await search('gray'))], [[], [], ['d']]); eq(ids(await near()), ['e', 'f', 'd']);
    eq(await a.aggregate([{ $match: { k: { $gte: 0 } } }, { $group: { _id: null, n: { $sum: 1 } } }]), [{ _id: null, n: 3 }]);
    await b.update('e', { t: 'pink cat' }); await a.delete('e'); eq(ids(await search('blue')), []); await a.add({ _id: 'w', t: 'white cow' }); eq([ids(await search('blue')), ids(await search('white'))], [[], ['w']]);
    await b.delete('d'); eq(await a.query({ _id: 'd' }), []); await a.upsert('d', { k: 7 }); eq(ids(await a.query({ k: { $gte: 0 } })), ['d', 'f']); await rejects(async () => { await b.delete('f'); a.clearCache(); await a.get('f'); }, 'DOCUMENT_NOT_FOUND');
    await b.add({ _id: 'n', k: -5 }); eq([await first(1, 2), await first(-1, 9)], [['w', 'n'], ['d', 'n', 'w']], 'the first of all, one of which only the other tab knows'); await b.database.close();
});

test('an update does not undo what another tab does in between, even if its transaction is repeated', async () => {
    const options = { pin: '1' }, [a, b] = await twoTabs([{ _id: 'd', x: 0, y: 0 }], [], options), { _db: db } = a, { transaction } = db; let n = 0;
    db.transaction = function (names, mode) {
        const tx = transaction.apply(this, arguments); if (mode !== 'readwrite' || ![].concat(names).includes(storeName()) || n++ > 0) return tx;
        const { objectStore } = tx; tx.commit = undefined; tx.objectStore = name => { const store = objectStore.call(tx, name), method = packed ? 'openCursor' : 'get', read = store[method]; if (name === storeName()) store[method] = (...args) => { const r = read.apply(store, args); r.addEventListener('success', () => tx.abort()); return r; }; return store; }; return tx;
    };
    const { _store: store } = a, { write } = store; store.write = async function () { store.write = write; await b.update('d', { y: 1 }); return write.apply(this, arguments); };
    await a.update('d', { x: 1 }); ok(n > 1, 'nothing was repeated'); a.clearCache(); const { x, y } = await a.get('d'); eq([x, y], [1, 1]); await b.database.close();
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

test('skip and limit are taken as numbers', async () => {
    const c = await freshCollection(); await c.batchAdd(Array.from({ length: 40 }, (_, i) => ({ _id: 'd' + (10 + i), i }))); await c.createIndex('i'); const all = ids(await c.getAll());
    for (const f of [{}, { i: { $gte: 0 } }]) for (const sort of [undefined, { i: 1 }]) {
        const q = o => c.query(f, { sort, ...o }).then(ids);
        eq(await q({ skip: '5', limit: '10' }), all.slice(5, 15)); eq(await q({ skip: 1.5, limit: 2.5 }), all.slice(1, 3)); eq(await q({ limit: 0.5 }), []); for (const none of [0, -1, null, NaN, 'x', undefined, Infinity]) eq((await q({ limit: none, skip: none === Infinity ? 0 : none })).length, 40, String(none));
    }
    eq([(await c.getAll({ limit: '3' })).length, (await c.getAll({ limit: 2.9 })).length, (await c.getAll({ limit: 0 })).length], [3, 2, 40]); eq(ids(await c.aggregate([{ $skip: '2' }, { $limit: '2' }])), all.slice(2, 4));
});

test('changing a filter while the query runs does not change the query', async () => {
    const c = await freshCollection(); await c.batchAdd(Array.from({ length: 20 }, (_, i) => ({ _id: 'd' + (10 + i), i, k: i % 2 }))); await c.createIndex('k');
    for (const make of [() => ({ k: 1, i: { $lt: 10 } }), () => ({ i: { $in: [1, 3] } })]) {
        const f = make(), o = { projection: { i: 1 } }, running = c.query(f, o); f.k = 0; if (f.i.$in) f.i.$in.length = 0; else f.i.$lt = 0; o.projection.k = 1; delete o.projection.i;
        const got = await running; c.clearCache(); eq(got, await c.query(make(), { projection: { i: 1 } })); ok(got.length > 1); eq((await c.query(make(), { projection: { i: 1 } })).length, got.length);
    }
});

test('a query that has to look at many documents does so in few steps', async () => {
    const c = await freshCollection(); await c.batchAdd(Array.from({ length: 4000 }, (_, i) => ({ _id: 'd' + String(i).padStart(5, '0'), g: i < 3000 ? 1 : 2, i, rare: i === 2999 }))); await c.createIndex('g'); await c.createIndex('i'); c.clearCache();
    let reads = 0; const real = c._store.getMany; c._store.getMany = function (keys) { reads++; return real.call(this, keys); };
    eq((await c.query({ g: 2, rare: false }, { limit: 1 })).length, 1); ok(reads === 1, `${reads} reads`); eq((await c.query({ g: 2, rare: true }, { limit: 1 })).length, 0); ok(reads < 9, `${reads} reads`);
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

test('text and geo indexes cannot be hashed', async () => {
    const c = await freshCollection(); await c.add({ t: 'red fox' }); for (const type of ['text', 'geo']) { await rejects(c.createIndex('t', { type, hashed: true }), 'INVALID_INDEX'); await rejects(c.database.ensureCollection('d').createIndex('t', { type, hashed: true }), 'INVALID_INDEX'); }
    await c.createIndex('t', { type: 'text' }); eq((await c.query({ t: { $search: 'fox' } })).length, 1);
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

test('no duplicate slips past a unique index that is created or rebuilt at the same time', async () => {
    for (const [kind, options, write] of [
        ['update', {}, c => c.update('b', { k: 1 })], ['encrypted update', { pin: '1' }, c => c.update('b', { k: 1 })], ['compressed update', {}, c => c.update('b', { k: 1, p: 'x'.repeat(4000) }, { compressed: true })],
        ['add', {}, c => c.add({ k: 1 })], ['compressed add', {}, c => c.batchAdd([{ k: 1, p: 'x'.repeat(4000) }], { compressed: true }).then(([r]) => { if (!r.success) throw Object.assign(new Error(r.error), { code: 'UNIQUE_CONSTRAINT_VIOLATION' }); })]
    ]) for (const start of ['create', 'rebuild']) for (let gap = 0; gap < 12; gap += kind.includes('ed ') ? 1 : 2) {
        const c = await freshCollection(options); await c.batchAdd([{ _id: 'a', k: 1 }, { _id: 'b', k: 2 }]); if (start === 'rebuild') await c.createIndex('k', { unique: true });
        const writing = write(c).then(() => null, e => e); for (let i = 0; i < gap; i++) await (i % 4 ? null : sleep(0));
        const failed = [await quietly(() => (start === 'create' ? c.createIndex('k', { unique: true }) : c._indexManager.rebuildIndex('k')).then(() => null, e => e)), await writing]; ok(failed.filter(Boolean).every(e => e.code === 'UNIQUE_CONSTRAINT_VIOLATION'), String(failed));
        const twice = (await c.getAll()).filter(d => d.k === 1).length; ok(failed[0] ? twice === 2 : twice === 1, `${kind}, ${start}, ${gap}: ${twice} with the value, ${failed}`); if (!failed[0]) await rejects(c.add({ k: 1 }), 'UNIQUE_CONSTRAINT_VIOLATION', kind);
    }
});

test('a hashed index created beside an update never holds the plain value', async () => {
    for (let gap = 0; gap < 10; gap++) for (const type of ['hash', 'btree']) {
        const c = await freshCollection(); await c.batchAdd([{ _id: 'a', k: 1 }, { _id: 'b', k: 2 }]); const writing = c.update('a', { k: 3 }); for (let i = 0; i < gap; i++) await (i % 3 ? null : sleep(0));
        await c.createIndex('k', { type, hashed: true }); await writing; eq([ids(await c.query({ k: 3 })), ids(await c.query({ k: 1 }))], [['a'], []], `gap ${gap}`); await c.update('a', { k: 4 }); eq(ids(await c.query({ k: 3 })), []); eq(c._indexManager._indexData.get('k').size, 2);
    }
});

test('values that cannot be compared do not stop index building', async () => {
    const c = await freshCollection(), odd = () => Object.assign(Object.create(null), { x: 1 }); await c.batchAdd([{ _id: 'a', g: odd(), k: 1 }, { _id: 'b', g: { toString: 1 }, k: 2 }, { _id: 'c', g: odd(), k: 3 }]);
    await quietly(async () => { await c.createIndex('g').catch(() => {}); await c.createIndex('k', { unique: true }); await c.add({ g: odd(), k: 4 }); await c.indexesReady(); }); eq([(await c.query({ k: 4 })).length, (await c.getAll()).length], [1, 4]);
    // an index whose structure fails is reported, and the ones after it are built
    const real = L.BTreeIndex.prototype.insert; L.BTreeIndex.prototype.insert = function (k, id) { if (k === 'boom') throw new Error('boom'); return real.call(this, k, id); };
    try {
        await c.batchAdd(Array.from({ length: 1500 }, (_, i) => ({ z: i })));
        for (const late of [true, false]) await quietly(async () => { const building = c.createIndex('z'); while (!c._indexManager._jobs.length) await null; const adding = late && c.add({ z: 'boom' }); await rejects(building); await adding; await c.createIndex('i' + late); eq(Object.keys(await c.getIndexes()).includes('z'), false); });
    } finally { L.BTreeIndex.prototype.insert = real; }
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
    const abortNext = () => { db.transaction = (...args) => { const tx = real.apply(db, args); if (args[1] === 'readwrite') { delete db.transaction; aborted++; Object.defineProperty(tx, 'commit', { value: undefined }); const s = tx.objectStore(storeName()); s.get('x').onsuccess = () => { s.get('x').onsuccess = () => { s.get('x').onsuccess = () => tx.abort(); }; }; } return tx; }; };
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

/** What another tab finds: indexes that say the same as the documents. */
async function indexesTrue(name, what, options) {
    const l = new L.LacertaDB(), c = await (await l.getDatabase(name, options)).getCollection('c'); await c.indexesReady(); const all = await c.getAll();
    for (const [index, { fieldPath }] of Object.entries(await c.getIndexes())) for (const v of new Set(all.map(d => d[fieldPath]).filter(x => x !== undefined))) {
        const found = c._indexManager._indexData.get(index).find(v); eq(found.slice().sort(), ids(all.filter(d => d[fieldPath] === v)), `${what}: index ${index}, ${v}`);
    }
    const rebuilt = c._indexManager._dirtyIndexes.size; await l.close(); return rebuilt;
}
test('indexes are right again at the next start after two tabs have written', async () => {
    const pause = c => c._indexManager.flushPersistence();
    for (const [what, act] of Object.entries({
        'both, then close': async (a, b) => { await a.add({ k: 1, u: 'a' }); await b.add({ k: 1, u: 'b' }); await a.database.close(); await b.database.close(); },
        'the other order': async (a, b) => { await a.add({ k: 1, u: 'a' }); await b.add({ k: 1, u: 'b' }); await b.database.close(); await a.database.close(); },
        'one after the other': async (a, b) => { await a.add({ k: 1, u: 'a' }); await pause(a); await b.add({ k: 1, u: 'b' }); await pause(b); await a.add({ k: 1, u: 'c' }); await pause(a); },
        'one saves, both crash': async (a, b) => { await a.add({ k: 1, u: 'a' }); await b.add({ k: 1, u: 'b' }); await pause(b); },
        'one crashes, the other saves much later': async (a, b) => { await a.add({ k: 1, u: 'a' }); a._indexManager._persistNow = () => Promise.resolve(); await sleep(260); await b.add({ k: 1, u: 'b' }); await pause(b); },
        'one crashes after it has replaced an index by the same': async (a, b) => { a._indexManager._persistNow = () => Promise.resolve(); await a.update('3', { z: 1 }); await a.dropIndex('k'); await a.update('0', { k: 5 }); await a.createIndex('k'); await a.update('4', { z: 1 }); await b.update('1', { k: 5 }); await pause(b); },
        'one crashes right after a write that no index hears of and one that does': async a => { a._indexManager._persistNow = () => Promise.resolve(); await a.update('0', { z: 1 }); await a.update('1', { k: 5 }); },
        'one saves between two writes, and crashes': async a => { await a.update('0', { k: 5 }); await pause(a); a._indexManager._persistNow = () => Promise.resolve(); await a.update('1', { k: 5 }); },
        'an update by each': async (a, b) => { await a.update('0', { k: 5 }); await b.update('1', { k: 5 }); await pause(a); await a.update('2', { k: 5 }); await pause(b); await pause(a); },
        'one does not know the index': async (a, b) => { await a.createIndex('n'); await b.add({ n: 7, u: 'b' }); await pause(b); await a.add({ n: 7, u: 'a' }); await pause(a); await b.update('0', { n: 7 }); await pause(b); },
        'an index created while the other writes': async (a, b) => { const some = Array.from({ length: 12 }, (_, i) => b.add({ n: i % 3, u: 'w' + i }).then(() => sleep(i), e => e)); await a.createIndex('n'); await Promise.all(some); await pause(a); },
        'an index replaced by one tab': async (a, b) => { await a.dropIndex('k'); await a.createIndex('n', { name: 'k' }); await b.add({ k: 1, n: 1, u: 'b' }); await pause(b); await a.add({ k: 2, n: 2, u: 'a' }); await pause(a); },
        'deleted by the other': async (a, b) => { await b.delete('0'); await a.update('1', { k: 9 }); await pause(a); await pause(b); },
        'emptied by the other': async (a, b) => { await b.clear({ force: true }); await a.add({ k: 9, u: 'z' }); await pause(a); await pause(b); },
        'dropped by the other, which starts over': async (a, b) => { await a.update('1', { k: 9 }); await b.database.dropCollection('c'); const c = await (await b.database.createCollection('c')).init(); await c.createIndex('k'); await a.add({ k: 1, u: 'late' }); await pause(c); }
    })) for (const options of [{}, { pin: '1' }]) {
        const name = uid('db'), [first, second] = [new L.LacertaDB(), new L.LacertaDB()], open = async l => { const c = await (await l.getDatabase(name, { collections: ['c'], ...options })).getCollection('c'); await c.indexesReady(); return c; };
        const a = await open(first); await a.createIndex('k'); await a.createIndex('u', { unique: true }); await a.batchAdd(Array.from({ length: 6 }, (_, i) => ({ _id: String(i), k: i % 2, n: i, u: i }))); await a.database.flush();
        await act(a, await open(second)); crash(first); crash(second); await indexesTrue(name, what, options); eq(await indexesTrue(name, what, options), 0, `${what}: saved again`);
    }
});

test('indexes stay right whatever two tabs do, in any order and at any pace', async () => {
    const expected = ['DOCUMENT_NOT_FOUND', 'INDEX_EXISTS', 'INDEX_NOT_FOUND'];
    for (let seed = 1; seed <= (globalThis.SEEDS || 6); seed++) {
        const r = rng(seed), name = uid('db'), tabs = [], gone = new Set(), log = [];
        const open = async i => { const l = new L.LacertaDB(); tabs[i] = { l, c: await (await l.getDatabase(name, { collections: ['c'] })).getCollection('c'), running: null }; };
        await open(0); await tabs[0].c.createIndex('k'); await tabs[0].c.batchAdd(Array.from({ length: 8 }, (_, i) => ({ _id: 'd' + i, k: i % 3, m: i }))); await tabs[0].c.database.flush(); await open(1);
        for (let n = 1; n <= 40; n++) {
            const i = r.int(2), tab = tabs[i], { c, l } = tab, id = 'd' + r.int(12), k = r.int(3);
            const [what, act] = r.pick([
                ['upsert', () => c.upsert(id, { k, m: n })], ['add', () => c.add({ k, m: n })], ['touch', () => c.upsert(id, { x: n })], ['delete', () => c.delete(id)],
                ['save', () => c._indexManager.flushPersistence()], ['wait', () => sleep(r.pick([1, 5, 260, 260]))], ['clear', () => (r() < 0.2 ? c.clear({ force: true }) : null)],
                ['index', () => c.createIndex('m')], ['drop', () => c.dropIndex('m')], ['rebuild', () => c._indexManager.rebuildIndex('k')],
                ['crash', () => { gone.add(l); crash(l); return open(i); }], ['reload', async () => { gone.add(l); await l.close(); await open(i); }]
            ]);
            log.push(i + what);
            const running = Promise.resolve(act()).catch(e => { if (!expected.includes(e.code) && !(gone.has(l) && e.code === 'DATABASE_CLOSED')) throw new Error(`seed ${seed}, ${log.join(' ')}: ${e.stack}`); });
            if (gone.has(l) || r() < 0.7) await running; else tab.running = running;
            if (n % 10 === 0) { await Promise.all(tabs.map(t => t.running)); await sleep(r.pick([0, 0, 260])); await indexesTrue(name, `seed ${seed}: ${log.join(' ')}`); }
        }
        for (const { l } of tabs) crash(l);
    }
});

test('indexes created and dropped one after the other are saved', async () => {
    const name = uid('db'), c = await (await lacerta.getDatabase(name, { collections: ['c'] })).getCollection('c'); for (const field of ['a', 'b', 'c', 'd']) await c.createIndex(field); await c.batchAdd([{ a: 1, b: 2, c: 3 }, { a: 1 }]); await c.dropIndex('b'); await c.dropIndex('d'); await c.createIndex('e'); await c.add({ a: 1, e: 1 }); await c.database.flush();
    eq(await indexesTrue(name, 'after each'), 0, 'nothing had to be rebuilt');
});

test('what is kept about indexes goes when a collection has none any more', async () => {
    const kept = async (name, [from, to]) => { const l = new L.LacertaDB(), db = await l.getDatabase(name), n = await request(db._db.transaction('__meta').objectStore('__meta').count(IDBKeyRange.bound(from, to))); await l.close(); return n; };
    const use = async name => { const l = new L.LacertaDB(), c = (await l.getDatabase(name)).ensureCollection('c'); await c.add({ k: 1 }); await sleep(260); await l.close(); };
    const a = await freshCollection(), { name } = a.database, { IndexManager } = L; await a.createIndex('k'); const b = (await new L.LacertaDB().getDatabase(name)).ensureCollection('c'); await b.add({ k: 2 }); await a.database.dropCollection('c'); await b.add({ k: 3 }); await a.database.close(); await b.database.close();
    for (let i = 0; i < 4; i++) await use(name); ok(await kept(name, IndexManager.markRange(name, 'c')) <= 2, 'the marks have piled up');
    // 0.16 drops a collection without knowing of all that belongs to its indexes
    const db = await lacerta.getDatabase(name), c = db.ensureCollection('c'); await c.createIndex('k'); await c.add({ k: 4 }); await c.flush(); await request(db._db.transaction('__meta', 'readwrite').objectStore('__meta').delete(c._indexManager._metaKey())); await db.close(); eq(await kept(name, IndexManager.blobRange(name, 'c')), 1);
    for (let i = 0; i < 3; i++) await use(name); eq(await kept(name, IndexManager.blobRange(name, 'c')), 0); ok(await kept(name, IndexManager.markRange(name, 'c')) <= 1, 'the marks have piled up');
    // or the last of them
    const last = await lacerta.getDatabase(name), d = last.ensureCollection('c'), meta = act => request(act(last._db.transaction('__meta', 'readwrite').objectStore('__meta'))); await d.createIndex('k'); await d.add({ k: 5 }); await d.flush(); const records = [await meta(s => s.get(IndexManager.savedKey(name, 'c'))), ...await meta(s => s.getAll(IDBKeyRange.bound(...IndexManager.blobRange(name, 'c'))))]; eq(records.length, 2);
    await d.dropIndex('k'); await d.flush(); for (const record of records) await meta(s => s.put(record)); await last.close(); for (let i = 0; i < 3; i++) await use(name); eq(await kept(name, IndexManager.blobRange(name, 'c')), 0); ok(await kept(name, IndexManager.markRange(name, 'c')) <= 1, 'the marks have piled up');
});

test('one tab that writes, and one that reads, keep the saved indexes', async () => {
    const name = uid('db'), other = new L.LacertaDB(), a = await (await lacerta.getDatabase(name, { collections: ['c'] })).getCollection('c'); await a.createIndex('k'); await a.add({ k: 1 }); await a.database.flush();
    const b = await (await other.getDatabase(name)).getCollection('c'); await b.indexesReady(); eq((await b.query({ k: 1 })).length, 1);
    for (let i = 0; i < 3; i++) { await a.add({ k: i }); await a.update((await a.getAll())[0]._id, { x: i }); await a.flush(); await b.flush(); } await b.clearCache(); await b.getAll(); await other.close(); await a.database.close();
    const c = await (await lacerta.getDatabase(name)).getCollection('c'); eq(c._indexManager.state('k'), 'restoring', 'should not be built again'); await c.indexesReady(); eq((await c.query({ k: 1 })).length, 2);
});

test('a database deleted and created again in another tab is another one', async () => {
    const [a, b] = await twoTabs([{ _id: 'secret' }]), { name } = a.database, other = b.database; await b.get('secret'); other.quickStore.add('token', { v: 1 }); await other.flush();
    await a.database.createCollection('x'); eq(other._db, null, 'this tab has no connection that would tell'); await lacerta.dropDatabase(name); const again = await lacerta.getDatabase(name); await again.createCollection('c'); await again.createCollection('y');
    await rejects(b.get('secret'), 'DATABASE_CLOSED'); ok(other.closed); await rejects(b.add({}), 'DATABASE_CLOSED'); await rejects(async () => other.quickStore.add('a', { v: 1 }), 'DATABASE_CLOSED'); eq(ids(await (await again.getCollection('c')).getAll()), []); await again.close(); eq((await lacerta.getDatabase(name)).quickStore.size, 0);
    const tab = new L.LacertaDB(), gone = uid('db'); await tab.getDatabase(gone); await (await lacerta.getDatabase(gone)).close(); await lacerta.dropDatabase(gone); await sleep(20); ok(!(await tab.listDatabases()).includes(gone)); await quietly(() => tab.createBackup()); if (indexedDB.databases) ok(!(await indexedDB.databases()).some(d => d.name === `lacertadb_${gone}`), 'a backup has brought it back'); await tab.close();
    // also if that is only found out while closing
    const [c, d] = await twoTabs([{ _id: '1' }]), { name: reused } = c.database; await d.add({ _id: '2' }); d.database.quickStore.add('old', { v: 1 }); await c.database.createCollection('x'); eq(d.database._db, null); await lacerta.dropDatabase(reused); const next = await lacerta.getDatabase(reused); await quietly(() => d.database.close().catch(() => {})); await next.close(); const { quickStore, metadata } = await lacerta.getDatabase(reused); eq([quickStore.size, Object.keys(metadata.collections)], [0, []]);
});

test('whatever saves something says that the database was deleted', async () => {
    for (const act of [c => c.flush(), c => c.database.quickStore.clear(), c => c.database.updateSettings({ sizeLimitKB: 1e6 }), c => c.database.clearAll()]) {
        const [a, b] = await twoTabs([{ _id: '1' }]), { name } = a.database; await b.add({ _id: '2' }); await a.database.createCollection('x'); b.database.quickStore.add('k', { v: 1 }); b._metadata._dirty = true; await lacerta.dropDatabase(name); const knows = b.database.closed; await quietly(async () => { const code = await (async () => act(b))().then(() => null, e => e.code); if (code !== null || !knows) eq(code, 'DATABASE_CLOSED'); }); ok(!(await lacerta.listDatabases()).includes(name));
    }
    const [a, b] = await twoTabs([{ _id: '1' }]), adding = b.batchAdd(Array.from({ length: 500 }, (_, i) => ({ i }))).catch(() => {}), flushing = b.flush().then(() => null, e => e.code); await quietly(async () => { await lacerta.dropDatabase(a.database.name); ok([null, 'DATABASE_CLOSED'].includes(await flushing), await flushing); await adding; });
});

test('a database of an older version that is deleted while it is opened is another one', async () => {
    const db = await freshDb(), { name } = db; await (await db.createCollection('old')).add({}); await db.close();
    const raw = await request(indexedDB.open(`lacertadb_${name}`)), tx = raw.transaction('__meta', 'readwrite'); tx.objectStore('__meta').delete(`identity_${name}`); await txDone(tx); const { version } = raw; raw.close(); const { _identify } = L.Database.prototype; let n = 0;
    L.Database.prototype._identify = async function () { if (n++ === 0) { (await request(indexedDB.open(`lacertadb_${name}`, version + 1))).close(); await request(indexedDB.deleteDatabase(`lacertadb_${name}`)); } return _identify.call(this); };
    try { const next = await lacerta.getDatabase(name); eq(n, 1); eq(next.listCollections(), []); await next.close(); } finally { L.Database.prototype._identify = _identify; } eq((await lacerta.getDatabase(name)).listCollections(), []);
});

test('getAll() returns one state also if the browser aborts it in the middle', async () => {
    const c = await freshCollection(), docs = Array.from({ length: 6000 }, (_, i) => ({ _id: String(10000 + i) })); await c.batchAdd(docs); const { getAll } = IDBObjectStore.prototype, { _db: db } = c; let n = 0;
    IDBObjectStore.prototype.getAll = function (...args) { const r = getAll.apply(this, args); if (this.name === storeName() && ++n === 4) { this.transaction.abort(); db.transaction(storeName(), 'readwrite').objectStore(storeName()).delete(IDBKeyRange.upperBound('11500')); } return r; };
    try { const found = ids(await c.getAll()); ok(n > 4); ok(found.length > 3000 && found.length < 6000, `${found.length} documents`); eq(found, ids(await c.getAll())); eq(found, ids(docs).slice(-found.length)); } finally { IDBObjectStore.prototype.getAll = getAll; }
});

test('databases from when every collection had its own are taken over, and those of others left alone', async () => {
    const name = uid('app'), collections = ['notes', 'empty', 'users', 'other'], create = (db, version, store, options, fill) => new Promise((resolve, reject) => { const r = indexedDB.open(db, version); r.onupgradeneeded = () => fill(r.result.createObjectStore(store, options)); r.onsuccess = () => { r.result.close(); resolve(); }; r.onerror = () => reject(r.error); }), exists = async db => { let was = true; const r = indexedDB.open(db); r.onupgradeneeded = () => { was = false; r.transaction.abort(); }; await request(r).then(x => x.close(), () => {}); return was; };
    let db = await lacerta.getDatabase(name, { collections }); const c = await db.getCollection('notes'); await c.add({ _id: 'new', v: 1 }); const record = await rawGet(c, 'new'); await db.close(); if (typeof localStorage !== 'undefined') localStorage.removeItem(`lacertadb_${name}_consolidated`);
    const legacy = docs => store => { store.createIndex('modified', '_modified', { unique: false }); for (const _id of docs) store.put({ ...record, _id }); };
    await create(`${name}_notes`, 1, 'documents', { keyPath: '_id' }, legacy(['old', 'new'])); await create(`${name}_empty`, 1, 'documents', { keyPath: '_id' }, legacy([])); await create(`${name}_users`, 3, 'documents', { keyPath: '_id' }, legacy(['x'])); await create(`${name}_other`, 1, 'things', { autoIncrement: true }, store => store.put({}));
    await quietly(async () => { db = await lacerta.getDatabase(name); }); eq(ids(await (await db.getCollection('notes')).getAll()), ['new', 'old']); eq((await (await db.getCollection('users')).getAll()).length, 0); eq(await Promise.all(collections.map(x => exists(`${name}_${x}`))), [false, false, true, true]);
    await create(`${name}_notes`, 1, 'documents', { keyPath: '_id' }, legacy(['old'])); for (const x of collections) await db.dropCollection(x); eq(await Promise.all(collections.map(x => exists(`${name}_${x}`))), [false, false, true, true]); for (const x of collections) await request(indexedDB.deleteDatabase(`${name}_${x}`));
});

test('a database deleted in another tab does not come back', async () => {
    const other = new L.LacertaDB(), name = uid('db'), db = await lacerta.getDatabase(name), c = await db.createCollection('c'); await c.createIndex('k'); await c.add({ _id: 'a', k: 1 }); db.quickStore.add('q', { v: 1 });
    const exists = async () => (await indexedDB.databases()).some(d => d.name === `lacertadb_${name}`); if (typeof indexedDB.databases !== 'function') return 'skipped: databases cannot be listed here';
    const saved = [console.warn, console.error], said = []; console.warn = console.error = (...args) => { said.push(args.join(' ')); };
    try { await other.dropDatabase(name); await sleep(2700); } finally { [console.warn, console.error] = saved; } ok(!await exists(), 'it is back'); eq(said, []);
    for (const op of [() => c.add({ k: 2 }), () => c.getAll(), () => db.getCollection('c'), () => c.upsert('a', { k: 3 })]) await rejects(op, 'DATABASE_CLOSED'); ok(!await exists(), 'it is back');
    const again = await lacerta.getDatabase(name); eq([again.listCollections(), again.quickStore.size], [[], 0]); await (await again.createCollection('c')).add({ _id: 'a' }); eq((await again.getCollection('c')).metadata.length, 1);
    // also when the tab had already given up its connection
    db._deleted = false; again._db.close(); again._db = null; await other.dropDatabase(name); await rejects(async () => (await again.getCollection('c')).add({}), 'DATABASE_CLOSED'); ok(!await exists(), 'it is back'); await other.close();
});

test('a collection opened without the PIN does not spoil its indexes', async () => {
    const name = uid('db'); let c = await (await lacerta.getDatabase(name, { pin: 'p', collections: ['c'] })).getCollection('c'); await c.createIndex('k', { unique: true }); await c.batchAdd([{ _id: 'a', k: 1 }, { _id: 'b', k: 2 }]); await c.database.flush(); await c.add({ _id: 'x', k: 3 }); crash(lacerta);
    await quietly(async () => { const blind = new L.LacertaDB(), b = await (await blind.getDatabase(name)).getCollection('c'); await b.indexesReady(); await b.getAll(); await blind.createBackup(); await b.flush(); await blind.close(); });
    c = await (await lacerta.getDatabase(name, { pin: 'p' })).getCollection('c'); await c.indexesReady(); eq(ids(await c.query({ k: 1 })), ['a']); eq(ids(await c.query({ k: 3 })), ['x']); await rejects(c.add({ k: 2 }), 'UNIQUE_CONSTRAINT_VIOLATION');
});

test('a unique index keeps working although the data already has a duplicate', async () => {
    const name = uid('db'); let c = await (await lacerta.getDatabase(name, { collections: ['c'] })).getCollection('c'); await c.batchAdd([{ _id: 'a', k: 1 }, { _id: 'b', k: 1 }, { _id: 'c', k: 2 }]); await quietly(() => rejects(c.createIndex('k', { unique: true }), 'UNIQUE_CONSTRAINT_VIOLATION')); eq(await c.getIndexes(), {});
    await c.update('b', { k: 3 }); await c.createIndex('k', { unique: true }); await c.database.close(); // now put the duplicate back, as if an earlier version had let it in
    const l = new L.LacertaDB(), raw = await l.getDatabase(name), store = new c._store.constructor(raw, 'c'); await rawPut({ _store: store }, { ...await store.get('a'), _id: 'b' }); const tx = raw._db.transaction('__meta', 'readwrite'); tx.objectStore('__meta').delete(L.IndexManager.savedKey(name, 'c')); await txDone(tx); await l.close();
    await quietly(async () => { c = await (await lacerta.getDatabase(name)).getCollection('c'); await c.indexesReady(); }); eq(c._indexManager.state('k'), 'ready'); eq(ids(await c.query({ k: 1 })).sort(), ['a', 'b']);
    await rejects(c.add({ k: 2 }), 'UNIQUE_CONSTRAINT_VIOLATION'); await rejects(c.add({ k: 1 }), 'UNIQUE_CONSTRAINT_VIOLATION'); await c.update('b', { x: 1 }); await c.update('b', { k: 5 }); eq(ids(await c.query({ k: 1 })), ['a']);
});

test('writes that touch no index leave the saved ones usable', async () => {
    const name = uid('db'); let c = await (await lacerta.getDatabase(name, { collections: ['c', 'plain'] })).getCollection('c'); await c.batchAdd([{ _id: 'a', k: 1 }, { _id: 'b', k: 2 }]); await c.createIndex('k', { type: 'hash' });
    for (let i = 0; i < 12; i++) {
        const plain = await c.database.getCollection('plain'); if (i === 11) await sleep(250); await c.database.flush(); await c.update('a', { views: i }); await c.add({ other: i }); await plain.add({ i }); crash(lacerta); c = await (await lacerta.getDatabase(name)).getCollection('c'); eq(c._indexManager.state('k'), 'restoring', `start ${i}`); await c.indexesReady(); eq(ids(await c.query({ k: 1 })), ['a']);
        if (i < 11) continue; const marks = (await L.Database._metaRead(c._db, [{ range: L.IndexManager.markRange(name, 'c') }, { range: L.IndexManager.markRange(name, 'plain') }])).map(l => l.length); ok(marks[0] <= 2 && marks[1] <= 2, `marks pile up: ${marks}`);
    }
});

test('indexes defined before init and several at once', async () => {
    const db = await freshDb({ collections: ['c'] }); const c = db.ensureCollection('c');
    await c.createIndex('a', { type: 'hash' }); await c.createIndex('b');
    await c.batchAdd(Array.from({ length: 50 }, (_, i) => ({ a: i % 5, b: i }))); await c.indexesReady();
    eq([(await c.query({ a: 2 })).length, (await c.query({ b: { $lt: 7 } })).length], [10, 7]);
});

test('an index asked for while a collection starts is created', async () => {
    const db = await freshDb(); for (let ticks = 0; ticks < 25; ticks++) { const c = db.ensureCollection('c' + ticks); await c.createIndex('a'); const adding = c.add({ a: 1, b: 2 }); for (let i = 0; i < ticks; i++) await sleep(0); await c.createIndex('b'); await adding; eq(Object.keys(await c.getIndexes()).sort(), ['a', 'b'], `${ticks}`); }
});

test('an index of a tab that knew nothing of it, or of an older version, is built again', async () => {
    const saved = async c => { await c._indexManager.flushPersistence(); await sleep(260); }, reopened = async ({ database: { name } }) => { await lacerta.close(); return (await lacerta.getDatabase(name)).getCollection('c'); };
    let [a, b] = await twoTabs([{ _id: '1', a: 1, b: 1 }]); await a.createIndex('a'); await saved(a); await b.createIndex('b'); await b.add({ _id: '2', a: 1, b: 1 }); await saved(b); await a.createIndex('c'); await saved(a); await b.database.close(); for (let i = 0; i < 2; i++) { a = await reopened(a); await a.indexesReady(); eq(ids(await a.query({ a: 1 })), ['1', '2']); }
    await saved(a); const { packedData } = await rawGet(a, '1'); await writeAs016(a.database.name, { _id: '3', packedData }, 'a'); for (let i = 0; i < 2; i++) { a = await reopened(a); await a.indexesReady(); eq(ids(await a.query({ a: 1 })), ['1', '2', '3']); }
});

test('what an older version has written is not forgotten because a tab is closed while it builds the indexes again', async () => {
    const saved = async c => { await c._indexManager.flushPersistence(); await sleep(260); }, tab = async name => { const l = new L.LacertaDB(); return (await l.getDatabase(name, { collections: ['c'] })).getCollection('c'); };
    for (const other of [false, true]) {
        const a = await freshCollection(), { name } = a.database; await a.batchAdd(Array.from({ length: 3000 }, (_, k) => ({ _id: 'd' + k, k }))); await a.createIndex('k'); await saved(a);
        const { packedData } = await rawGet(a, 'd7'); await writeAs016(name, { _id: 'x', packedData }, 'k');
        const b = await tab(name); eq(b._indexManager.state('k'), 'rebuilding'); while (await request(b._db.transaction('__meta').objectStore('__meta').get(`idx\0${name}\0c\0k`))) await sleep(0);
        if (other) { await a.add({ _id: 'y', k: 7 }); await a._indexManager.flushPersistence(); } await b.database.close(); await a.database.close(); // while b was still reading, or right after
        for (let i = 0; i < 2; i++) { const c = await tab(name); await c.indexesReady(); eq(ids(await c.query({ k: 7 })).sort(), other ? ['d7', 'x', 'y'] : ['d7', 'x'], `${other} ${i}`); await c.database.close(); }
    }
});

test('the records of closed tabs do not pile up when there is no index left', async () => {
    const [a, b] = await twoTabs([{ _id: 'a', k: 1 }], [['k']]), { name } = a.database; await b.indexesReady(); await a.dropIndex('k'); await b.upsert('b', { k: 2 }); await b.database.close(); await a.database.close();
    for (let i = 0; i < 5; i++) { const l = new L.LacertaDB(), c = await (await l.getDatabase(name)).getCollection('c'); await c.upsert('a', { i }); await sleep(260); await l.close(); }
    const c = await (await lacerta.getDatabase(name)).getCollection('c'); ok(await request(c._db.transaction('__meta').objectStore('__meta').count(IDBKeyRange.bound(`idxmark\0${name}`, `idxmark\0${name}\uffff`))) <= 2);
});

test('what another tab has written: words, ranges in order, and many documents at once', async () => {
    const docs = Array.from({ length: 400 }, (_, i) => ({ _id: 'd' + String(i).padStart(3, '0'), at: i, k: i % 7, t: i % 2 ? 'red fox' : 'blue sea' }));
    const [a, b] = await twoTabs(docs, [['at'], ['k'], ['t', { type: 'text' }]]), red = { t: { $search: 'fox red' } }, last = [{ at: { $gte: 300 } }, { sort: { at: -1 }, limit: 3 }]; await a.indexesReady(); eq((await a.query(red)).length, 200); eq((await a.query({ ...red, k: 1 })).length, docs.filter(d => d.at % 2 && d.k === 1).length); eq((await a.query({ $and: [red], t: { $search: 'sea' } })).length, 0); eq((await a.query({ t: { $search: '?' } })).length, 0);
    eq(ids(await a.query(...last)), ['d399', 'd398', 'd397']); a.clearCache(); await b.update('d001', { t: 'green' }); await b.add({ _id: 'e', at: 1000 }); await b.update('d398', { at: 1 }); await b.update('d010', { at: 999 }); eq((await a.query(red)).length, 199, 'words'); eq(ids(await a.query(...last)), ['e', 'd010', 'd399'], 'range');
    await b.batchUpdate(docs.slice(100, 300).map(({ _id }) => ({ id: _id, data: { k: 100, at: 5000 } }))); eq((await a.batchUpdate(docs.slice(100, 200).map(({ _id }) => ({ id: _id, data: { k: 50 } })))).filter(r => r.success).length, 100); await a.batchDelete(ids(docs.slice(200, 300)));
    const all = await a.getAll(); eq(a._indexManager._indexData.get('k').find(50).length, 100); for (const k of [0, 1, 2, 100]) for (const id of a._indexManager._indexData.get('k').find(k)) ok(all.find(d => d._id === id && d._id < 'd100' || d._id > 'd299'), 'left in the index'); eq(a._indexManager._indexData.get('at').size, 300, 'keys'); await b.database.close();
});

test('a collection goes on working after destroy(), dropCollection() and clearAll()', async () => {
    for (const [what, end, left] of [['destroy', c => c.destroy(), 1], ['drop', c => c.database.dropCollection('c'), 0], ['clearAll', c => c.database.clearAll(), 0]]) for (const indexed of [true, false]) {
        const c = await freshCollection(); if (indexed) await c.createIndex('u', { unique: true }); await c.add({ _id: 'a', u: 1 }); await end(c);
        eq((await c.getAll()).length, left, what); await c.add({ _id: 'b', u: 2 }); await c.upsert('b', { v: 1 }); eq((await c.query({ u: 2 })).length, 1, what); await c.createIndex('w'); await c.indexesReady();
        eq(Object.keys(await c.getIndexes()), left && indexed ? ['u', 'w'] : ['w'], what); eq(c.metadata.length, left + 1); ok(await c.database.getCollection('c') === c, 'one collection for a name'); eq(c.database.listCollections(), ['c']); eq(c.database.getStats().totalDocuments, left + 1);
        const { name } = c.database; await c.database.close(); const again = await (await lacerta.getDatabase(name)).getCollection('c'); eq([(await again.getAll()).length, again.metadata.length], [left + 1, left + 1], what);
    }
});

test('close() completes what is under way and refuses the rest', async () => {
    for (const options of [{}, { pin: '1' }]) {
        const db = await freshDb({ collections: ['c'], ...options }), c = await db.getCollection('c'), { name } = db, done = []; let stop = false, refused = null; await c.createIndex('k');
        const writer = (async () => { for (let i = 0; !stop; i++) { await c.add({ _id: 'w' + i, k: i }).then(() => done.push('w' + i), e => { refused = e.code; stop = true; }); } })();
        await sleep(30); const last = c.add({ _id: 'last', k: 1 }).then(() => done.push('last')); if (options.pin) await last; await db.close(); await Promise.all([writer, last]); eq(refused, 'DATABASE_CLOSED'); await rejects(c.add({}), 'DATABASE_CLOSED');
        const again = await lacerta.getDatabase(name, options), d = await again.getCollection('c'), stored = ids(await d.getAll()); ok(done.length > 2 && done.every(id => stored.includes(id)), 'acknowledged but lost'); eq([d.metadata.length, again.getStats().totalDocuments], [stored.length, stored.length], 'counts'); await d.indexesReady(); ok(Object.values(await d.verifyIndexes()).every(v => v.healthy)); eq(ids(await d.query({ k: 1 })).sort(), ids((await d.getAll()).filter(x => x.k === 1)).sort());
    }
    const l = new L.LacertaDB(), name = uid('db'), first = await l.getDatabase(name, { collections: ['c'] }), c = await first.getCollection('c'); await c.add({}); const closing = first.close(), second = await l.getDatabase(name); await closing; ok(first !== second); eq((await second.getCollection('c')).metadata.length, 1); await l.close();
});

test('whatever is called before close() is completed', async () => {
    const operations = { add: c => c.add({ k: 1 }), first: c => c.database.ensureCollection('d').add({ k: 1 }), compressed: c => c.batchAdd([{ k: 1 }, { k: 2 }], { compressed: true }), update: c => c.update('a5', { k: 1000 }), upsert: c => c.upsert('u', { k: 1 }), clear: c => c.clear(), getAll: async c => eq((await c.getAll()).length, 300), query: async c => eq((await c.query({ k: { $gte: 100 } })).length, 200), waits: c => { c.on('beforeAdd', () => sleep(5)); return c.add({ k: 1 }); } };
    for (const options of [{}, { pin: '1' }]) for (const [what, run] of Object.entries(operations)) {
        const c = await freshCollection(options), { name } = c.database; await c.batchAdd(Array.from({ length: 300 }, (_, k) => ({ _id: 'a' + k, k }))); c.clearCache(); const running = run(c), result = running.then(() => true, e => e.code); await c.database.close(); eq(await result, what === 'waits' ? 'DATABASE_CLOSED' : true, what);
        const db = await lacerta.getDatabase(name, options), again = await db.getCollection('c'), all = await again.getAll(); eq(again.metadata.length, all.length, what); eq(all.length, { add: 301, compressed: 302, upsert: 301, clear: 0 }[what] ?? 300, what); if (what === 'first') eq((await (await db.getCollection('d')).getAll()).length, 1); if (what === 'update') eq((await again.get('a5')).k, 1000);
    }
    const c = await freshCollection(), db = c.database; await db.close(); await rejects(c.getAll(), 'DATABASE_CLOSED'); await rejects(async () => db.quickStore.add('a', 1), 'DATABASE_CLOSED'); await rejects(db.updateSettings({ sizeLimitKB: 1 }), 'DATABASE_CLOSED'); await rejects(db.getCollection('c'), 'DATABASE_CLOSED'); await rejects(db.dropCollection('c'), 'DATABASE_CLOSED'); await rejects(db.ensureCollection.bind(db, 'x'), 'DATABASE_CLOSED').catch(e => { throw e; });
});

test('a database can be opened again while it is being closed or deleted', async () => {
    for (const docs of [0, 1, 200]) for (const close of [l => l.close(), (l, db) => db.close(), l => { l.close(); return null; }]) {
        const l = new L.LacertaDB(), name = uid('db'); let db = await l.getDatabase(name); db.quickStore.add('theme', { v: 'dark' }); const c = await db.createCollection('c'); if (docs) c.batchAdd(Array.from({ length: docs }, () => ({}))); close(l, db);
        const second = l.getDatabase(name); second.catch(() => {}); close(l, l._databases.get(name)); db = await l.getDatabase(name); eq([db.quickStore.get('theme'), (await (await db.getCollection('c')).getAll()).length, db.getStats().totalDocuments], [{ v: 'dark' }, docs, docs], `${docs}`); await l.close();
    }
    for (let gap = 0; gap < 20; gap++) { const name = uid('db'), db = await lacerta.getDatabase(name, { collections: ['c'] }); await (await db.getCollection('c')).add({}); const dropping = lacerta.dropDatabase(name); for (let i = 0; i < gap; i++) await null; const again = await lacerta.getDatabase(name, { collections: ['c'] }), c = await again.getCollection('c'); await dropping; await c.add({}); eq((await c.getAll()).length, 1); ok(await lacerta.getDatabase(name) === again); }
});

test('dropping a collection does not get in the way of what goes on in it', async () => {
    const ends = { drop: c => c.database.dropCollection('c'), clearAll: c => c.database.clearAll(), destroy: c => c.destroy() };
    for (const [what, end] of Object.entries(ends)) for (const options of [{}, { pin: '1' }]) for (let gap = 0; gap < 4; gap++) {
        const first = await freshCollection(options), { name } = first.database; await first.batchAdd(Array.from({ length: 300 }, (_, k) => ({ _id: 'd' + k, k }))); await first.database.close();
        const db = await lacerta.getDatabase(name, options), c = await db.getCollection('c'), left = what === 'destroy' ? 300 : 0, reading = [c.query({ k: { $gte: 0 } }), c.getAll()]; if (gap) await sleep(gap - 1); const ending = end(c); if (what === 'clearAll') for (let i = 0; i < 5; i++) await null; const index = c.createIndex('k', { unique: true }), writes = [c.add({ _id: 'me', k: 1000 }), c.upsert('me', { v: 1 })];
        await Promise.all([ending, index, ...writes]); eq((await Promise.all(reading)).map(r => r.length), [300, 300]); eq([(await c.query({ k: { $gte: 0 } })).length, (await c.getAll()).length, c.metadata.length], [left + 1, left + 1, left + 1], what); if (!left) await rejects(c.get('d299'), 'DOCUMENT_NOT_FOUND'); await rejects(c.add({ k: 1000 }), 'UNIQUE_CONSTRAINT_VIOLATION'); ok(db.collections.get('c') === c); eq(db.getStats().totalDocuments, left + 1);
    }
});

test('operations take effect in the order they were called, also between two of destroy(), dropCollection(), clearAll() and close()', async () => {
    const ends = { destroy: c => c.destroy(), drop: c => c.database.dropCollection('c'), clearAll: c => c.database.clearAll() };
    for (const [first, begin] of Object.entries(ends)) for (const [second, end] of Object.entries({ ...ends, close: c => c.database.close() })) {
        const c = await freshCollection(), { name } = c.database, what = `${first}, add, ${second}`; await c.add({ _id: 'old', v: 1 });
        const steps = [begin(c), c.add({ _id: 'new', v: 1 }), c.update('new', { v: 2 }), end(c)]; if (second !== 'close') steps.push(c.upsert('last', { v: 3 })); await Promise.all(steps);
        const db = await lacerta.getDatabase(name), d = db.ensureCollection('c'), all = await d.getAll();
        eq(all.map(x => [x._id, x.v]).sort(), [...(second === 'close' || second === 'destroy' ? [['new', 2]] : []), ...(first === 'destroy' && ['close', 'destroy'].includes(second) ? [['old', 1]] : []), ...(second === 'close' ? [] : [['last', 3]])].sort(), what);
        eq([d.metadata.length, db.getStats().totalDocuments], [all.length, all.length], what);
    }
});

test('a listener stays until the collection it was added to is destroyed or dropped', async () => {
    const c = await freshCollection(), calls = [], l = x => { calls.push(x._id || x); }; c.on('afterAdd', l); await Promise.all([c.add({ _id: '1' }), c.destroy()]); eq(calls, ['1']);
    const ending = c.destroy(); c.on('afterAdd', l); await ending; await c.add({ _id: '2' }); eq(calls, ['1', '2']); c.off('afterAdd', l); await c.add({ _id: '3' }); eq(calls, ['1', '2']);
    c.on('afterAdd', l); await c.database.dropCollection('c'); await c.add({ _id: '4' }); eq(calls, ['1', '2'], 'dropped');
});

test('who still reads a dropped collection does not bring it back', async () => {
    const c = await freshCollection(), db = c.database, { name } = db; await c.add({ _id: '1' }); const before = c.getAll(), dropping = db.dropCollection('c'), after = c.getAll(); await dropping; eq([(await before).length, (await after).length], [1, 0]);
    await rejects(c.get('1'), 'DOCUMENT_NOT_FOUND'); eq([db.listCollections(), db.getStats().totalDocuments], [[], 0]); await rejects(db.getCollection('c'), 'COLLECTION_NOT_FOUND'); ok(await db.createCollection('c') === c); await rejects(db.createCollection('c'), 'COLLECTION_EXISTS'); eq(db.listCollections(), ['c']);
    const again = db.dropCollection('c'); await db.createCollection('c'); await again; eq(db.listCollections(), ['c']); await c.add({}); await db.getCollection('c'); await db.dropCollection('c'); await c.getAll(); await db.close(); eq((await lacerta.getDatabase(name)).listCollections(), []);
});

test('tabs do not lose the collections of each other', async () => {
    const name = uid('db'), other = new L.LacertaDB(), a = await lacerta.getDatabase(name), b = await other.getDatabase(name);
    await (await a.createCollection('x')).add({}); await (await b.createCollection('y')).batchAdd([{}, {}]); await (await a.createCollection('z')).add({}); await a.flush(); await b.flush(); await a.dropCollection('z'); await a.close(); await other.close();
    const db = await lacerta.getDatabase(name); eq(db.listCollections().sort(), ['x', 'y']); eq(db.getStats().totalDocuments, 3); eq((await (await db.getCollection('y')).getAll()).length, 2);
    // and find those that a tab with 0.16 has left out
    await db.close(); const c = await lacerta.getDatabase(name); c._metadata.removeCollection('y'); await c._metadata.flush(); await c.close(); for (let i = 0; i < 2; i++) { const d = await lacerta.getDatabase(name); eq([d.listCollections().sort(), d.getStats().totalDocuments], [['x', 'y'], 3]); await d.close(); }
});

test('clearAll() empties everything there was when it was called', async () => {
    for (let gap = 0; gap < 4; gap++) {
        const c = await freshCollection(), db = c.database, { name } = db; await c.add({}); db.quickStore.add('session', { v: 1 }); const clearing = db.clearAll(); if (gap === 1) for (let i = 0; i < 9; i++) await null; if (gap > 1) await sleep(gap); const closing = db.close(); await Promise.all([clearing, closing]);
        const again = await lacerta.getDatabase(name, { collections: ['c'] }); eq([again.quickStore.getAll(), (await (await again.getCollection('c')).getAll()).length], [[], 0], `${gap}`);
    }
    const c = await freshCollection(), db = c.database, clearing = db.clearAll(); db.quickStore.add('theme', { v: 1 }); await Promise.all([clearing, c.add({ _id: 'n' }), c.createIndex('k')]); eq([db.quickStore.getAll(), ids(await c.getAll()), Object.keys(await c.getIndexes())], [[{ _id: 'theme', v: 1 }], ['n'], ['k']]);
    await db.close(); await rejects(db.clearAll(), 'DATABASE_CLOSED'); await rejects(db.quickStore.clear(), 'DATABASE_CLOSED');
});

test('indexes created, checked or dropped just before close() are saved like that', async () => {
    for (const ready of [true, false]) {
        const name = uid('db'); let db = await lacerta.getDatabase(name, { collections: ['c'] }), c = await db.getCollection('c'); await c.batchAdd([{ k: 1 }, { k: 2 }]); await c.createIndex('old'); await db.close();
        const start = async () => { db = await lacerta.getDatabase(name, { collections: ['c'] }); c = db.ensureCollection('c'); if (ready) await c.init(); }, settled = p => p.then(() => true, e => e.code);
        await start(); const dropping = settled(c.dropIndex('old')); await db.close(); eq(await dropping, true); await start(); eq(Object.keys(await c.init() && await c.getIndexes()), []);
        const changing = [c.dropIndex('k').catch(() => {}), c.createIndex('k'), c.dropIndex('k'), c.createIndex('k', { unique: true })]; await Promise.all(changing); await c.init(); ok((await c.getIndexes()).k.unique, `replaced ${ready}`); await db.close(); await start(); await c.dropIndex('k');
        const creating = settled(c.createIndex('k')); await db.close(); await creating; await start(); await c.init(); eq(Object.keys(await c.getIndexes()), ['k']); await c.indexesReady(); eq((await c.query({ k: 2 })).length, 1);
    }
});

test('the cache a collection is told to use is still used after destroy() and dropCollection()', async () => {
    for (const end of [c => c.destroy(), c => c.database.dropCollection('c')]) { const [a, b] = await twoTabs([]); a.configureCacheStrategy({ type: 'none' }); await end(a); eq((await a.query({ v: 1 })).length, 0); await b.add({ v: 1 }); eq((await a.query({ v: 1 })).length, 1); await b.database.close(); }
});

test('any mixture of operations, drops and restarts leaves everything consistent', async () => {
    const r = rng(77), NAMES = ['a', 'b'];
    for (let round = 0; round < 60; round++) {
        const options = r() < 0.2 ? { pin: '1' } : {}, name = uid('db'); let db = await lacerta.getDatabase(name, options), n = 0; const all = [], id = () => String(r.int(n + 1));
        for (let i = 4 + r.int(14); i > 0; i--) {
            const c = db.ensureCollection(r.pick(NAMES)); all.push(r.pick([() => c.add({ _id: `${n++}`, k: r.int(4) }), () => c.batchAdd([{ _id: `${n++}`, k: r.int(4) }, { k: 1 }]), () => c.update(id(), { k: r.int(4) }), () => c.delete(id()), () => c.upsert(id(), { k: r.int(4) }), () => c.query({ k: r.int(4) }), () => c.getAll(), () => c.createIndex('k'), () => c.dropIndex('k'), () => c.clear({ force: r() < 0.5 }), () => c.destroy(), () => c.flush(), () => db.dropCollection(c.name), () => db.dropCollection(c.name), () => db.clearAll(), () => db.flush(), () => db.createCollection('x' + n++)])().catch(e => { if (!/NOT_FOUND|EXISTS/.test(e.code) && !(e.code === 'DATABASE_CLOSED' && /was closed or dropped/.test(e.message)) && !/key already exists|ConstraintError/i.test(String(e.originalError))) throw e; }));
            if (r() < 0.6) await sleep(r.int(3)); else for (let k = r.int(30); k > 0; k--) await null;
        }
        await Promise.all(all);
        for (const reopened of [false, true]) { if (reopened) { await db.close(); db = await lacerta.getDatabase(name, options); } for (const x of NAMES) { if (!db.listCollections().includes(x)) continue; const c = await db.getCollection(x); await c.indexesReady(); const docs = await c.getAll(); eq([c.metadata.length, db.collections.get(x) === c], [docs.length, true], `round ${round}`); for (let k = 0; k < 4; k++) eq(ids(await c.query({ k })), ids(docs.filter(d => d.k === k)), `round ${round}`); } }
        await lacerta.dropDatabase(name);
    }
});

test('flush() saves the counts of writes that were just issued', async () => {
    const db = await freshDb({ collections: ['c'] }), c = await db.getCollection('c'), { name } = db; const adding = c.batchAdd([{}, {}, {}]); await db.flush(); await adding; crash(lacerta);
    const again = await lacerta.getDatabase(name); eq([again.getStats().totalDocuments, (await again.getCollection('c')).metadata.length], [3, 3]);
});

test('operations next to ones that replace the connection', async () => {
    for (let gap = 0; gap < 6; gap++) {
        const db = await freshDb({ collections: ['c', 'old'] }), c = await db.getCollection('c'), wait = async () => { for (let i = 0; i < gap; i++) await null; }; await c.add({ _id: 'a', v: 1 }); await (await db.getCollection('old')).add({}); let n = 0;
        for (const op of [() => c.createIndex('v'), () => db.dropCollection('old'), () => db.flush(), () => c.dropIndex('v'), () => c.getAll(), () => db.createCollection('old').then(x => x.add({})), () => c.query({ v: 1 }), () => c.update('a', { v: 2 })]) { const running = op(); await wait(); await Promise.all([running, db.createCollection('n' + ++n)]); }
        eq((await c.getAll()).map(d => d.v), [2]); eq((await db.getCollection('old')).metadata.length, 1);
    }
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
    const used = await c.add({ i: -1, pad: 'x'.repeat(1000) }); for (let i = 0; i < 60; i++) { await c.add({ i, pad: 'x'.repeat(1000) }); if (i % 5 === 0) { await sleep(2); await c.update(used, { n: i }); } }
    ok(c.metadata.sizeKB <= 31, `${c.metadata.sizeKB} KB kept`); const all = await c.getAll(); ok(all.some(d => d._id === keep) && all.some(d => d.i === 59) && !all.some(d => d.i === 0)); ok(all.some(d => d._id === used), 'one that was changed lately is gone'); eq(all.length, c.metadata.length);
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
    const raw = await rawGet(c, id); ok(raw._encrypted); ok(!new TextDecoder('latin1').decode(raw.packedData).includes('pixel-secret'), 'plaintext on disk');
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
    await rawPut(c, { ...await rawGet(c, 'b'), packedData: new Uint8Array([9, 9, 9]) }); c.clearCache();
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

test('deleting a document leaves the files of the next one with its id', async () => {
    if (typeof navigator === 'undefined' || !navigator.storage || !navigator.storage.getDirectory) return 'skipped: no OPFS here';
    const [a, b] = await twoTabs([]), attachments = () => [new File(['x'], 'a.txt')]; let written = 0;
    for (let i = 0; i < 20; i++) {
        await a.add({ _id: 'd' }, { attachments: attachments() }); const adding = b.add({ _id: 'd' }, { attachments: attachments() }).then(() => true, () => false); if (i % 4) await sleep(i % 4 - 1); await a.delete('d');
        if (!await adding) continue; written++; eq((await b.get('d', { includeAttachments: true }))._attachments.length, 1, `${i}`); await b.delete('d');
    }
    await b.database.close();
});

test('deleting many documents deletes their files and nothing else', async () => {
    if (typeof navigator === 'undefined' || !navigator.storage || !navigator.storage.getDirectory) return 'skipped: no OPFS here';
    const c = await freshCollection(), id = i => `d${i}`, root = await navigator.storage.getDirectory(); for (let i = 0; i < 25; i++) await c.add({ _id: id(i) }, i % 5 ? { attachments: [new File(['x'], 'a.txt'), new File(['y'], 'b.txt')] } : {});
    const dir = async () => (await root.getDirectoryHandle(c.database.name)).getDirectoryHandle('c'), left = async () => { const out = []; for await (const k of (await dir()).keys()) out.push(k); return out.sort(); }; const file = await (await (await dir()).getDirectoryHandle('d2')).getFileHandle('mine', { create: true }); ok(file);
    const said = console.error; let errors = 0; console.error = () => { errors++; }; try { eq((await c.batchDelete([...Array.from({ length: 22 }, (_, i) => id(i)), 'gone'])).filter(r => r.success).length, 22); eq(await left(), ['d2', 'd22', 'd23', 'd24']); eq((await c.get('d23', { includeAttachments: true }))._attachments.length, 2); await c.clear(); eq(await left(), ['d2']); } finally { console.error = said; } eq(errors, 0);
});

test('a refused update leaves the attachments of a document alone', async () => {
    if (typeof navigator === 'undefined' || !navigator.storage || !navigator.storage.getDirectory) return 'skipped: no OPFS here';
    const c = await freshCollection(), file = (text, name = 'a.txt') => new File([text], name), db = c.database.name; await c.createIndex('u', { unique: true }); await c.add({ _id: 'other', u: 2 });
    const files = async (id = 'x') => { let dir = await navigator.storage.getDirectory(); try { for (const p of [db, 'c', id]) dir = await dir.getDirectoryHandle(p); } catch (e) { return 0; } let n = 0; for await (const x of dir.keys()) n += x ? 1 : 0; return n; };
    const texts = async () => ((await c.get('x', { includeAttachments: true }))._attachments || []).map(a => new TextDecoder().decode(a.data)); await c.add({ _id: 'x', u: 1 }, { attachments: [file('one'), file('two', 'b.txt')] }); eq([await texts(), await files()], [['one', 'two'], 2]);
    await rejects(c.update('x', { u: 2 }, { attachments: [file('new')] }), 'UNIQUE_CONSTRAINT_VIOLATION'); await rejects(c.upsert('x', { u: 2 }, { attachments: [file('new')] }), 'UNIQUE_CONSTRAINT_VIOLATION'); await rejects(c.add({ _id: 'x', u: 3 }, { attachments: [file('new')] }), 'TRANSACTION_FAILED');
    await rejects(c.update('x', {}, { attachments: [file('new'), { name: 'y', data: 5 }] }), 'ATTACHMENT_SAVE_FAILED'); await rejects(c.update('gone', {}, { attachments: [file('new')] }), 'DOCUMENT_NOT_FOUND'); eq([await texts(), await files(), await files('gone')], [['one', 'two'], 2, 0]);
    await c.update('x', { u: 4 }, { attachments: [file('three')] }); eq([await texts(), await files()], [['three'], 1]); await c.update('x', { u: 5 }); eq(await texts(), ['three']); await c.delete('x'); eq(await files(), 0);
});

test('a migration that fails is not marked as done', async () => {
    if (typeof localStorage === 'undefined') return 'skipped: no localStorage here';
    const c = await freshCollection(); await c.batchAdd([{ _id: 'a', v: 1 }, { _id: 'b', v: 2 }]); const m = new L.MigrationManager(c.database), loop = {}; loop.self = loop; let broken = true;
    m.addMigration({ version: '1.1.0', name: 'x', up: d => (d.v === 2 && broken ? { v: loop } : { v: 10 }) }); await quietly(() => rejects(m.runMigrations('1.1.0'), 'MIGRATION_FAILED')); eq(new L.MigrationManager(c.database).currentVersion, '1.0.0');
    broken = false; await quietly(() => m.runMigrations('1.1.0')); eq([(await c.get('b')).v, new L.MigrationManager(c.database).currentVersion], [10, '1.1.0']);
});

test('batches report ids that are none', async () => {
    for (const options of [{}, { pin: '1' }]) {
        const c = await freshCollection(options); await c.batchAdd([{ _id: 'a' }, { _id: 'b' }]); const bad = [undefined, null, 7, {}];
        const up = await c.batchUpdate([{ id: 'a', data: { v: 1 } }, ...bad.map(id => ({ id, data: { v: 1 } }))]); eq(up.map(r => r.success), [true, false, false, false, false]); const del = await c.batchDelete(['a', undefined, { id: null }, { id: 7 }]); eq(del.map(r => r.success), [true, false, false, false]); eq(ids(await c.getAll()), ['b']);
    }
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
    const records = await rawAll(c), kb = records.reduce((n, x) => n + x.packedData.byteLength / 1024, 0);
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

test('metadata and QuickStore are saved although another tab replaces the connection, without complaints', async () => {
    const saved = [console.warn, console.error], said = [], name = uid('db'), other = new L.LacertaDB(); console.warn = console.error = (...args) => { said.push(args.join(' ')); };
    try {
        const db = await lacerta.getDatabase(name), c = await db.createCollection('c'); await c.add({ v: 1 }); db.quickStore.add('q', { v: 1 });
        const db2 = await other.getDatabase(name); for (const n of ['x', 'y', 'z']) { await db2.createCollection(n); await sleep(120); } // closes the connection of the first
        for (let i = 0; i < 100 && (db._metadata._dirty || c._metadata._dirty || db.quickStore._dirty); i++) await sleep(20);
        const [meta, quick] = await L.Database._metaRead(db2._db, [{ key: `collmeta_${name}_c` }, { key: `quickstore_${name}` }]); ok(meta && quick, 'not saved');
        const all = c.add({ v: 2 }), closing = db.createCollection('w'); await Promise.all([all, closing, c.add({ v: 3 }), db2.createCollection('v')]); eq((await c.getAll()).length, 3); await db.flush();
    } finally { [console.warn, console.error] = saved; await other.close(); }
    eq(said, []);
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
    const more = { n: 1, a: shared, b: shared }; more.self = more; for (const id of ['x', 'y']) { const changing = c.upsert(id, more); more.n = 2; await changing; more.n = 1; c.clearCache(); const d = await c.get(id); eq(d.n, 1); ok(d.a === d.b && d.self.a === d.a, 'upsert'); }
    const plain = await freshCollection(); await rejects(plain.upsert('x', doc), 'PACK_FAILED'); await rejects(plain.add(doc), 'PACK_FAILED'); eq((await plain.getAll()).length, 0); await own.close();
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

// ======================== packed collections ========================

test('a packed collection stores many documents in each record, and stays packed', async () => {
    const name = uid('db'); let db = await lacerta.getDatabase(name), c = await db.createCollection('c', { packed: true }); pageSize(c, 24576); ok(c.packed); if (!packed) ok(!(await db.createCollection('other')).packed);
    const docs = Array.from({ length: 5000 }, (_, i) => ({ _id: 'd' + String(i).padStart(5, '0'), i, text: 'x'.repeat(i % 100) })); await c.batchAdd(docs, { permanent: true }); await c.createIndex('i', { type: 'btree' });
    const pages = () => request(c._db.transaction('c\0packed').objectStore('c\0packed').getAll()), all = await pages(); ok(all.length < 40, `${all.length} records`); eq(all[0]._id, -Infinity); eq(all.flatMap(p => p.ids), docs.map(d => d._id)); ok(all.every(p => p.bytes.length <= 24576));
    const check = async () => { ok(c.packed); eq((await c.getAll()).map(d => d.i), docs.map(d => d.i)); const d = await c.get('d04321'); eq([d.i, d._permanent], [4321, true]); eq((await c.query({ i: { $gte: 4990 } }, { sort: { i: -1 }, limit: 2 })).map(x => x.i), [4999, 4998]); eq(c.metadata.length, 5000); }; await check();
    await db.close(); db = await lacerta.getDatabase(name); c = await db.getCollection('c'); await check(); eq(Array.from(c._db.objectStoreNames).filter(s => s.startsWith('c')), ['c\0packed']);
    await db.dropCollection('c'); eq(db.listCollections().includes('c'), false); c = await db.createCollection('c'); ok(c.packed); eq(await c.getAll(), []); eq(await pages(), []); await c.add({ _id: 'a' }); await db.clearAll(); eq(await pages(), []);
});

test('a document that cannot be stored does not take the others of a packed collection with it', async () => {
    const c = await (await freshDb()).createCollection('c', { packed: true }), result = await c.batchAdd([{ _id: 'a' }, { _id: 'b', _attachments: [{ path: 'x', f() {} }] }, { _id: 'd' }], { preserveMeta: true }); eq(result.map(r => r.success), [true, false, true]); eq(ids(await c.getAll()), ['a', 'd']); await c.add({ _id: 'e' }); eq(c.metadata.length, 3);
    const outcomes = await Promise.allSettled([c.update('a', { v: 1 }, { attachments: [{ name: 'x', type: () => 1, data: new Uint8Array(1) }] }), c.update('d', { v: 2 })]); eq(outcomes.map(o => o.status), ['rejected', 'fulfilled']); eq(outcomes[0].reason.originalError.name, 'DataCloneError'); eq((await c.getAll()).map(d => d.v), [undefined, 2, undefined]);
});

test('documents move into the packed collection, also while other tabs are using it', async () => {
    if (packed) return 'skipped: these are packed from the start';
    for (const how of ['create', 'ensure', 'declare']) {
        const [a, b] = await twoTabs(Array.from({ length: 2500 }, (_, i) => ({ _id: 'd' + i, k: i % 7 })), [['k']]), { name } = a.database; await a.update('d5', { x: 1 }, { permanent: true }); await b.query({ k: 1 }); await a._indexManager.flushPersistence();
        const l = new L.LacertaDB(), r = rng(5); let stop = false, n = 0; const busy = [a, b].map(async (c, i) => { while (!stop) { await c.add({ _id: `${i}-${n}`, k: 9 }); n++; await c.update('d' + r.int(2500), { y: i }); } }), done = Promise.all(busy); done.catch(() => {});
        const db = await l.getDatabase(name, how === 'declare' ? { collections: ['x', { name: 'c', packed: true }] } : {}); if (how === 'create') await db.createCollection('c', { packed: true }); const c = how === 'ensure' ? db.ensureCollection('c', { packed: true }) : await db.getCollection('c'); await c.query({ k: 1 }); ok(c.packed);
        await sleep(20); stop = true; await done; for (const x of [a, b, c]) { x.clearCache(); ok(x.packed); eq((await x.getAll()).length, 2500 + n, how); eq((await x.query({ k: 3 })).length, 357); } const d = await c.get('d5'); eq([d.x, d._permanent], [1, true]);
        eq(Array.from(c._db.objectStoreNames).filter(s => s.startsWith('c')), ['c\0packed']); await b.database.close(); await l.close();
    }
    const c = await freshCollection(); await c.batchAdd([{ _id: '1' }, { _id: '2' }]); eq(c.database.ensureCollection('c', { packed: true }), c); await c.add({ _id: '3' }); ok(c.packed); eq(ids(await c.getAll()), ['1', '2', '3']); await sleep(20); eq(c._db.objectStoreNames.contains('c'), false); eq(ids(await c.getAll()), ['1', '2', '3']);
});

test('a collection goes on as it is if its documents cannot be moved', async () => {
    if (packed) return 'skipped: these are packed from the start';
    const c = await freshCollection(), db = c.database; await c.batchAdd([{ _id: '1' }, { _id: '2' }]); const { deleteObjectStore } = Object.getPrototypeOf(db._db), proto = Object.getPrototypeOf(db._db);
    proto.deleteObjectStore = () => { throw new Error('no space'); }; try { await quietly(async () => { db.ensureCollection('c', { packed: true }); await sleep(50); const l = new L.LacertaDB(), other = await (await l.getDatabase(db.name, { collections: [{ name: 'c', packed: true }] })).createCollection('e', { packed: true }); ok(other.packed); ok(!(await other.database.getCollection('c')).packed); await l.close(); }); } finally { proto.deleteObjectStore = deleteObjectStore; }
    ok(!c.packed); await c.add({ _id: '3' }); eq(ids(await c.getAll()), ['1', '2', '3']); await db.createCollection('d'); ok(!c.packed); db.ensureCollection('c', { packed: true }); await sleep(50); ok(c.packed); eq(ids(await c.getAll()), ['1', '2', '3']);
});

test('indexes from before the documents were moved are built again', async () => {
    if (packed) return 'skipped: these are packed from the start';
    let c = await freshCollection(); const { database: db } = c; await c.createIndex('k'); await c.add({ _id: '1', k: 1 }); await c.flush(); await writeAs016(db.name, { _id: 'untold', packedData: (await rawGet(c, '1')).packedData });
    db.ensureCollection('c', { packed: true }); await sleep(50); ok(c.packed); await c.add({ _id: '2', k: 1 }); await db.close();
    for (const state of ['rebuilding', 'restoring']) { c = await (await lacerta.getDatabase(db.name)).getCollection('c'); eq(c._indexManager.state('k'), state); await c.indexesReady(); eq(ids(await c.query({ k: 1 })), ['1', '2', 'untold']); await c.database.close(); }
});

test('what an older version adds to a packed collection is taken over', async () => {
    const name = uid('db'), db = await lacerta.getDatabase(name); let c = await db.createCollection('c', { packed: true }); await c.batchAdd(Array.from({ length: 100 }, (_, i) => ({ _id: 'd' + i, k: 1 }))); await c.add({ _id: 'x', k: 2 }); await c.createIndex('k'); await c.flush(); const { packedData } = await rawGet(c, 'x');
    await writeAs016(name, { _id: 'new', packedData, _permanent: false, _attachments: [] }); await writeAs016(name, { _id: 'd1', packedData }); await writeAs016(name, { _id: 'd2', packedData, _modified: Date.now() + 1000 }); eq((await c.getAll()).length, 101); await db.close();
    for (let i = 0; i < 2; i++) { const l = new L.LacertaDB(); c = await (await l.getDatabase(name)).getCollection('c'); eq((await c.getAll()).length, 102); eq(c.metadata.length, 102); eq(ids(await c.query({ k: 2 })).sort(), ['d2', 'new', 'x']); await c.indexesReady(); eq(ids(await c.query({ k: 2 })).sort(), ['d2', 'new', 'x']); eq(await request(c._db.transaction('c').objectStore('c').count()), 0); await l.close(); }
    // also if a tab dies when it has just done so. What was saved of the indexes is void
    const blobs = async db => (await request(db._db.transaction('__meta').objectStore('__meta').getAllKeys(IDBKeyRange.bound(...L.IndexManager.blobRange(name, 'c'))))).length;
    await writeAs016(name, { _id: 'z', packedData }); const l = new L.LacertaDB(), dying = await l.getDatabase(name); eq(await blobs(dying), 1); const { createdAt } = dying.metadata.collections.c; await dying.ensureCollection('c')._store.adopt(); eq(await blobs(dying), 0); crash(l); await sleep(5);
    const next = await lacerta.getDatabase(name); c = await next.getCollection('c'); eq([c.metadata.length, c.metadata.createdAt], [103, createdAt]); await c.indexesReady(); eq(ids(await c.query({ k: 2 })).length, 4); await c.delete('z'); await next.close();
    // there may be no space to take it over: the others can still be used
    await writeAs016(name, { _id: 'more', packedData }); const { put } = IDBObjectStore.prototype; IDBObjectStore.prototype.put = function (...args) { if (this.name === 'c\0packed') throw new Error('no space'); return put.apply(this, args); };
    try { await quietly(async () => { const l = new L.LacertaDB(); c = await (await l.getDatabase(name)).getCollection('c'); eq((await c.getAll()).length, 102); eq((await c.get('new')).k, 2); await l.close(); }); } finally { IDBObjectStore.prototype.put = put; }
    c = await (await lacerta.getDatabase(name)).getCollection('c'); eq((await c.getAll()).length, 103); await writeAs016(name, { _id: 'late', packedData }); await c.clear({ force: true }); await c.database.close(); eq(await (await (await lacerta.getDatabase(name)).getCollection('c')).getAll(), []);
});

test('a scan of a packed collection finds every document once while others are added in between', async () => {
    for (let seed = 1; seed <= 12; seed++) {
        const r = rng(seed), db = await freshDb(), c = await db.createCollection('c', { packed: true }), id = () => String(r()).slice(2), old = Array.from({ length: 300 }, () => ({ _id: id(), n: 1 })); pageSize(c, 1500); await c.batchAdd(old);
        const found = []; for await (const page of c._store.pages(r.pick([1, 1, 5, 100, 1000]))) { found.push(...page); if (found.length < 100 || r() < 0.3) await c.batchAdd(Array.from({ length: r.pick([1, 1000]) }, () => ({ _id: id(), n: 2 }))); }
        const all = ids(found); eq(all, [...new Set(all)].sort(), 'in order, and no document twice'); const has = new Set(all); eq(old.filter(d => !has.has(d._id)), []); pageSize(c, 24576);
    }
    // or replaced, by which they get into other pages
    for (const size of [1500, 24576]) {
        const c = await (await freshDb()).createCollection('c', { packed: true }), docs = Array.from({ length: 3000 }, (_, i) => ({ _id: String(10000 + i), v: 'x'.repeat(50) })); pageSize(c, size); await c.batchAdd(docs.filter((_, i) => i * 7919 % 3000 % 2)); await c.batchAdd(docs.filter((_, i) => !(i * 7919 % 3000 % 2)));
        const found = []; let n = 0; for await (const page of c._store.pages(100)) { found.push(...page); if (n++ === 0) { await c.batchDelete(ids(docs)); await c.batchAdd(docs); } } eq(ids(found), ids(docs)); pageSize(c, 24576);
    }
});

test('a collection is only packed if somebody asks for it', async () => {
    if (packed) return 'skipped: here, somebody always does';
    const plain = async (name, n) => { const l = new L.LacertaDB(), db = await l.getDatabase(name), c = await db.getCollection('c'); await db.createCollection(uid('new')); ok(!c.packed); eq((await c.getAll()).length, n); eq(db._db.objectStoreNames.contains('c\0packed'), false); await l.close(); };
    // Another tab remembers a database that has been deleted, in which it was
    for (const act of [b => b.getAll(), async b => { b.database.ensureCollection('z'); await b.getAll(); }, b => b.database.createCollection('z')]) for (const versions of [0, 3]) {
        const [a, b] = await twoTabs([{ _id: '1' }]), { name } = a.database; a.database.ensureCollection('c', { packed: true }); await a.getAll(); while (!a._db || a._db.objectStoreNames.contains('c')) await sleep(1); await b.add({ _id: '2' }); ok(b.packed);
        for (let i = 0; i < versions; i++) await b.database.createCollection('b' + i); await a.getAll(); await a.database.createCollection('x'); eq(b.database._db, null); await lacerta.dropDatabase(name); const db = await lacerta.getDatabase(name, { collections: ['c'] }), c = await db.getCollection('c'); await c.batchAdd([{ _id: '1' }, { _id: '2' }]);
        b.clearCache(); await rejects(() => act(b), 'DATABASE_CLOSED'); eq(ids(await c.getAll()), ['1', '2']); ok(!c.packed); await db.close(); await plain(name, 2);
    }
    const db = await freshDb({ collections: ['c'] }); await (await db.getCollection('c')).add({}); await db.close(); await rejects(lacerta.getDatabase(db.name, { collections: ['c\0packed'] }), 'INVALID_NAME'); await plain(db.name, 1);
    // One that reconnects just when the database is deleted leaves its list of stores behind
    const old = await freshDb({ collections: [{ name: 'c', packed: true }] }), key = `lacertadb_${old.name}_idb_stores`; await (await old.getCollection('c')).add({}); const list = localStorage.getItem(key); ok(list); await lacerta.dropDatabase(old.name); eq(localStorage.getItem(key), null); localStorage.setItem(key, list); const next = await lacerta.getDatabase(old.name, { collections: ['c'] }); await (await next.getCollection('c')).add({}); await next.close(); await plain(old.name, 1);
    // but then also if it was dropped before, and has been used again since
    const c = await freshCollection(); await c.add({ _id: '1' }); await c.database.dropCollection('c'); await c.add({ _id: '2' }); c.database.ensureCollection('c', { packed: true }); await sleep(50); eq(ids(await c.getAll()), ['2']); ok(c._db.objectStoreNames.contains('c\0packed'));
});

test('a tab that does not give up its connection is reported, by every operation that has to wait for it', async () => {
    const c = await freshCollection(), db = c.database, other = await db.createCollection('other'), get = Object.getOwnPropertyDescriptor(L.Database, 'BLOCKED_MS'), said = [], { warn } = console; await c.add({ _id: '1' }); const old = await request(indexedDB.open(`lacertadb_${db.name}`));
    Object.defineProperty(L.Database, 'BLOCKED_MS', { get: () => 100, configurable: true }); console.warn = (...args) => { said.push(args.join(' ')); };
    try { if (packed) await rejects(db.createCollection('new'), 'DATABASE_OPEN_BLOCKED'); else { db.ensureCollection('c', { packed: true }); await sleep(200); ok(/Packing c failed.*blocked/.test(said[0]), said[0]); } await rejects(c.add({}), 'DATABASE_OPEN_BLOCKED'); await rejects(other.getAll(), 'DATABASE_OPEN_BLOCKED');
        // neither does whoever tries it with a new one hang, or try several times when something has to be saved
        await rejects(new L.LacertaDB().getDatabase(db.name), 'DATABASE_OPEN_BLOCKED'); c._metadata._dirty = true; const { open } = indexedDB; let opened = 0; Object.defineProperty(indexedDB, 'open', { value: (...args) => { opened++; return open.apply(indexedDB, args); }, configurable: true }); try { await rejects(db.flush(), 'DATABASE_OPEN_BLOCKED'); } finally { delete indexedDB.open; } ok(opened <= 2, `${opened} attempts`);
        const { name } = await freshDb(), raw = await request(indexedDB.open(`lacertadb_${name}`)); await lacerta.dropDatabase(name); await rejects(lacerta.getDatabase(name), 'DATABASE_OPEN_BLOCKED'); await lacerta.dropDatabase(name); raw.close(); await lacerta.getDatabase(name); }
    finally { old.close(); Object.defineProperty(L.Database, 'BLOCKED_MS', get); console.warn = warn; }
    await sleep(50); await c.add({ _id: '2' }); eq(ids(await c.getAll()), ['1', '2']); eq(await other.getAll(), []); ok(c.packed); await sleep(120); eq((await other.getAll()).length, 0);
});

test('documents take the time they need to be moved', async () => {
    if (packed) return 'skipped: these are packed from the start';
    const c = await freshCollection(), db = c.database, get = Object.getOwnPropertyDescriptor(L.Database, 'BLOCKED_MS'), said = [], { warn } = console; await c.batchAdd(Array.from({ length: 4000 }, (_, i) => ({ i }))); const old = await request(indexedDB.open(`lacertadb_${db.name}`)); let moved = 0; const { deleteObjectStore } = IDBDatabase.prototype;
    Object.defineProperty(L.Database, 'BLOCKED_MS', { get: () => 20, configurable: true }); console.warn = (...args) => { said.push(args.join(' ')); }; IDBDatabase.prototype.deleteObjectStore = function (...args) { moved = performance.now(); return deleteObjectStore.apply(this, args); };
    try { setTimeout(() => old.close(), 10); const start = performance.now(); db.ensureCollection('c', { packed: true }); await sleep(1); eq((await c.getAll()).length, 4000); ok(c.packed); ok(moved - start > 20, 'too fast to tell'); eq(said, []); }
    finally { Object.defineProperty(L.Database, 'BLOCKED_MS', get); console.warn = warn; IDBDatabase.prototype.deleteObjectStore = deleteObjectStore; }
});

test('a packed collection starts over when only its database was deleted, and counts what an older version could not delete', async () => {
    const name = uid('db'), options = { collections: [{ name: 'c', packed: true }] }, start = async () => { const l = new L.LacertaDB(); return [l, await (await l.getDatabase(name, options)).getCollection('c')]; };
    let [l, c] = await start(); await c.batchAdd([{ _id: '1', k: 1 }, { _id: '2', k: 2 }]); await c.createIndex('k'); await l.close(); await request(indexedDB.deleteDatabase(`lacertadb_${name}`)); [l, c] = await start(); ok(c.packed); eq(await c.getAll(), []);
    await c.batchAdd([{ _id: '1', k: 1 }, { _id: '2', k: 2 }]); await c.createIndex('k'); await l.close(); const meta = async change => { const db = await request(indexedDB.open(`lacertadb_${name}`)), tx = db.transaction('__meta', 'readwrite'); change(tx.objectStore('__meta')); await txDone(tx); db.close(); };
    await meta(s => s.delete(`collmeta_${name}_c`)); [l, c] = await start(); eq(c.metadata.length, 2); ok(c.metadata.sizeKB > 0); eq(c._indexManager.state('k'), 'restoring'); await c.indexesReady(); eq(ids(await c.query({ k: 2 })), ['2']); await l.close();
    const range = L.IndexManager.blobRange(name, 'c'); await meta(s => { s.openCursor(IDBKeyRange.bound(...range)).onsuccess = e => { const cursor = e.target.result; if (cursor) { const { _packed, ...record } = cursor.value; ok(_packed); cursor.update(record); cursor.continue(); } }; }); // an index that 0.17 has built, next to a packed collection that was empty when it looked
    [l, c] = await start(); eq(c._indexManager.state('k'), 'rebuilding'); await c.indexesReady(); eq(ids(await c.query({ k: 2 })), ['2']); await rejects(l._databases.get(name).createCollection('x\0packed'), 'INVALID_NAME'); await l.close();
    const db = await freshDb({ collections: [{ name: '__meta', packed: true }] }); ok(db._db.objectStoreNames.contains('__meta'));
});

test('pages hold what was written, in order, whatever other tabs do to them', async () => {
    const [a, b] = await twoTabs([]), db = a.database; db.ensureCollection('c', { packed: true }); while (!a._db || a._db.objectStoreNames.contains('c')) await sleep(1); const Store = a._store.constructor; pageSize(a, 600);
    let deleted; const { write } = Store.prototype; await a.add({ _id: 'x' }); a._store.write = function ([op], done) { const { edit } = op; op.edit = record => (deleted = edit(record)); return write.call(this, [op], done); }; await a.delete('x'); eq(typeof deleted, 'symbol');
    try {
        for (let seed = 1; seed <= 6; seed++) {
            const r = rng(seed), stores = [a, b].map(c => { const s = new Store(c.database, 'c'); s.indexManager = { marker: () => () => {}, covers: () => true, markLost() {} }; return s; }), model = new Map(); await stores[0].write([{ kind: 'clear' }]);
            const key = () => r.pick([() => 'k' + String(r.int(400)).padStart(3, '0'), () => r.int(50), () => -r.int(9), () => new Date(r.int(9)), () => [r.int(3), 'x'], () => 'z' + seed])(), name = k => (k instanceof Date ? `date ${k.getTime()}` : typeof k + String(k)), sorted = () => [...model.values()].sort((x, y) => indexedDB.cmp(x._id, y._id));
            const record = _id => ({ _id, _created: 5, _modified: r.int(1e6), packedData: new Uint8Array(r() < 0.03 ? 900 : r() < 0.1 ? 450 : r.int(80)).fill(r.int(256)), ...(r() < 0.1 ? { _permanent: true } : {}) });
            for (let round = 0; round < 60; round++) {
                const ops = Array.from({ length: r.pick([1, 1, 2, 30]) }, () => {
                    const _id = key(), kind = r.pick(['put', 'add', 'edit', 'edit']), next = record(_id), n = name(_id);
                    if (kind !== 'edit') { const fails = kind === 'add' && model.has(n); if (!fails) model.set(n, next); return { kind, record: next, fails }; }
                    const what = r() < (round % 20 < 10 ? 0.2 : 0.7) ? 'delete' : 'replace', before = model.get(n); if (what === 'delete') model.delete(n); else model.set(n, next);
                    return { kind, key: _id, edit: now => { eq(now, before); return what === 'delete' ? (now ? deleted : null) : next; }, fails: false };
                }), s = r.pick(stores); await s.write(ops); for (const op of ops) if (op.fails ? !op.error || op.error.name !== 'ConstraintError' : op.error) throw op.error || new Error('added twice');
                if (r() < 0.02) { await s.write([{ kind: 'clear' }]); model.clear(); }
                if (round % 5 > 0) continue; const want = sorted(), t = r.pick(stores), wanted = Array.from({ length: 20 }, key), found = await t.getMany(wanted); eq(found, wanted.map(k => model.get(name(k)))); const got = []; for await (const page of t.pages(r.pick([1, 7, 1000]))) got.push(...page); eq(got, want); const some = []; for await (const page of t.snapshot(9)) some.push(...page); eq(some, want.slice(0, 9));
                const time = r.int(1e6), since = await t.idsSince(time, 1e6); if (since) eq(since.map(name).sort(), want.filter(x => x._modified >= time).map(x => name(x._id)).sort()); const times = new Map(want.map(x => [name(x._id), x._modified])), old = (await t.oldest(1000)).map(id => times.get(name(id))); eq(old, want.filter(x => !x._permanent).map(x => x._modified).sort((x, y) => x - y).slice(0, old.length)); eq(old.length > 0, want.some(x => !x._permanent)); eq((await t.measure()).length, want.length);
                const pages = await request(a._db.transaction('c\0packed').objectStore('c\0packed').getAll()); pages.forEach((p, i) => { ok(p.ids.length > 0); ok(indexedDB.cmp(p._id, p.ids[0]) <= 0); if (i > 0) ok(indexedDB.cmp(pages[i - 1].ids.at(-1), p._id) < 0); ok(p.bytes.length + 64 * p.ids.length <= 600 || p.ids.length === 1); eq(p._modified, Math.max(...p.modified)); });
            }
        }
    } finally { pageSize(a, 24576); await b.database.close(); }
});

export async function runSuite(library, env = {}) {
    L = library; packed = !!env.packed; const results = [], { _registerCollection } = L.Database.prototype; env.fixture = env.fixture || (async () => null);
    if (packed) L.Database.prototype._registerCollection = function (name) { const c = _registerCollection.call(this, name, { packed: true }); pageSize(c, 2000); return c; };
    for (const t of tests) {
        if (env.only && !t.name.toLowerCase().includes(env.only.toLowerCase())) continue;
        lacerta = new L.LacertaDB(); const start = performance.now(); let error = null, note;
        try { note = await t.fn(env); } catch (e) { error = e; }
        try { for (const n of await lacerta.listDatabases()) await lacerta.dropDatabase(n); } catch (e) { error = error || e; }
        const res = { name: t.name, ok: !error, note: typeof note === 'string' ? note : undefined, ms: Math.round(performance.now() - start), error: error && `${error.message}${error instanceof AssertionError ? '' : '\n' + (error.stack || '')}` + (error.originalError ? `\n  caused by: ${error.originalError.stack || error.originalError}` : '') };
        results.push(res); if (env.report) env.report(res);
    }
    L.Database.prototype._registerCollection = _registerCollection;
    return results;
}
