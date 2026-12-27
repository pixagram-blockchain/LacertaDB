// Benchmark workloads: about 10,000 documents of 750 bytes, like the posts of a social network.
// `run(LACERTA, options)` returns { name: median in ms }.
const WORDS = 'pixel art sketch dragon forest ocean neon castle robot flower mountain river sunset portrait city night light shadow cloud storm retro arcade knight wizard potion sword shield dungeon galaxy planet comet star nebula ship pirate island treasure map crystal gem fire ice water earth wind spirit ghost monster hero quest legend myth'.split(' ');
function rng(seed) { let s = seed >>> 0; return () => { s = (s + 0x6D2B79F5) | 0; let t = Math.imul(s ^ (s >>> 15), 1 | s); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
export function makeDocs(n, seed = 1) {
    const r = rng(seed), pick = a => a[(r() * a.length) | 0];
    const words = k => { let s = pick(WORDS); for (let i = 1; i < k; i++) s += ' ' + pick(WORDS); return s; };
    const out = new Array(n);
    for (let i = 0; i < n; i++) {
        const votes = []; const nv = (r() * 8) | 0;
        for (let v = 0; v < nv; v++) votes.push({ voter: 'user' + ((r() * 500) | 0), weight: ((r() * 100) | 0) * 100, rshares: (r() * 1e9) | 0 });
        out[i] = {
            author: 'user' + ((r() * 500) | 0), permlink: words(4).replace(/ /g, '-') + '-' + i,
            title: words(6), body: words(40), created: 1.7e12 + Math.floor(r() * 1e10), votes_count: (r() * 1000) | 0,
            payout: r() * 100, tags: [pick(WORDS), pick(WORDS), pick(WORDS)], active: r() > 0.5, category: 'cat' + ((r() * 20) | 0),
            metadata: { app: 'pixagram/1.0', format: 'markdown', image: 'https://images.example.com/' + ((r() * 1e9) | 0) + '.png' }, active_votes: votes
        };
    }
    return out;
}
const median = a => { a = a.slice().sort((x, y) => x - y); return a[a.length >> 1]; };
export async function run(L, { N = 10000, reps = 5, only = null, packed = false } = {}) {
    const res = {};
    const lacerta = new L.LacertaDB();
    const want = n => !only || only.some(o => n.includes(o));
    const time = async (name, fn, { k = reps, before } = {}) => {
        if (!want(name)) return;
        const t = [];
        for (let i = 0; i < k; i++) { let ctx; if (before) { ctx = await before(i); await new Promise(r => setTimeout(r, 50)); } const s = performance.now(); await fn(i, ctx); t.push(performance.now() - s); }
        res[name] = +median(t).toFixed(3);
    };
    const docs = makeDocs(N);
    const small = makeDocs(2000, 7);
    for (const n of await lacerta.listDatabases()) await lacerta.dropDatabase(n);

    const declare = name => (packed ? { name, packed } : name); // versions before 0.18 only know names
    let db = await lacerta.getDatabase('bench', { collections: [declare('posts')] });
    let posts = await db.getCollection('posts');
    let c = 0;
    const fresh = async (idx) => { const col = await db.createCollection('t' + (c++), { packed }); await col.init(); if (idx) for (const [f, t] of idx) await col.createIndex(f, { type: t }); return col; };
    const IDX = [['created', 'btree'], ['author', 'hash'], ['title', 'text']];

    await time('batchAdd 2000 docs', (i, col) => col.batchAdd(small), { before: () => fresh() });
    await time('batchAdd 2000 docs, 3 indexes', (i, col) => col.batchAdd(small), { before: () => fresh(IDX) });
    await time('add x300 sequential', async (i, col) => { for (let j = 0; j < 300; j++) await col.add(small[j]); }, { before: () => fresh() });
    await time('add x1000 concurrent', (i, col) => Promise.all(small.slice(0, 1000).map(d => col.add(d))), { before: () => fresh() });

    await posts.batchAdd(docs);
    const ids = (await posts.getAll()).map(d => d._id);
    const r = rng(3), rid = () => ids[(r() * ids.length) | 0];
    await time('get x300 sequential, cold', async () => { for (let j = 0; j < 300; j++) await posts.get(rid()); }, { before: () => posts.clearCache() });
    await time('get x1000 concurrent, cold', () => Promise.all(Array.from({ length: 1000 }, () => posts.get(rid()))), { before: () => posts.clearCache() });
    const hot = ids.slice(0, 100); for (const id of hot) await posts.get(id);
    await time('get x10000 cached', async () => { for (let j = 0; j < 10000; j++) await posts.get(hot[j % 100]); }, { k: 3 });
    await time('getAll 10k', () => posts.getAll());
    await time('scan query, 5% match', i => posts.query({ votes_count: { $gte: 950 }, payout: { $gte: -i } }));
    await time('scan query, 50% match', i => posts.query({ votes_count: { $gte: 500 }, payout: { $gte: -i } }));
    await time('sort desc + limit 20', () => posts.query({}, { sort: { created: -1 }, limit: 20 }), { before: () => posts.clearCache() });
    await time('repeated query, 500 results x50', async () => { for (let j = 0; j < 50; j++) await posts.query({ votes_count: { $gte: 950 } }); });
    await time('aggregate group', () => posts.aggregate([{ $group: { _id: '$category', n: { $count: 1 }, avg: { $avg: '$payout' }, max: { $max: '$votes_count' } } }, { $sort: { n: -1 } }]));
    await time('aggregate match+group', () => posts.aggregate([{ $match: { votes_count: { $gte: 100 } } }, { $group: { _id: '$category', n: { $count: 1 }, avg: { $avg: '$payout' }, max: { $max: '$votes_count' } } }, { $sort: { n: -1 } }]), { before: () => posts.clearCache() });

    await time('createIndex btree 10k', () => posts.createIndex('created', { type: 'btree' }), { k: 1 });
    await time('createIndex text 10k', () => posts.createIndex('title', { type: 'text' }), { k: 1 });
    for (const [f, t] of [['created', 'btree'], ['title', 'text'], ['author', 'hash'], ['votes_count', 'btree']]) if (!posts._indexManager.indexes.has(f)) await posts.createIndex(f, { type: t });
    await time('index eq (hash), ~20 docs x50', async () => { for (let j = 0; j < 50; j++) { posts.clearCache(); await posts.query({ author: 'user' + j }); } });
    await time('index range, ~2000 docs', () => posts.query({ created: { $gte: 1.7e12 + 2e9, $lt: 1.7e12 + 4e9 } }), { before: () => posts.clearCache() });
    await time('index range, sort + limit 20', () => posts.query({ created: { $gte: 1.7e12 + 2e9 } }, { sort: { created: -1 }, limit: 20 }), { before: () => posts.clearCache() });
    await time('indexed sort desc + limit 20', () => posts.query({}, { sort: { created: -1 }, limit: 20 }), { before: () => posts.clearCache() });
    await time('text search, 2 words', () => posts.query({ title: { $search: 'dragon ocean' } }), { before: () => posts.clearCache() });
    await time('two indexed fields', () => posts.query({ author: 'user7', votes_count: { $gte: 500 } }), { before: () => posts.clearCache() });

    await time('update x200 sequential', async i => { for (let j = 0; j < 200; j++) await posts.update(ids[j], { votes_count: j + i }); });
    await time('batchUpdate 100 of 10k', i => posts.batchUpdate(ids.slice(100, 200).map(id => ({ id, data: { payout: i } }))));
    const stride = Math.floor(ids.length / 100), scattered = i => Array.from({ length: 100 }, (_, j) => ids[j * stride + i]);
    await time('batchUpdate 100 of 10k, scattered', i => posts.batchUpdate(scattered(i).map(id => ({ id, data: { payout: i } }))));
    await time('batchDelete 100 of 10k, scattered', i => posts.batchDelete(scattered(i + 10)));
    await time('batchAdd 100, random ids', i => posts.batchAdd(small.slice(i * 100, i * 100 + 100).map(d => ({ ...d, _id: ids[(r() * ids.length) | 0] + 'x' + i + r() }))));
    await time('batchDelete 100 of 10k', i => posts.batchDelete(ids.slice(1000 + i * 100, 1100 + i * 100)));

    await time('reopen, 4 indexes ready', async () => {
        db = await lacerta.getDatabase('bench'); posts = await db.getCollection('posts'); await posts.indexesReady();
    }, { before: async () => { await db.close(); } });

    if (want('encrypted')) {
        const sdb = await lacerta.getSecureDatabase('sec', '1234', null, { iterations: 1000 }, { collections: [declare('s')] });
        const s = await sdb.getCollection('s');
        await time('encrypted batchAdd 1000', () => s.batchAdd(small.slice(0, 1000)));
        await time('encrypted getAll 1000+', () => s.getAll(), {});
    }
    if (want('compressed')) {
        const z = await fresh();
        await time('compressed batchAdd 1000', () => z.batchAdd(small.slice(0, 1000), { compressed: true }), { k: 3 });
        await time('compressed getAll 3000', () => z.getAll(), { k: 3 });
    }
    res['_stored KB per 10k'] = +(posts.metadata.sizeKB / posts.metadata.length * 10000).toFixed(0);
    await lacerta.close();
    return res;
}
