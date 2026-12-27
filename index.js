/**
 * LacertaDB V0.18.0 - Production Library
 * @module LacertaDB
 * @version 0.18.0
 * @license MIT
 * @author Pixagram SA
 */

'use strict';

// ========================
// Polyfills
// ========================

if (typeof window !== 'undefined' && !window.requestIdleCallback) {
    // The fallback must hand the callback a deadline object, as the real one does.
    window.requestIdleCallback = function(callback, options) {
        const start = Date.now();
        const delay = options && typeof options.timeout === 'number' ? Math.min(options.timeout, 50) : 1;
        return setTimeout(() => callback({
            didTimeout: false,
            timeRemaining: () => Math.max(0, 50 - (Date.now() - start))
        }), delay);
    };
    window.cancelIdleCallback = clearTimeout;
}

// ========================
// Dependencies
// ========================

import TurboSerial from "@pixagram/turboserial";
import TurboBase64 from "@pixagram/turbobase64";

const VERSION = '0.18.0';

// Default TurboSerial configuration (overridable via LacertaDB constructor).
//
// These options decide how data is written. Whatever they were, TurboSerial reads it back, so they
// can be changed at any time without migrating stored documents.
//
// Documents are trees: "strings" writes a repeated string once but does not track every object, as
// `deduplication: true` does. Set that one if your documents contain cycles or shared references.
const TURBO_SERIAL_DEFAULTS = {
    deduplication: 'strings',
    shareArrayBuffers: false,
    memoryPoolSize: 65536 * 4
};

// ========================
// Internal helpers
// ========================

const _sleep = ms => new Promise(resolve => setTimeout(resolve, ms));

/**
 * Decode the body of a __meta record. Records written since 0.15 store raw
 * bytes under `bytes`; older records store base64 text under `data`
 * (metadata) or `docs` (QuickStore). Returns null when the record is absent
 * or carries no body.
 * @param {object|null} record
 * @param {TurboBase64} base64
 * @returns {Uint8Array|null}
 */
function _metaBytes(record, base64) {
    if (!record) return null;
    if (record.bytes instanceof Uint8Array) return record.bytes;
    if (record.bytes instanceof ArrayBuffer) return new Uint8Array(record.bytes);
    const legacy = typeof record.data === 'string' ? record.data
        : typeof record.docs === 'string' ? record.docs : null;
    return legacy ? base64.decode(legacy) : null;
}

/** localStorage accessors that tolerate environments without it (workers, tests). */
function _lsGet(key) {
    try { return typeof localStorage !== 'undefined' ? localStorage.getItem(key) : null; } catch (e) { return null; }
}
function _lsSet(key, value) {
    try { if (typeof localStorage !== 'undefined') localStorage.setItem(key, value); return true; } catch (e) { return false; }
}
function _lsRemove(key) {
    try { if (typeof localStorage !== 'undefined') localStorage.removeItem(key); } catch (e) { /* ignore */ }
}

/** Dispatch a window CustomEvent when running in a browser; a no-op elsewhere. */
function _emit(name, detail) {
    try {
        if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function' && typeof CustomEvent === 'function') {
            window.dispatchEvent(new CustomEvent(name, { detail }));
        }
    } catch (e) { /* never let telemetry break a database operation */ }
}

/**
 * Schedule `fn` on an idle callback when available, else on a timeout.
 * Returns a cancel function so callers don't have to remember which API
 * produced the handle.
 * @param {Function} fn
 * @param {number} [fallbackMs]
 * @returns {Function} cancel
 */
function _idle(fn, fallbackMs = 200) {
    if (typeof window !== 'undefined' && window.requestIdleCallback) {
        const id = window.requestIdleCallback(fn, { timeout: Math.max(fallbackMs, 1000) });
        return () => window.cancelIdleCallback(id);
    }
    const id = setTimeout(fn, fallbackMs);
    return () => clearTimeout(id);
}

/** True for objects created by {} / Object.create(null) — not arrays, dates, regexps, typed arrays, maps or sets. */
function _isPlainObject(v) {
    if (v === null || typeof v !== 'object') return false;
    const proto = Object.getPrototypeOf(v);
    return proto === Object.prototype || proto === null;
}

/**
 * Structural equality with the semantics a query engine needs: NaN equals
 * NaN, Dates compare by time, RegExps by source+flags, typed arrays by
 * content, plain objects by key set (order-insensitive), arrays by position.
 */
function _deepEqual(a, b) {
    if (a === b) return true;
    if (typeof a === 'number' && typeof b === 'number') return a !== a && b !== b; // NaN
    if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false;
    if (a instanceof Date || b instanceof Date) {
        return a instanceof Date && b instanceof Date && a.getTime() === b.getTime();
    }
    if (a instanceof RegExp || b instanceof RegExp) {
        return a instanceof RegExp && b instanceof RegExp && a.source === b.source && a.flags === b.flags;
    }
    if (Array.isArray(a) || Array.isArray(b)) {
        if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
        for (let i = 0; i < a.length; i++) if (!_deepEqual(a[i], b[i])) return false;
        return true;
    }
    if (ArrayBuffer.isView(a) || ArrayBuffer.isView(b)) {
        if (!ArrayBuffer.isView(a) || !ArrayBuffer.isView(b) || a.constructor !== b.constructor || a.length !== b.length) return false;
        for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
        return true;
    }
    if (a instanceof Map || b instanceof Map) {
        if (!(a instanceof Map) || !(b instanceof Map) || a.size !== b.size) return false;
        for (const [k, v] of a) if (!b.has(k) || !_deepEqual(v, b.get(k))) return false;
        return true;
    }
    if (a instanceof Set || b instanceof Set) {
        if (!(a instanceof Set) || !(b instanceof Set) || a.size !== b.size) return false;
        for (const v of a) {
            let found = b.has(v);
            if (!found && typeof v === 'object') for (const w of b) if (_deepEqual(v, w)) { found = true; break; }
            if (!found) return false;
        }
        return true;
    }
    const ka = Object.keys(a), kb = Object.keys(b);
    if (ka.length !== kb.length) return false;
    for (let i = 0; i < ka.length; i++) {
        const k = ka[i];
        if (!Object.prototype.hasOwnProperty.call(b, k) || !_deepEqual(a[k], b[k])) return false;
    }
    return true;
}

/** Great-circle distance in METERS between two {lat, lng} points. */
function _haversineMeters(a, b) {
    const R = 6371000;
    const toRad = d => d * (Math.PI / 180);
    const dLat = toRad(b.lat - a.lat);
    const dLng = toRad(b.lng - a.lng);
    const h = Math.sin(dLat / 2) * Math.sin(dLat / 2) +
        Math.cos(toRad(a.lat)) * Math.cos(toRad(b.lat)) * Math.sin(dLng / 2) * Math.sin(dLng / 2);
    return R * 2 * Math.atan2(Math.sqrt(h), Math.sqrt(1 - h));
}

const _isGeoPoint = v => v !== null && typeof v === 'object' && typeof v.lat === 'number' && typeof v.lng === 'number';
const _TRUE = () => true;
const _FALSE = () => false;

/** Keys the library manages itself; they never live inside a document's data. */
const _RESERVED_DOC_KEYS = ['_id', '_created', '_modified', '_permanent', '_attachments', '_encrypted', '_compressed'];

/**
 * Copy of a value that came out of TurboSerial: a tree of plain objects, arrays, primitives and a
 * few built-ins. Many times faster than structuredClone(), which takes over for the rare rest.
 * Throws for a cycle.
 */
function _cloneTree(value, depth = 0) {
    if (value === null || typeof value !== 'object') return value;
    if (depth > 500) throw new RangeError('Nested too deeply');
    if (Array.isArray(value)) {
        const out = value.slice();
        for (let i = 0; i < out.length; i++) {
            const v = out[i];
            if (v !== null && typeof v === 'object') out[i] = _cloneTree(v, depth + 1);
        }
        return out;
    }
    if (_isPlainObject(value)) {
        const out = { ...value };
        for (const key in out) {
            const v = out[key];
            if (v !== null && typeof v === 'object') out[key] = _cloneTree(v, depth + 1);
        }
        return out;
    }
    if (value instanceof Date) return new Date(value.getTime());
    if (ArrayBuffer.isView(value) && !(value instanceof DataView)) return new value.constructor(value);
    return structuredClone(value);
}

/** Copy a filter or the like. Values that do not change, or hardly ever (RegExp, Map), are shared. */
function _copyPlain(value) {
    if (value === null || typeof value !== 'object') return value;
    if (Array.isArray(value)) return value.map(_copyPlain);
    if (value instanceof Date) return new Date(value.getTime());
    if (ArrayBuffer.isView(value) && !(value instanceof DataView)) return value.slice();
    if (!_isPlainObject(value)) return value;
    const out = {};
    for (const key of Object.keys(value)) out[key] = _copyPlain(value[key]);
    return out;
}

/** The number of documents a limit stands for: Infinity if it is none. */
const _limitOf = limit => (limit > 0 ? Math.floor(limit) : Infinity);

/** Run `fn` over `items`, a few at a time; the results come in the order of the items. */
async function _mapLimited(items, limit, fn) {
    const results = new Array(items.length);
    let next = 0;
    const lane = async () => {
        while (next < items.length) {
            const i = next++;
            results[i] = await fn(items[i]);
        }
    };
    await Promise.all(Array.from({ length: Math.min(limit, items.length) }, lane));
    return results;
}

/** Runs tasks that concern the same document one after the other, and all others side by side. */
class _DocumentLocks {
    constructor() {
        this._tails = new Map(); // docId → promise that settles when its last holder is done
    }

    async run(ids, task) {
        let release;
        const mine = new Promise(resolve => { release = resolve; });
        const earlier = [];
        // All ids are claimed in one go, so two tasks can never wait for each other
        for (const id of ids) {
            const tail = this._tails.get(id);
            if (tail === mine) continue;
            if (tail !== undefined) earlier.push(tail);
            this._tails.set(id, mine);
        }
        try {
            if (earlier.length > 0) await Promise.all(earlier);
            return await task();
        } finally {
            release();
            for (const id of ids) if (this._tails.get(id) === mine) this._tails.delete(id);
        }
    }
}

// ========================
// Quick Store (Optimized)
// ========================

/**
 * Optimized QuickStore.
 * All documents live in an in-memory Map for O(1) reads (no serialization overhead).
 * IndexedDB is the persistence backend (non-blocking, no 5MB limit).
 * Persistence:
 *   - Hydration happens once, from the __meta record Database.init() reads in
 *     the same transaction as the other metadata (hydrate()).
 *   - add/update/delete schedule a debounced persist of the whole store as one
 *     raw-byte blob. The dirty flag is only cleared once IDB reports the
 *     transaction complete; a failed write is retried on the next schedule.
 *   - flush() forces the pending write and resolves when it has landed.
 */
class QuickStore {
    constructor(dbName, serializer, base64, idb = null) {
        this._dbName = dbName;
        this._serializer = serializer;
        this._base64 = base64;
        this._idb = idb; // for async persistence: see _withIDB()
        this._metaKey = `quickstore_${dbName}`;

        // In-memory cache: docId → deserialized data
        this._docs = new Map();
        this._hydrated = false;

        // Persistence state
        this._dirty = false;
        this._cancelSave = null;
        this._persisting = null;      // in-flight write promise
        this._lastError = null;
        this._retryDelay = 1000;
        this._corruptRecord = null;   // unreadable record found at hydration; quarantined before the first overwrite
        this._legacyKeys = null;      // localStorage keys to delete once the migrated data is safely in IDB
        this._sealed = false;
        this._destroyed = false;
    }

    /** Refuse further changes, for lack of a way to keep them. */
    seal() {
        this._sealed = true;
    }

    /** Stop saving. What has not been flushed is given up. */
    destroy() {
        this.seal();
        this._destroyed = true;
        this._cancelTimer();
    }

    /** @param {IDBDatabase|function} idb see _withIDB() */
    setIDB(idb) {
        this._idb = idb;
    }

    /**
     * Hydrate from an already-read __meta record (or null when none exists).
     * Throws nothing: an unreadable record is quarantined under a separate
     * key by the next persist instead of being overwritten.
     * @param {object|null} record
     */
    hydrate(record) {
        if (this._hydrated) return;

        const bytes = _metaBytes(record, this._base64);
        if (bytes) {
            try {
                const entries = this._serializer.deserialize(bytes);
                if (Array.isArray(entries)) {
                    for (const [docId, data] of entries) {
                        this._docs.set(docId, data);
                    }
                }
            } catch (e) {
                console.warn('QuickStore data is unreadable; starting empty and quarantining the stored blob.', e);
                this._corruptRecord = record;
            }
        } else if (!record) {
            // Nothing in IDB yet — pick up legacy localStorage data, if any
            this._hydrateFromLocalStorage();
        }
        this._hydrated = true;
    }

    /** Hydrate all quickstore docs from IDB (reads the record itself). */
    async hydrateFromIDB() {
        if (this._hydrated) return;
        const record = this._idb ? await _withIDB(this._idb, db => Database._readMeta(db, this._metaKey)) : null;
        this.hydrate(record);
    }

    /** Legacy localStorage hydration (migration). Keys are removed only after the IDB write succeeds. */
    _hydrateFromLocalStorage() {
        const keyPrefix = `lacertadb_${this._dbName}_quickstore_`;
        const indexKey = `${keyPrefix}index`;
        const indexStr = _lsGet(indexKey);
        if (!indexStr) return;
        try {
            const decoded = this._base64.decode(indexStr);
            const list = this._serializer.deserialize(decoded);
            const keys = [indexKey];
            for (const docId of list) {
                const key = `${keyPrefix}data_${docId}`;
                const stored = _lsGet(key);
                keys.push(key);
                if (stored) {
                    try {
                        const decodedDoc = this._base64.decode(stored);
                        this._docs.set(docId, this._serializer.deserialize(decodedDoc));
                    } catch (e) { /* skip corrupted */ }
                }
            }
            if (this._docs.size > 0) {
                this._legacyKeys = keys;
                this._dirty = true;
                this._scheduleSave();
            } else {
                keys.forEach(_lsRemove);
            }
        } catch (e) {
            console.warn('QuickStore localStorage hydration failed.', e);
        }
    }

    _ensureHydrated() {
        if (!this._hydrated) {
            // Writing before hydration would overwrite the persisted store with
            // a partial one on the next persist. Fail loudly instead.
            throw new LacertaDBError('QuickStore is not hydrated yet', 'QUICKSTORE_NOT_HYDRATED');
        }
    }

    _ensureWritable() {
        this._ensureHydrated();
        if (this._sealed) throw this._closedError();
    }

    _closedError() {
        return new LacertaDBError(`Database '${this._dbName}' is closed`, 'DATABASE_CLOSED');
    }

    _cancelTimer() {
        if (this._cancelSave) {
            this._cancelSave();
            this._cancelSave = null;
        }
    }

    /** Schedule debounced persistence */
    _scheduleSave(delay) {
        if (this._cancelSave || this._destroyed) return;
        this._cancelSave = _idle(() => {
            this._cancelSave = null;
            this._persistDirty();
        }, delay === undefined ? 200 : delay);
    }

    /**
     * Persist the whole store as one blob. Returns the write promise. The
     * dirty flag is only cleared on success; on failure the store stays dirty
     * and a retry is scheduled.
     * @returns {Promise<void>}
     */
    _persistDirty() {
        if (this._persisting) return this._persisting;
        if (!this._dirty || !this._idb || this._destroyed) return Promise.resolve();

        let bytes;
        try {
            bytes = this._serializer.serialize(Array.from(this._docs.entries()));
        } catch (e) {
            this._lastError = e;
            console.error('QuickStore serialization failed:', e);
            return Promise.resolve();
        }

        const legacyKeys = this._legacyKeys;
        this._dirty = false;

        const records = [{ _id: this._metaKey, bytes }];
        if (this._corruptRecord) records.push({ ...this._corruptRecord, _id: `${this._metaKey}_corrupt_${Date.now()}` });

        this._persisting = _withIDB(this._idb, db => Database._writeMetaMany(db, records)).then(() => {
            this._persisting = null;
            this._corruptRecord = null;
            if (legacyKeys) {
                legacyKeys.forEach(_lsRemove);
                if (this._legacyKeys === legacyKeys) this._legacyKeys = null;
            }
            this._lastError = null;
            if (this._dirty) this._scheduleSave();
        }, e => {
            this._persisting = null;
            this._lastError = e;
            this._dirty = true;
            if (this._destroyed || e.code === 'DATABASE_CLOSED') return;
            console.error('QuickStore IDB save failed; will retry.', e);
            this._scheduleSave(this._retryDelay);
        });
        return this._persisting;
    }

    /**
     * Force any pending persistence to complete.
     * @returns {Promise<void>} rejects if the data could not be written
     */
    async flush() {
        this._cancelTimer();
        if (this._persisting) await this._persisting; // may have begun before the last change
        for (let attempt = 0; attempt < 3; attempt++) {
            if (!this._dirty) return;
            await this._persistDirty();
            if (!this._lastError) return;
            if (_isHopeless(this._lastError)) throw this._lastError;
        }
        throw new LacertaDBError('QuickStore flush failed', 'QUICKSTORE_FLUSH_FAILED', this._lastError);
    }

    add(docId, data) {
        this._ensureWritable();
        this._docs.set(docId, data);
        this._dirty = true;
        this._scheduleSave();
        return true;
    }

    get(docId) {
        this._ensureHydrated();
        const data = this._docs.get(docId);
        return data !== undefined ? data : null;
    }

    update(docId, data) {
        return this.add(docId, data);
    }

    delete(docId) {
        this._ensureWritable();
        if (this._docs.has(docId)) {
            this._docs.delete(docId);
            this._dirty = true;
            this._scheduleSave();
        }
    }

    getAll() {
        this._ensureHydrated();
        const results = [];
        for (const [docId, data] of this._docs) {
            results.push({ _id: docId, ...data });
        }
        return results;
    }

    query(filter = {}) {
        if (Object.keys(filter).length === 0) return this.getAll();
        return this.getAll().filter(queryEngine.compile(filter));
    }

    /**
     * Drop every document, in memory and in IDB.
     * @returns {Promise<void>} rejects if that could not be written; it is tried again then
     */
    async clear() {
        if (this._sealed) throw this._closedError(); // it need not be hydrated
        this._docs.clear();
        this._corruptRecord = null;
        _lsRemove(`lacertadb_${this._dbName}_quickstore_index`);
        this._dirty = true;
        await this.flush();
    }

    get size() {
        this._ensureHydrated();
        return this._docs.size;
    }
}

// ========================
// Global IndexedDB Connection Pool
// ========================

class IndexedDBConnectionPool {
    constructor() {
        this._connections = new Map();
        this._refCounts = new Map();
    }

    async getConnection(dbName, version = 1, upgradeCallback) {
        const key = `${dbName}_v${version}`;

        if (this._connections.has(key)) {
            this._refCounts.set(key, (this._refCounts.get(key) || 0) + 1);
            return this._connections.get(key);
        }

        const db = await new Promise((resolve, reject) => {
            const request = indexedDB.open(dbName, version);
            request.onerror = () => reject(new LacertaDBError(
                'Failed to open database', 'DATABASE_OPEN_FAILED', request.error
            ));
            request.onsuccess = () => resolve(request.result);
            request.onupgradeneeded = event => {
                if (upgradeCallback) {
                    upgradeCallback(event.target.result, event.oldVersion, event.newVersion);
                }
            };
        });

        // Ensure we handle unexpected closures
        db.onclose = () => {
            this._connections.delete(key);
            this._refCounts.delete(key);
        };

        this._connections.set(key, db);
        this._refCounts.set(key, 1);
        return db;
    }

    releaseConnection(dbName, version = 1) {
        const key = `${dbName}_v${version}`;
        const refCount = this._refCounts.get(key) || 0;

        if (refCount <= 1) {
            const db = this._connections.get(key);
            if (db) {
                db.close();
                this._connections.delete(key);
                this._refCounts.delete(key);
            }
        } else {
            this._refCounts.set(key, refCount - 1);
        }
    }

    closeAll() {
        for (const db of this._connections.values()) {
            db.close();
        }
        this._connections.clear();
        this._refCounts.clear();
    }
}

// ========================
// Async Mutex
// ========================

class AsyncMutex {
    constructor() {
        this._queue = [];
        this._headIndex = 0;
        this._locked = false;
    }

    acquire() {
        return new Promise(resolve => {
            this._queue.push(resolve);
            this._dispatch();
        });
    }

    release() {
        this._locked = false;
        this._dispatch();
    }

    async runExclusive(callback) {
        const release = await this.acquire();
        try {
            return await callback();
        } finally {
            release();
        }
    }

    _dispatch() {
        if (this._locked || this._headIndex >= this._queue.length) {
            return;
        }
        this._locked = true;
        const resolve = this._queue[this._headIndex++];
        resolve(() => this.release());

        // Compact when the consumed portion exceeds half the array
        if (this._headIndex > 1000 && this._headIndex > (this._queue.length >>> 1)) {
            this._queue = this._queue.slice(this._headIndex);
            this._headIndex = 0;
        }
    }
}

// ========================
// Custom Errors
// ========================

class LacertaDBError extends Error {
    constructor(message, code, originalError) {
        super(message);
        this.name = 'LacertaDBError';
        this.code = code;
        this.originalError = originalError || null;
        this._ts = Date.now();
    }
    get timestamp() { return new Date(this._ts).toISOString(); }
}

// ========================
// LRU Cache Implementation
// ========================

class LRUCache {
    constructor(maxSize = 100, ttl = null) {
        this._maxSize = maxSize;
        this._ttl = ttl;
        this._cache = new Map();
        // Map maintains insertion order, so we don't need a separate array
    }

    get(key) {
        const item = this._cache.get(key);
        if (!item) return null;

        if (this._ttl && (Date.now() - item.ts > this._ttl)) {
            this._cache.delete(key);
            return null;
        }

        // Refresh access order (delete and re-set moves it to the end)
        this._cache.delete(key);
        this._cache.set(key, item);
        return item.value;
    }

    set(key, value) {
        if (this._cache.has(key)) this._cache.delete(key);
        else if (this._cache.size >= this._maxSize) {
            // Remove the first (oldest) item
            this._cache.delete(this._cache.keys().next().value);
        }
        this._cache.set(key, { value, ts: Date.now() });
    }

    delete(key) { return this._cache.delete(key); }
    clear() { this._cache.clear(); }
    has(key) {
        const item = this._cache.get(key);
        if (!item) return false;
        if (this._ttl && (Date.now() - item.ts > this._ttl)) {
            this._cache.delete(key);
            return false;
        }
        return true;
    }
    get size() { return this._cache.size; }
}

// ========================
// LFU Cache Implementation
// ========================

class LFUCache {
    constructor(maxSize = 100, ttl = null) {
        this._maxSize = maxSize;
        this._ttl = ttl;
        this._cache = new Map();          // key → value
        this._frequencies = new Map();    // key → frequency
        this._timestamps = new Map();     // key → insertion timestamp
        this._buckets = new Map();        // frequency → Set<key>
        this._minFreq = 0;
    }

    get(key) {
        if (!this._cache.has(key)) {
            return null;
        }

        if (this._ttl) {
            const timestamp = this._timestamps.get(key);
            if (Date.now() - timestamp > this._ttl) {
                this.delete(key);
                return null;
            }
        }

        // Promote: remove from old bucket, add to new bucket
        const oldFreq = this._frequencies.get(key) || 1;
        const newFreq = oldFreq + 1;
        this._frequencies.set(key, newFreq);

        const oldBucket = this._buckets.get(oldFreq);
        if (oldBucket) {
            oldBucket.delete(key);
            if (oldBucket.size === 0) {
                this._buckets.delete(oldFreq);
                if (this._minFreq === oldFreq) this._minFreq = newFreq;
            }
        }

        if (!this._buckets.has(newFreq)) this._buckets.set(newFreq, new Set());
        this._buckets.get(newFreq).add(key);

        return this._cache.get(key);
    }

    set(key, value) {
        if (this._maxSize <= 0) return;

        if (this._cache.has(key)) {
            this._cache.set(key, value);
            this.get(key); // triggers frequency promotion
            return;
        }

        if (this._cache.size >= this._maxSize) {
            // O(1) eviction: grab any key from the lowest-frequency bucket
            const minBucket = this._buckets.get(this._minFreq);
            if (minBucket && minBucket.size > 0) {
                const evictKey = minBucket.values().next().value;
                this.delete(evictKey);
            }
        }

        this._cache.set(key, value);
        this._frequencies.set(key, 1);
        this._timestamps.set(key, Date.now());

        if (!this._buckets.has(1)) this._buckets.set(1, new Set());
        this._buckets.get(1).add(key);
        this._minFreq = 1;
    }

    delete(key) {
        if (!this._cache.has(key)) return false;

        const freq = this._frequencies.get(key) || 1;
        const bucket = this._buckets.get(freq);
        if (bucket) {
            bucket.delete(key);
            if (bucket.size === 0) this._buckets.delete(freq);
        }

        this._frequencies.delete(key);
        this._timestamps.delete(key);
        return this._cache.delete(key);
    }

    clear() {
        this._cache.clear();
        this._frequencies.clear();
        this._timestamps.clear();
        this._buckets.clear();
        this._minFreq = 0;
    }

    has(key) {
        return this.get(key) !== null;
    }

    get size() {
        return this._cache.size;
    }
}

// ========================
// TTL Cache Implementation
// ========================

class TTLCache {
    constructor(ttl = 60000) {
        this._ttl = ttl;
        this._cache = new Map();       // key → { value, ts }, oldest first
        this._sweepTimer = null;       // set while there is something to expire
    }

    get(key) {
        const entry = this._cache.get(key);
        if (!entry) return null;

        // Lazy eviction: check TTL on read
        if (Date.now() - entry.ts > this._ttl) {
            this._cache.delete(key);
            return null;
        }
        return entry.value;
    }

    set(key, value) {
        this._cache.delete(key); // to the end, to stay ordered by age
        this._cache.set(key, { value, ts: Date.now() });
        if (this._sweepTimer === null) this._sweepTimer = setTimeout(() => this._sweep(), this._ttl);
    }

    delete(key) {
        return this._cache.delete(key);
    }

    clear() {
        this._cache.clear();
    }

    has(key) {
        return this.get(key) !== null;
    }

    get size() {
        return this._cache.size;
    }

    /** Drop what has expired, then sleep until the next entry can expire. */
    _sweep() {
        this._sweepTimer = null;
        const now = Date.now();
        for (const [key, entry] of this._cache) {
            const left = entry.ts + this._ttl - now;
            if (left >= 0) {
                this._sweepTimer = setTimeout(() => this._sweep(), left + 1);
                return;
            }
            this._cache.delete(key);
        }
    }

    destroy() {
        clearTimeout(this._sweepTimer);
        this._sweepTimer = null;
        this._cache.clear();
    }
}

// ========================
// Cache Strategy System
// ========================

class CacheStrategy {
    constructor(config = {}) {
        this._config = config;
        this._cache = this._createCache();
    }

    get cache() {
        if (!this._cache) {
            this._cache = this._createCache();
        }
        return this._cache;
    }

    _createCache() {
        const type = this._config.type || 'lru';
        const max = this._config.maxSize || 100;
        const ttl = this._config.ttl;

        if (type === 'none' || this._config.enabled === false) return null;
        if (type === 'ttl') return new TTLCache(ttl);
        if (type === 'lfu') return new LFUCache(max, ttl);
        return new LRUCache(max, ttl);
    }

    get(key) {
        if (!this.cache) return null;
        return this.cache.get(key);
    }

    set(key, value) {
        if (!this.cache) return;
        this.cache.set(key, value);
    }

    delete(key) {
        if (!this.cache) return;
        this.cache.delete(key);
    }

    clear() {
        if (!this.cache) return;
        this.cache.clear();
    }

    updateStrategy(newConfig) {
        this._config = {...this._config, ...newConfig};
        this._cache = null;
    }

    destroy() {
        if (this._cache && this._cache.destroy) {
            this._cache.destroy();
        } else if (this._cache && this._cache.clear) {
            this._cache.clear();
        }
        this._cache = null;
    }
}

// ========================
// Compression Utility (Fixed)
// ========================

class BrowserCompressionUtility {
    // Magic header to distinguish compressed data.
    // 0x01 = Compressed (Deflate), 0x00 = Raw

    /**
     * Payloads smaller than this are stored raw: a DecompressionStream
     * pipeline per document costs far more than it saves, and deflate usually
     * grows tiny inputs.
     */
    static get MIN_COMPRESS_BYTES() { return 256; }

    /** Everything a (De)CompressionStream makes of `input`, after `reserve` free bytes. */
    static async _pump(stream, input, reserve = 0) {
        const writer = stream.writable.getWriter();
        // Not awaited: a write may only settle once its output is read. Errors reach the reader too.
        writer.write(input).catch(() => {});
        writer.close().catch(() => {});

        const reader = stream.readable.getReader();
        const chunks = [];
        let size = reserve;
        for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            chunks.push(value);
            size += value.byteLength;
        }
        const output = new Uint8Array(size);
        let at = reserve;
        for (const chunk of chunks) {
            output.set(chunk, at);
            at += chunk.byteLength;
        }
        return output;
    }

    async compress(input, minSize = BrowserCompressionUtility.MIN_COMPRESS_BYTES) {
        if (!(input instanceof Uint8Array)) {
            throw new TypeError('Input must be Uint8Array');
        }
        if (input.byteLength < minSize) {
            return this.compressSync(input); // raw marker, same wire format
        }
        try {
            const result = await BrowserCompressionUtility._pump(new CompressionStream('deflate'), input, 1);
            if (result.byteLength > input.byteLength) {
                return this.compressSync(input); // deflate didn't help — store raw
            }
            result[0] = 0x01; // Compressed marker
            return result;
        } catch (error) {
            // Fallback to raw if compression not supported
            return this.compressSync(input);
        }
    }

    /** The result may share memory with the input. */
    async decompress(input) {
        if (!BrowserCompressionUtility._isDeflated(input)) return this.decompressSync(input);
        try {
            return await BrowserCompressionUtility._pump(new DecompressionStream('deflate'), input.subarray(1));
        } catch (e) {
            throw new LacertaDBError('Decompression failed', 'DECOMPRESS_FAILED', e);
        }
    }

    static _isDeflated(input) {
        if (!(input instanceof Uint8Array)) {
            throw new TypeError('Input must be Uint8Array');
        }
        return input.length > 0 && input[0] === 0x01;
    }

    /**
     * Synchronous "compression" — real CompressionStream requires async,
     * so we prepend the raw marker (0x00) for format compatibility with
     * the async decompress path. Without this marker, a doc packed via
     * packSync could be silently misread by the async unpack path.
     */
    compressSync(input) {
        if (!(input instanceof Uint8Array)) {
            throw new TypeError('Input must be Uint8Array');
        }
        const result = new Uint8Array(input.byteLength + 1);
        result[0] = 0x00; // Raw marker
        result.set(input, 1);
        return result;
    }

    /** The result may share memory with the input. */
    decompressSync(input) {
        if (BrowserCompressionUtility._isDeflated(input)) {
            // Deflate-compressed data — can't decompress synchronously
            throw new LacertaDBError(
                'Cannot synchronously decompress deflate data. Use async unpack() instead.',
                'SYNC_DECOMPRESS_NOT_SUPPORTED'
            );
        }
        // 0x00 (raw) or legacy (no marker): strip marker if present
        return input.length > 0 && input[0] === 0x00 ? input.subarray(1) : input;
    }
}

// Shared singleton — BrowserCompressionUtility is stateless
const _sharedCompression = new BrowserCompressionUtility();

// ========================
// Browser Encryption Utility
// ========================

class BrowserEncryptionUtility {
    async encrypt(data, password) {
        const encoder = new TextEncoder();
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));

        const passwordBuffer = encoder.encode(password);
        const keyMaterial = await crypto.subtle.importKey(
            'raw',
            passwordBuffer,
            'PBKDF2',
            false,
            ['deriveBits', 'deriveKey']
        );

        const key = await crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: salt,
                iterations: 600000,
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );

        const encrypted = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            key,
            data
        );

        const result = new Uint8Array(salt.length + iv.length + encrypted.byteLength);
        result.set(salt, 0);
        result.set(iv, salt.length);
        result.set(new Uint8Array(encrypted), salt.length + iv.length);

        return result;
    }

    async decrypt(encryptedData, password) {
        const encoder = new TextEncoder();
        const salt = encryptedData.slice(0, 16);
        const iv = encryptedData.slice(16, 28);
        const data = encryptedData.slice(28);

        const passwordBuffer = encoder.encode(password);
        const keyMaterial = await crypto.subtle.importKey(
            'raw',
            passwordBuffer,
            'PBKDF2',
            false,
            ['deriveBits', 'deriveKey']
        );

        const key = await crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: salt,
                iterations: 600000,
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );

        const decrypted = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv },
            key,
            data
        );

        return new Uint8Array(decrypted);
    }
}

// ========================
// Secure Database Encryption (Master Key Wrapping)
// ========================

class SecureDatabaseEncryption {
    constructor(config = {}, serializer, base64) {
        this._iterations = config.iterations || 600000; // Increased to OWASP recommendation
        this._hashAlgorithm = config.hashAlgorithm || 'SHA-256';
        this._keyLength = config.keyLength || 256;
        this._saltLength = config.saltLength || 32;
        this._initialized = false;
        this._serializer = serializer;
        this._base64 = base64;

        this._masterKey = null; // The actual key used for data encryption
        this._hmacKey = null;   // Key for HMAC operations
        this._salt = null;      // Salt for KEK derivation
        this._wrappedKeyBlob = null; // Encrypted master key
    }

    get initialized() { return this._initialized; }

    async initialize(pin, existingMetadata = null) {
        if (this._initialized) {
            throw new LacertaDBError('Database encryption already initialized', 'ENCRYPTION_ALREADY_INITIALIZED');
        }

        const enc = new TextEncoder();
        const pinBytes = enc.encode(pin);

        if (existingMetadata) {
            // Load existing. The KDF parameters that produced the stored wrapped
            // key win over the constructor config — otherwise changing a default
            // would lock every existing database out.
            if (existingMetadata.iterations) this._iterations = existingMetadata.iterations;
            if (existingMetadata.hashAlgorithm) this._hashAlgorithm = existingMetadata.hashAlgorithm;
            if (existingMetadata.keyLength) this._keyLength = existingMetadata.keyLength;
            if (existingMetadata.saltLength) this._saltLength = existingMetadata.saltLength;
            this._wrappedKeyBlob = existingMetadata.wrappedKey; // needed by changePin()/exportMetadata()
            this._salt = this._base64.decode(existingMetadata.salt);
            const kek = await this._deriveKEK(pinBytes, this._salt);

            // Unwrap Master Key
            const wrappedBytes = this._base64.decode(existingMetadata.wrappedKey);
            const iv = wrappedBytes.slice(0, 12);
            const encryptedMK = wrappedBytes.slice(12);

            try {
                const rawKeysBuffer = await crypto.subtle.decrypt(
                    { name: 'AES-GCM', iv }, kek, encryptedMK
                );
                await this._importMasterKeys(rawKeysBuffer);
            } catch (e) {
                throw new LacertaDBError('Invalid PIN or corrupted key data', 'INVALID_PIN');
            }
        } else {
            // New Database
            this._salt = crypto.getRandomValues(new Uint8Array(this._saltLength));
            const kek = await this._deriveKEK(pinBytes, this._salt);

            // Generate Master Keys (64 bytes: 32 enc + 32 hmac)
            const rawKeys = crypto.getRandomValues(new Uint8Array(64));
            await this._importMasterKeys(rawKeys.buffer);

            // Wrap Master Key
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const encryptedMK = await crypto.subtle.encrypt(
                { name: 'AES-GCM', iv }, kek, rawKeys
            );

            const wrappedKey = new Uint8Array(12 + encryptedMK.byteLength);
            wrappedKey.set(iv, 0);
            wrappedKey.set(new Uint8Array(encryptedMK), 12);

            this._wrappedKeyBlob = this._base64.encode(wrappedKey);
        }

        this._initialized = true;
        return this.exportMetadata();
    }

    async _deriveKEK(pinBytes, salt) {
        const keyMaterial = await crypto.subtle.importKey(
            'raw', pinBytes, 'PBKDF2', false, ['deriveBits', 'deriveKey']
        );
        return crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: salt,
                iterations: this._iterations,
                hash: this._hashAlgorithm
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            false,
            ['encrypt', 'decrypt']
        );
    }

    async _importMasterKeys(rawBuffer) {
        const rawBytes = new Uint8Array(rawBuffer);
        const encBytes = rawBytes.slice(0, 32);
        const hmacBytes = rawBytes.slice(32, 64);

        this._masterKey = await crypto.subtle.importKey(
            'raw', encBytes, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']
        );
        this._hmacKey = await crypto.subtle.importKey(
            'raw', hmacBytes, { name: 'HMAC', hash: 'SHA-256' }, true, ['sign', 'verify']
        );
    }

    async _exportMasterKeys() {
        const encBytes = await crypto.subtle.exportKey('raw', this._masterKey);
        const hmacBytes = await crypto.subtle.exportKey('raw', this._hmacKey);
        const raw = new Uint8Array(64);
        raw.set(new Uint8Array(encBytes), 0);
        raw.set(new Uint8Array(hmacBytes), 32);
        return raw;
    }

    async changePin(oldPin, newPin) {
        if (!this._initialized) {
            throw new LacertaDBError('Database encryption not initialized', 'ENCRYPTION_NOT_INITIALIZED');
        }

        // Verify old PIN by attempting to unwrap current master key
        const oldKek = await this._deriveKEK(new TextEncoder().encode(oldPin), this._salt);
        const currentWrappedBytes = this._base64.decode(this._wrappedKeyBlob);
        const currentIv = currentWrappedBytes.slice(0, 12);
        const currentEncMK = currentWrappedBytes.slice(12);
        try {
            await crypto.subtle.decrypt({ name: 'AES-GCM', iv: currentIv }, oldKek, currentEncMK);
        } catch (e) {
            throw new LacertaDBError('Invalid old PIN', 'INVALID_PIN');
        }

        // Derive new KEK
        const newSalt = crypto.getRandomValues(new Uint8Array(this._saltLength));
        const newKek = await this._deriveKEK(new TextEncoder().encode(newPin), newSalt);

        // Export current Master Keys (Cleartext in RAM only briefly)
        const rawKeys = await this._exportMasterKeys();

        // Encrypt Master Keys with NEW KEK
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const encryptedMK = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv }, newKek, rawKeys
        );

        const wrappedKey = new Uint8Array(12 + encryptedMK.byteLength);
        wrappedKey.set(iv, 0);
        wrappedKey.set(new Uint8Array(encryptedMK), 12);

        // Update State
        this._salt = newSalt;
        this._wrappedKeyBlob = this._base64.encode(wrappedKey);

        return this.exportMetadata();
    }

    async encrypt(data) {
        if (!this._initialized) {
            throw new LacertaDBError('Database encryption not initialized', 'ENCRYPTION_NOT_INITIALIZED');
        }

        let dataBytes;
        if (typeof data === 'string') {
            dataBytes = new TextEncoder().encode(data);
        } else if (data instanceof Uint8Array) {
            dataBytes = data;
        } else {
            dataBytes = this._serializer.serialize(data);
        }

        const iv = crypto.getRandomValues(new Uint8Array(12));
        const encryptedData = new Uint8Array(await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            this._masterKey,
            dataBytes
        ));

        // iv (12) | ciphertext | HMAC of both (32)
        const result = new Uint8Array(12 + encryptedData.length + 32);
        result.set(iv, 0);
        result.set(encryptedData, 12);
        const hmac = await crypto.subtle.sign('HMAC', this._hmacKey, result.subarray(0, -32));
        result.set(new Uint8Array(hmac), 12 + encryptedData.length);
        return result;
    }

    async decrypt(encryptedPackage) {
        if (!this._initialized) {
            throw new LacertaDBError('Database encryption not initialized', 'ENCRYPTION_NOT_INITIALIZED');
        }

        if (!(encryptedPackage instanceof Uint8Array)) {
            throw new TypeError('Encrypted data must be Uint8Array');
        }

        const isValid = encryptedPackage.length >= 44 && await crypto.subtle.verify(
            'HMAC',
            this._hmacKey,
            encryptedPackage.subarray(-32),
            encryptedPackage.subarray(0, -32)
        );

        if (!isValid) {
            throw new LacertaDBError('HMAC verification failed - data may be tampered', 'HMAC_VERIFICATION_FAILED');
        }

        const decryptedData = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv: encryptedPackage.subarray(0, 12) },
            this._masterKey,
            encryptedPackage.subarray(12, -32)
        );

        return new Uint8Array(decryptedData);
    }

    async encryptPrivateKey(privateKey, additionalAuth = '') {
        if (!this._initialized) {
            throw new LacertaDBError('Database encryption not initialized', 'ENCRYPTION_NOT_INITIALIZED');
        }

        const encoder = new TextEncoder();
        const authData = encoder.encode(additionalAuth);

        let keyData;
        if (typeof privateKey === 'string') {
            keyData = encoder.encode(privateKey);
        } else if (privateKey instanceof Uint8Array) {
            keyData = privateKey;
        } else {
            keyData = this._serializer.serialize(privateKey);
        }

        const iv = crypto.getRandomValues(new Uint8Array(12));

        const encryptedKey = await crypto.subtle.encrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: authData,
                tagLength: 128
            },
            this._masterKey,
            keyData
        );

        const authLength = new Uint32Array([authData.length]);
        const result = new Uint8Array(
            12 + 4 + authData.length + encryptedKey.byteLength
        );

        result.set(iv, 0);
        result.set(new Uint8Array(authLength.buffer), 12);
        result.set(authData, 16);
        result.set(new Uint8Array(encryptedKey), 16 + authData.length);

        return this._base64.encode(result);
    }

    async decryptPrivateKey(encryptedKeyString, additionalAuth = '') {
        if (!this._initialized) {
            throw new LacertaDBError('Database encryption not initialized', 'ENCRYPTION_NOT_INITIALIZED');
        }

        const encryptedPackage = this._base64.decode(encryptedKeyString);

        const iv = encryptedPackage.slice(0, 12);
        const authLengthBytes = encryptedPackage.slice(12, 16);
        const authLength = new Uint32Array(authLengthBytes.buffer)[0];
        const authData = encryptedPackage.slice(16, 16 + authLength);
        const encryptedKey = encryptedPackage.slice(16 + authLength);

        const encoder = new TextEncoder();
        const expectedAuth = encoder.encode(additionalAuth);

        if (!this._arrayEquals(authData, expectedAuth)) {
            throw new LacertaDBError('Additional authentication data mismatch', 'AAD_MISMATCH');
        }

        const decryptedKey = await crypto.subtle.decrypt(
            {
                name: 'AES-GCM',
                iv,
                additionalData: authData,
                tagLength: 128
            },
            this._masterKey,
            encryptedKey
        );

        return new TextDecoder().decode(decryptedKey);
    }

    static generateSecurePIN(length = 6) {
        const digits = [];
        const buf = new Uint8Array(1);
        while (digits.length < length) {
            crypto.getRandomValues(buf);
            // Rejection sampling: only accept values 0-249 to avoid modulo bias
            if (buf[0] < 250) {
                digits.push((buf[0] % 10).toString());
            }
        }
        return digits.join('');
    }

    destroy() {
        this._masterKey = null;
        this._hmacKey = null;
        this._initialized = false;
    }

    _arrayEquals(a, b) {
        if (a.length !== b.length) return false;
        // Constant-time comparison to prevent timing attacks
        let diff = 0;
        for (let i = 0; i < a.length; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff === 0;
    }

    exportMetadata() {
        return {
            salt: this._base64.encode(this._salt),
            wrappedKey: this._wrappedKeyBlob,
            iterations: this._iterations,
            algorithm: 'AES-GCM-256',
            kdf: 'PBKDF2',
            hashAlgorithm: this._hashAlgorithm,
            keyLength: this._keyLength,
            saltLength: this._saltLength
        };
    }

    importMetadata(metadata) { /* Managed via initialize */ }
}

// ========================
// Ordered Index
// ========================

/**
 * Total order over index keys. JavaScript's <, > and === are not one once types are mixed or
 * undefined, null and NaN appear.
 *
 * Order: undefined < null < booleans < numbers and bigints < strings < Dates < other objects.
 * @param {*} a
 * @param {*} b
 * @returns {number} -1 if a<b, 0 if a===b, 1 if a>b
 */
function _btreeCmp(a, b) {
    // Small enough to be inlined into every search; the two same-type
    // cases that dominate real indexes never leave it.
    if (a === b) return 0;
    if (typeof a === 'number' && typeof b === 'number' && a === a && b === b) return a < b ? -1 : 1;
    if (typeof a === 'string' && typeof b === 'string') return a < b ? -1 : 1;
    return _btreeCmpSlow(a, b);
}

function _btreeTypeRank(v) {
    if (v === undefined) return 0;
    if (v === null) return 1;
    switch (typeof v) {
        case 'boolean': return 2;
        case 'number': case 'bigint': return 3;
        case 'string': return 4;
        case 'object': return v instanceof Date ? 5 : 6;
        default: return 7; // symbol, function
    }
}

/** String(v), which fails for an object without a prototype. */
function _stringForm(v) {
    try { return String(v); } catch (e) { return Object.prototype.toString.call(v); }
}

/** Mixed types, NaN, Dates, bigints, booleans, objects: total order by rank, then within rank. */
function _btreeCmpSlow(a, b) {
    const ra = _btreeTypeRank(a);
    const rb = _btreeTypeRank(b);
    if (ra !== rb) return ra < rb ? -1 : 1;

    switch (ra) {
        case 3: { // numbers and bigints, numerically; NaN sorts first and equals itself
            const na = a !== a, nb = b !== b;
            if (na || nb) return na && nb ? 0 : (na ? -1 : 1);
            return a < b ? -1 : (a > b ? 1 : 0);
        }
        case 4:
            return a < b ? -1 : (a > b ? 1 : 0);
        case 5: { // Dates: chronological
            const ta = a.getTime(), tb = b.getTime();
            if (ta !== ta || tb !== tb) return ta !== ta ? (tb !== tb ? 0 : -1) : 1;
            return ta < tb ? -1 : (ta > tb ? 1 : 0);
        }
        case 2:
            return a === false ? -1 : 1;
        case 0: case 1:
            return 0;
        default: { // objects/arrays: stable but arbitrary (by string form)
            const sa = _stringForm(a), sb = _stringForm(b);
            return sa < sb ? -1 : (sa > sb ? 1 : 0);
        }
    }
}

/*
 * The documents of one key, as BTreeIndex and HashIndex hold them: the bare document id while there
 * is one, a Set from the second on. Most keys of most indexes have one, and a Set per key costs
 * about 200 bytes and dominates the time to load an index.
 */
const _idsOf = held => (held instanceof Set ? Array.from(held) : [held]);
const _idCount = held => (held instanceof Set ? held.size : 1);

/** The keys that hold a document; `each` as for _packPostings(). */
function _keysHolding(docIds, each) {
    const out = new Map();
    const add = (id, key) => { const keys = out.get(id); if (keys) keys.push(key); else out.set(id, [key]); };
    each((key, held) => {
        if (!(held instanceof Set)) { if (docIds.has(held)) add(held, key); }
        else if (held.size < docIds.size) { for (const id of held) if (docIds.has(id)) add(id, key); }
        else for (const id of docIds) if (held.has(id)) add(id, key);
    });
    return out;
}

/**
 * Persisted form of a keyed index (struct of arrays): keys as a Float64Array when every key is a
 * number, an interned docId table, and every posting list concatenated into one Int32Array.
 * @param {function(function(*, *))} each calls back with (key, held) in index order
 * @returns {{ keys: Float64Array|Array, offsets: Int32Array, postings: Int32Array, docIds: Array }}
 */
function _packPostings(each) {
    const keys = [], offsets = [0], postings = [], docIds = [];
    const ordinals = new Map();
    let allNumbers = true;
    const post = id => {
        let o = ordinals.get(id);
        if (o === undefined) { o = docIds.length; docIds.push(id); ordinals.set(id, o); }
        postings.push(o);
    };
    each((key, held) => {
        if (typeof key !== 'number') allNumbers = false;
        keys.push(key);
        if (held instanceof Set) held.forEach(post); else post(held);
        offsets.push(postings.length);
    });
    return {
        keys: allNumbers ? Float64Array.from(keys) : keys,
        offsets: Int32Array.from(offsets),
        postings: Int32Array.from(postings),
        docIds
    };
}

/**
 * Read _packPostings() output back.
 * @returns {{ keys: Array, held: Array, size: number }|null} null if the shape is not recognised
 */
function _unpackPostings(p) {
    if (!p || !p.keys || !p.offsets || !p.postings || !Array.isArray(p.docIds)) return null;
    const { offsets, postings, docIds } = p;
    const n = offsets.length - 1;
    if (n < 0 || p.keys.length < n) return null;
    const held = new Array(n);
    for (let i = 0; i < n; i++) {
        const start = offsets[i], end = offsets[i + 1];
        if (end - start === 1) {
            held[i] = docIds[postings[start]];
        } else {
            const set = new Set();
            for (let j = start; j < end; j++) set.add(docIds[postings[j]]);
            held[i] = set;
        }
    }
    return { keys: Array.from(p.keys), held, size: postings.length };
}

/**
 * Sorted multimap from key to document ids: a list of sorted blocks of at most 512 keys, i.e. a
 * B+-tree of height two. A lookup is two binary searches over flat arrays, an insert moves at most
 * one block's tail, and walking in key order, in either direction, needs no recursion.
 */
class BTreeIndex {
    constructor() {
        this._blocks = [];      // [{ keys: Array, held: Array }], no block is empty
        this._size = 0;         // (key, document) pairs

        // Whether the index can stand in for sorting the documents: not when a document has no
        // value here (it is absent) or has an array (it is under each element). Set when the first
        // such document is seen, reset by a rebuild.
        this.mayMiss = false;
        this.mayArray = false;
    }

    static get MAX_BLOCK() { return 512; }

    /** First block whose last key is >= key (the number of blocks if there is none). */
    _blockFor(key) {
        const blocks = this._blocks;
        let lo = 0, hi = blocks.length;
        while (lo < hi) {
            const mid = (lo + hi) >>> 1, keys = blocks[mid].keys;
            if (_btreeCmp(keys[keys.length - 1], key) < 0) lo = mid + 1; else hi = mid;
        }
        return lo;
    }

    /** First position in `keys` that is >= key, or > key with `after`. */
    static _bound(keys, key, after) {
        const limit = after ? 1 : 0;
        let lo = 0, hi = keys.length;
        while (lo < hi) {
            const mid = (lo + hi) >>> 1;
            if (_btreeCmp(keys[mid], key) < limit) lo = mid + 1; else hi = mid;
        }
        return lo;
    }

    /** What is held under key, or undefined. */
    _held(key) {
        const block = this._blocks[this._blockFor(key)];
        if (block === undefined) return undefined;
        const i = BTreeIndex._bound(block.keys, key, false);
        return _btreeCmp(block.keys[i], key) === 0 ? block.held[i] : undefined;
    }

    insert(key, docId) {
        // null/undefined are "no value" and are never indexed (queries on null scan)
        if (key === undefined || key === null) return;

        const blocks = this._blocks;
        let b = this._blockFor(key);
        if (b === blocks.length) {
            // Greater than every key: append. A full last block is left full rather than split, so
            // that keys arriving in order (timestamps, counters) fill their blocks.
            if (b === 0 || blocks[b - 1].keys.length >= BTreeIndex.MAX_BLOCK) {
                blocks.push({ keys: [key], held: [docId] });
            } else {
                blocks[b - 1].keys.push(key);
                blocks[b - 1].held.push(docId);
            }
            this._size++;
            return;
        }

        const { keys, held } = blocks[b];
        const i = BTreeIndex._bound(keys, key, false);
        if (_btreeCmp(keys[i], key) === 0) {
            const h = held[i];
            if (h instanceof Set) {
                if (h.has(docId)) return;
                h.add(docId);
            } else {
                if (h === docId) return;
                held[i] = new Set([h, docId]);
            }
            this._size++;
            return;
        }
        keys.splice(i, 0, key);
        held.splice(i, 0, docId);
        this._size++;
        if (keys.length > BTreeIndex.MAX_BLOCK) {
            const half = keys.length >>> 1;
            blocks.splice(b + 1, 0, { keys: keys.splice(half), held: held.splice(half) });
        }
    }

    /** @returns {boolean} whether the document was there */
    remove(key, docId) {
        const b = this._blockFor(key);
        const block = this._blocks[b];
        if (block === undefined) return false;
        const i = BTreeIndex._bound(block.keys, key, false);
        if (_btreeCmp(block.keys[i], key) !== 0) return false;

        const h = block.held[i];
        if (h instanceof Set) {
            if (!h.delete(docId)) return false;
            this._size--;
            if (h.size === 1) block.held[i] = h.values().next().value;
            return true;
        }
        if (h !== docId) return false;
        this._size--;
        block.keys.splice(i, 1);
        block.held.splice(i, 1);

        // Keep the block list short after mass deletions
        if (block.keys.length === 0) {
            this._blocks.splice(b, 1);
        } else if (block.keys.length < BTreeIndex.MAX_BLOCK >>> 3) {
            const next = this._blocks[b + 1];
            if (next && next.keys.length + block.keys.length <= BTreeIndex.MAX_BLOCK >>> 1) {
                block.keys = block.keys.concat(next.keys);
                block.held = block.held.concat(next.held);
                this._blocks.splice(b + 1, 1);
            }
        }
        return true;
    }

    /** Remove a document whatever its keys are. Slow: they have to be looked for. */
    keysHolding(docIds) { return _keysHolding(docIds, visit => this._each(visit)); }
    removeKey(key, docId) { this.remove(key, docId); }

    find(key) {
        const h = this._held(key);
        return h === undefined ? [] : _idsOf(h);
    }

    contains(key) {
        return this._held(key) !== undefined;
    }

    /** Document ids of every key between min and max (null: unbounded), in key order. */
    range(min, max, excludeMin = false, excludeMax = false) {
        const results = [];
        const blocks = this._blocks;
        let b = min === null ? 0 : this._blockFor(min);
        let i = min === null || b === blocks.length ? 0 : BTreeIndex._bound(blocks[b].keys, min, excludeMin);
        for (; b < blocks.length; b++, i = 0) {
            const { keys, held } = blocks[b];
            let end = keys.length;
            if (max !== null) {
                const c = _btreeCmp(keys[end - 1], max);
                if (c > 0 || (c === 0 && excludeMax)) end = BTreeIndex._bound(keys, max, !excludeMax);
            }
            for (; i < end; i++) {
                const h = held[i];
                if (h instanceof Set) h.forEach(id => results.push(id)); else results.push(h);
            }
            if (end < keys.length) break;
        }
        return results;
    }

    rangeFrom(min, excludeMin = false) {
        return this.range(min, null, excludeMin, false);
    }

    rangeTo(max, excludeMax = false) {
        return this.range(null, max, false, excludeMax);
    }

    /**
     * Start a walk in key order, in portions: pass the result to next(). It remembers a key, not a
     * position, so the index may change between two portions.
     * @param {boolean} reverse
     * @param {object} [bounds] $gt/$gte/$lt/$lte
     */
    walk(reverse, bounds = {}) {
        const from = reverse ? ['$lte', '$lt'] : ['$gte', '$gt'];
        const to = reverse ? ['$gte', '$gt'] : ['$lte', '$lt'];
        const pick = ([closed, open]) => (bounds[closed] !== undefined ? { key: bounds[closed], open: false }
            : bounds[open] !== undefined ? { key: bounds[open], open: true } : null);
        return { reverse, from: pick(from), to: pick(to), done: false };
    }

    /**
     * The next `count` or more document ids of a walk; empty at the end. Documents of one key come
     * together, ordered by id whichever way the walk goes, as a stable sort of a scan leaves them.
     */
    next(walk, count) {
        const ids = [];
        if (walk.done) return ids;
        const { reverse, from, to } = walk;
        const blocks = this._blocks;
        const step = reverse ? -1 : 1;

        let b, i;
        if (from === null) {
            b = reverse ? blocks.length - 1 : 0;
            i = reverse && b >= 0 ? blocks[b].keys.length - 1 : 0;
        } else {
            // Forward: the first key >= from (> when open). Backward: the one before the first key
            // > from (>= when open).
            b = this._blockFor(from.key);
            i = b < blocks.length ? BTreeIndex._bound(blocks[b].keys, from.key, from.open !== reverse) : 0;
            if (reverse && --i < 0 && --b >= 0) i = blocks[b].keys.length - 1;
        }

        while (b >= 0 && b < blocks.length) {
            const { keys, held } = blocks[b];
            for (; i >= 0 && i < keys.length; i += step) {
                if (to !== null) {
                    const c = _btreeCmp(keys[i], to.key) * step;
                    if (c > 0 || (c === 0 && to.open)) { walk.done = true; return ids; }
                }
                if (ids.length >= count) return ids;
                const h = held[i];
                if (h instanceof Set) for (const id of Array.from(h).sort(_btreeCmp)) ids.push(id); else ids.push(h);
                walk.from = { key: keys[i], open: true };
            }
            b += step;
            if (b >= 0 && b < blocks.length) i = reverse ? blocks[b].keys.length - 1 : 0;
        }
        walk.done = true;
        return ids;
    }

    verify() {
        const issues = [];
        let size = 0, previous;
        this._each((key, held) => {
            if (key === undefined || key === null) issues.push(`Invalid key (${key})`);
            else if (size > 0 && _btreeCmp(previous, key) >= 0) issues.push(`Key order violation at entry ${size}`);
            previous = key;
            size += _idCount(held);
        });
        if (size !== this._size) issues.push(`Size mismatch: ${size} entries, ${this._size} counted`);
        return {
            healthy: issues.length === 0,
            issues,
            requiresRebuild: issues.length > 0
        };
    }

    clear() {
        this._blocks = [];
        this._size = 0;
        this.mayMiss = this.mayArray = false;
    }

    get size() {
        return this._size;
    }

    _each(visit) {
        for (const { keys, held } of this._blocks) {
            for (let i = 0; i < keys.length; i++) visit(keys[i], held[i]);
        }
    }

    /**
     * Every entry, sorted.
     * @returns {Array} [[key, [docId1, docId2, ...]], ...]
     */
    toSortedEntries() {
        const entries = [];
        this._each((key, held) => entries.push([key, _idsOf(held)]));
        return entries;
    }

    /**
     * Build from toSortedEntries() output. Entries that turn out not to be sorted are sorted.
     * @param {Array} entries [[key, [docId1, ...]], ...]
     * @returns {BTreeIndex}
     */
    static fromSortedEntries(entries) {
        const keys = [], held = [];
        let size = 0;
        for (const [key, ids] of Array.isArray(entries) ? entries : []) {
            if (key === undefined || key === null || ids.length === 0) continue;
            keys.push(key);
            held.push(ids.length === 1 ? ids[0] : new Set(ids));
            size += _idCount(held[held.length - 1]);
        }
        const index = BTreeIndex._load(keys, held, size);
        index.mayMiss = index.mayArray = true; // not known
        return index;
    }

    /** Persisted form; see _packPostings(). */
    toPersistable() {
        return { ..._packPostings(visit => this._each(visit)), mayMiss: this.mayMiss, mayArray: this.mayArray };
    }

    /**
     * Restore from toPersistable() output.
     * @param {object} p
     * @returns {BTreeIndex|null} null if the shape is not recognised
     */
    static fromPersistable(p) {
        const parts = _unpackPostings(p);
        if (parts === null) return null;
        const index = BTreeIndex._load(parts.keys, parts.held, parts.size);
        index.mayMiss = p.mayMiss !== false;
        index.mayArray = p.mayArray !== false;
        return index;
    }

    /** @private Cut sorted arrays into blocks; anything out of order goes through insert() instead. */
    static _load(keys, held, size) {
        const index = new BTreeIndex();
        for (let i = 1; i < keys.length; i++) {
            if (_btreeCmp(keys[i - 1], keys[i]) < 0) continue;
            keys.forEach((key, k) => _idsOf(held[k]).forEach(id => index.insert(key, id)));
            return index;
        }
        const fill = BTreeIndex.MAX_BLOCK * 3 >>> 2; // room for inserts before the first split
        for (let i = 0; i < keys.length; i += fill) {
            index._blocks.push({ keys: keys.slice(i, i + fill), held: held.slice(i, i + fill) });
        }
        index._size = size;
        return index;
    }
}

// ========================
// Text Index (typed postings)
// ========================

/**
 * Word-character table for the ASCII tokenizer: letters, digits and '_' are
 * word characters (1); everything else breaks a token (0). Lower-casing is
 * done on the char code (A–Z → a–z) so the hot loop never touches strings.
 */
const _WORD_CHAR = new Uint8Array(128);
for (let c = 48; c <= 57; c++) _WORD_CHAR[c] = 1;   // 0-9
for (let c = 65; c <= 90; c++) _WORD_CHAR[c] = 1;   // A-Z
for (let c = 97; c <= 122; c++) _WORD_CHAR[c] = 1;  // a-z
_WORD_CHAR[95] = 1;                                  // _

/**
 * Inverted index over document ordinals.
 *
 * Layout (the asm.js lesson: integers in typed arrays, objects only at the
 * edges):
 *   - every document gets a small integer ordinal; `_docIds` maps it back
 *   - each token owns a SORTED Int32Array of ordinals (a "posting list")
 *   - a search intersects posting lists smallest-first with a merge or a
 *     binary probe, then translates the surviving ordinals to ids once
 *   - the persisted form is one Int32Array of all postings plus offsets, so
 *     restoring is a memcpy and a Map build rather than millions of Set inserts
 *
 * Removal re-tokenizes the document's old text (the index manager always has
 * it), so no per-document forward map is kept in memory or on disk. Only the
 * number of tokens is, to notice when it was indexed with another text: a
 * document can change in another tab.
 */
class TextIndex {
    constructor() {
        this._postings = new Map();  // token → { arr: Int32Array, len: number, shared: boolean }
        this._docIds = [];           // ordinal → docId (null when freed)
        this._ordinal = new Map();   // docId → ordinal
        this._free = [];             // freed ordinals for reuse
        this._tokens = [];           // ordinal → number of posting lists it is in
        this._count = 0;
        this.mayArray = false;       // whether some field may have held several texts, indexed as one
    }

    /** One for all indexes, made when the first non-ASCII text comes along: it is expensive. */
    static get _segmenter() {
        const segmenter = typeof Intl !== 'undefined' && Intl.Segmenter
            ? new Intl.Segmenter(undefined, { granularity: 'word' }) : null;
        Object.defineProperty(TextIndex, '_segmenter', { value: segmenter });
        return segmenter;
    }

    /** Bump when tokenization changes: persisted indexes built with another version are rebuilt. */
    static get TOKENIZER_VERSION() { return 2; }

    // ---- Tokenization ----

    /**
     * ASCII text is scanned by char code with a lookup table (no regex, no
     * string lower-casing, no segmenter); anything with a non-ASCII character
     * goes through Intl.Segmenter so CJK and accented words are still words.
     * Single ASCII letters/digits are dropped; a single CJK character is kept.
     */
    _tokenize(text) {
        if (typeof text !== 'string') text = text == null ? '' : String(text);
        const n = text.length;
        const tokens = [];
        let start = -1;
        let ascii = true;

        for (let i = 0; i < n; i++) {
            const c = text.charCodeAt(i);
            if (c > 127) { ascii = false; break; }
            if (_WORD_CHAR[c] === 1) {
                if (start < 0) start = i;
            } else if (start >= 0) {
                if (i - start > 1) tokens.push(TextIndex._lowerAscii(text, start, i));
                start = -1;
            }
        }
        if (ascii) {
            if (start >= 0 && n - start > 1) tokens.push(TextIndex._lowerAscii(text, start, n));
            return tokens;
        }

        // Non-ASCII: full Unicode word segmentation
        const lower = text.toLowerCase();
        let words;
        if (TextIndex._segmenter) {
            words = [];
            for (const seg of TextIndex._segmenter.segment(lower)) {
                if (seg.isWordLike) words.push(seg.segment);
            }
        } else {
            words = lower.match(/[\p{L}\p{N}_]+/gu) || [];
        }
        const out = [];
        for (let i = 0; i < words.length; i++) {
            const w = words[i];
            if (w.length > 1 || w.charCodeAt(0) > 0x7f) out.push(w);
        }
        return out;
    }

    /** Lower-case an ASCII slice without allocating an intermediate string per character. */
    static _lowerAscii(text, start, end) {
        let needsLower = false;
        for (let i = start; i < end; i++) {
            const c = text.charCodeAt(i);
            if (c >= 65 && c <= 90) { needsLower = true; break; }
        }
        const slice = text.slice(start, end);
        return needsLower ? slice.toLowerCase() : slice;
    }

    /** Tokenize with the same rules the index uses (so $search scans agree with the index). */
    static tokenize(text) {
        return _sharedTextTokenizer._tokenize(text);
    }

    /** Unique tokens of a text, or of several, in first-seen order. */
    _uniqueTokens(text) {
        const tokens = Array.isArray(text) ? text.flatMap(t => this._tokenize(t)) : this._tokenize(text);
        if (tokens.length < 2) return tokens;
        const seen = new Set();
        const out = [];
        for (let i = 0; i < tokens.length; i++) {
            const t = tokens[i];
            if (!seen.has(t)) { seen.add(t); out.push(t); }
        }
        return out;
    }

    // ---- Postings ----

    _postingInsert(token, ord) {
        let p = this._postings.get(token);
        if (p === undefined) {
            p = { arr: new Int32Array(4), len: 0, shared: false };
            this._postings.set(token, p);
        }
        this._tokens[ord]++;
        const arr = p.arr;
        const len = p.len;
        // Fast path: appending in ordinal order
        if (len === 0 || arr[len - 1] < ord) {
            if (len === arr.length || p.shared) this._grow(p, len + 1);
            p.arr[len] = ord;
            p.len = len + 1;
            return;
        }
        let lo = 0, hi = len;
        while (lo < hi) {
            const mid = (lo + hi) >>> 1;
            if (arr[mid] < ord) lo = mid + 1; else hi = mid;
        }
        if (lo < len && arr[lo] === ord) { this._tokens[ord]--; return; } // already present
        if (len === arr.length || p.shared) this._grow(p, len + 1);
        p.arr.copyWithin(lo + 1, lo, len);
        p.arr[lo] = ord;
        p.len = len + 1;
    }

    _postingRemove(token, ord) {
        const p = this._postings.get(token);
        if (p === undefined) return;
        const arr = p.arr;
        let lo = 0, hi = p.len;
        while (lo < hi) {
            const mid = (lo + hi) >>> 1;
            if (arr[mid] < ord) lo = mid + 1; else hi = mid;
        }
        if (lo >= p.len || arr[lo] !== ord) return;
        if (p.shared) this._grow(p, p.len); // copy out of the shared restore buffer before mutating
        p.arr.copyWithin(lo, lo + 1, p.len);
        p.len--;
        this._tokens[ord]--;
        if (p.len === 0) this._postings.delete(token);
    }

    /** Give a posting list its own buffer with room for at least `min` entries. */
    _grow(p, min) {
        let cap = p.arr.length;
        if (cap < 4) cap = 4;
        while (cap < min) cap = cap * 2;
        if (p.shared) cap = Math.max(cap, min + (min >>> 2));
        const bigger = new Int32Array(cap);
        bigger.set(p.len === p.arr.length ? p.arr : p.arr.subarray(0, p.len));
        p.arr = bigger;
        p.shared = false;
    }

    // ---- Documents ----

    static _isText(v) { return typeof v === 'string' || Array.isArray(v); }

    /** @param {string|Array<string>} text */
    addDocument(text, docId) {
        if (!TextIndex._isText(text)) return;
        let ord = this._ordinal.get(docId);
        if (ord === undefined) {
            ord = this._free.length > 0 ? this._free.pop() : this._docIds.length;
            this._docIds[ord] = docId;
            this._ordinal.set(docId, ord);
            this._tokens[ord] = 0;
            this._count++;
        }
        const tokens = this._uniqueTokens(text);
        for (let i = 0; i < tokens.length; i++) this._postingInsert(tokens[i], ord);
    }

    /**
     * Remove a document. Pass the text it was indexed with; without it every
     * posting list has to be scanned (correct, but O(total postings)).
     */
    removeDocument(docId, text) {
        const ord = this._ordinal.get(docId);
        if (ord === undefined) return;
        if (TextIndex._isText(text)) {
            const tokens = this._uniqueTokens(text);
            for (let i = 0; i < tokens.length; i++) this._postingRemove(tokens[i], ord);
        }
        if (this._tokens[ord] > 0) {
            for (const token of Array.from(this._postings.keys())) this._postingRemove(token, ord);
        }
        this._docIds[ord] = null;
        this._ordinal.delete(docId);
        this._free.push(ord);
        this._count--;
    }

    updateDocument(docId, newText, oldText) {
        if (this._ordinal.has(docId)) this.removeDocument(docId, oldText);
        this.addDocument(newText, docId);
    }

    // ---- Search ----

    /** Document ids containing every token of `query`. */
    search(query) {
        const tokens = this._uniqueTokens(query);
        if (tokens.length === 0) return [];

        const lists = [];
        for (let i = 0; i < tokens.length; i++) {
            const p = this._postings.get(tokens[i]);
            if (p === undefined || p.len === 0) return [];
            lists.push(p);
        }
        // Smallest list first: the intersection can never be larger than it,
        // and every later list is probed rather than walked when it is much bigger.
        if (lists.length > 1) lists.sort((a, b) => a.len - b.len);

        let cur = lists[0].arr;
        let curLen = lists[0].len;
        let out = null;
        for (let k = 1; k < lists.length && curLen > 0; k++) {
            if (out === null) out = new Int32Array(curLen);
            curLen = TextIndex._intersect(cur, curLen, lists[k].arr, lists[k].len, out);
            cur = out;
        }

        const ids = new Array(curLen);
        const docIds = this._docIds;
        for (let i = 0; i < curLen; i++) ids[i] = docIds[cur[i]];
        return ids;
    }

    /** out ← a ∩ b (both sorted); returns the result length. */
    static _intersect(a, aLen, b, bLen, out) {
        let n = 0;
        if (bLen > (aLen << 5)) {
            // b is far larger: binary-probe each element of a
            let lo = 0;
            for (let i = 0; i < aLen; i++) {
                const v = a[i];
                let l = lo, h = bLen;
                while (l < h) {
                    const mid = (l + h) >>> 1;
                    if (b[mid] < v) l = mid + 1; else h = mid;
                }
                if (l < bLen && b[l] === v) { out[n++] = v; }
                lo = l;
            }
            return n;
        }
        let i = 0, j = 0;
        while (i < aLen && j < bLen) {
            const x = a[i], y = b[j];
            if (x < y) i++;
            else if (x > y) j++;
            else { out[n++] = x; i++; j++; }
        }
        return n;
    }

    get size() {
        return this._count;
    }

    clear() {
        this._postings.clear();
        this._docIds = [];
        this._ordinal.clear();
        this._free = [];
        this._tokens = [];
        this._count = 0;
        this.mayArray = false;
    }

    // ---- Persistence ----

    /**
     * Export: all posting lists concatenated into one Int32Array.
     * Format: { tokens, offsets: Int32Array(t+1), postings: Int32Array, docIds, mayArray, tokv }
     * @returns {Object}
     */
    toSerializable() {
        const tokens = new Array(this._postings.size);
        const offsets = new Int32Array(this._postings.size + 1);
        let total = 0, i = 0;
        for (const [token, p] of this._postings) {
            tokens[i] = token;
            offsets[i] = total;
            total += p.len;
            i++;
        }
        offsets[i] = total;
        const postings = new Int32Array(total);
        i = 0;
        for (const p of this._postings.values()) {
            postings.set(p.len === p.arr.length ? p.arr : p.arr.subarray(0, p.len), offsets[i]);
            i++;
        }
        return { tokens, offsets, postings, docIds: this._docIds.slice(), mayArray: this.mayArray, tokv: TextIndex.TOKENIZER_VERSION };
    }

    /**
     * Restore. New-format data shares one buffer for every posting list until
     * a list is mutated. Old-format data ({ invertedIndex }) is converted
     * best-effort; the index manager prefers rebuilding those.
     * @param {Object} data
     * @returns {TextIndex}
     */
    static fromSerialized(data) {
        const idx = new TextIndex();
        if (!data) return idx;
        idx.mayArray = data.mayArray !== false;

        if (data.postings && data.offsets && Array.isArray(data.tokens) && Array.isArray(data.docIds)) {
            const postings = data.postings instanceof Int32Array ? data.postings : Int32Array.from(data.postings);
            const offsets = data.offsets instanceof Int32Array ? data.offsets : Int32Array.from(data.offsets);
            idx._docIds = data.docIds.slice();
            for (let ord = 0; ord < idx._docIds.length; ord++) {
                const id = idx._docIds[ord];
                if (id === null || id === undefined) { idx._docIds[ord] = null; idx._free.push(ord); }
                else { idx._ordinal.set(id, ord); idx._count++; }
            }
            const counts = new Int32Array(idx._docIds.length);
            for (let i = 0; i < postings.length; i++) counts[postings[i]]++;
            idx._tokens = Array.from(counts);
            for (let i = 0; i < data.tokens.length; i++) {
                const start = offsets[i], end = offsets[i + 1];
                if (end > start) {
                    idx._postings.set(data.tokens[i], { arr: postings.subarray(start, end), len: end - start, shared: true });
                }
            }
            return idx;
        }

        if (Array.isArray(data.invertedIndex)) {
            for (const [token, docIds] of data.invertedIndex) {
                for (const docId of docIds) {
                    let ord = idx._ordinal.get(docId);
                    if (ord === undefined) {
                        ord = idx._docIds.length;
                        idx._docIds.push(docId);
                        idx._ordinal.set(docId, ord);
                        idx._tokens[ord] = 0;
                        idx._count++;
                    }
                    idx._postingInsert(token, ord);
                }
            }
        }
        return idx;
    }

    /**
     * Verify index integrity: every posting must reference a live ordinal.
     * @returns {{ healthy: boolean, issues: Array, requiresRebuild: boolean }}
     */
    verify() {
        const issues = [];
        for (const [token, p] of this._postings) {
            for (let i = 0; i < p.len; i++) {
                const ord = p.arr[i];
                if (ord < 0 || ord >= this._docIds.length || this._docIds[ord] === null) {
                    issues.push(`Token '${token}' references a freed ordinal ${ord}`);
                    break;
                }
                if (i > 0 && p.arr[i - 1] >= ord) {
                    issues.push(`Posting list for '${token}' is not sorted`);
                    break;
                }
            }
        }
        return {
            healthy: issues.length === 0,
            issues,
            requiresRebuild: issues.length > 0
        };
    }
}
const _sharedTextTokenizer = new TextIndex();

// ========================
// Geo Index (typed-array grid)
// ========================

/**
 * Points live in two Float64Arrays plus an id table — no object per point, no
 * pointer chasing. Queries run a branch-light bounding-box pass over a cell
 * range of a lazily built grid (CSR: sorted cell keys + start offsets +
 * point order), or over the whole arrays when the box would touch more cells
 * than that saves. The grid is rebuilt with an integer radix sort the first
 * time it is queried after a write.
 *
 * Persisted form is unchanged from earlier versions:
 * { coords: Float64Array([lng0, lat0, lng1, lat1, ...]), docIds: [...] }.
 */
class GeoIndex {
    constructor() {
        this._lat = new Float64Array(64);
        this._lng = new Float64Array(64);
        this._ids = new Array(64);
        this._n = 0;
        this._pos = new Map();   // docId → slot
        this._grid = null;       // { keys: Int32Array, starts: Int32Array, order: Int32Array }
        this._dirty = false;
        this._offMap = false;    // whether some point has coordinates beyond ±90° / ±180°
        // Reused query scratch (grown on demand)
        this._qIdx = new Int32Array(256);
        this._qDist = new Float64Array(256);
    }

    /** Grid cell size in degrees (~5.5 km of latitude). */
    static get CELL_DEG() { return 0.05; }
    static get _COLS() { return 8192; } // > 360 / CELL_DEG, so key = row * COLS + col fits an int32

    _ensureCapacity(n) {
        if (n <= this._lat.length) return;
        let cap = this._lat.length;
        while (cap < n) cap = cap * 2;
        const lat = new Float64Array(cap); lat.set(this._lat.subarray(0, this._n)); this._lat = lat;
        const lng = new Float64Array(cap); lng.set(this._lng.subarray(0, this._n)); this._lng = lng;
        this._ids.length = cap;
    }

    addPoint(coords, docId) {
        if (!coords || typeof coords.lat !== 'number' || typeof coords.lng !== 'number') {
            return;
        }
        const existing = this._pos.get(docId);
        if (existing !== undefined) {
            this._lat[existing] = coords.lat;
            this._lng[existing] = coords.lng;
            this._placed(existing);
            return;
        }
        const i = this._n;
        this._ensureCapacity(i + 1);
        this._lat[i] = coords.lat;
        this._lng[i] = coords.lng;
        this._ids[i] = docId;
        this._pos.set(docId, i);
        this._n = i + 1;
        this._placed(i);
    }

    _placed(i) {
        this._dirty = true;
        if (!(Math.abs(this._lat[i]) <= 90 && Math.abs(this._lng[i]) <= 180)) this._offMap = true;
    }

    removePoint(docId) {
        const i = this._pos.get(docId);
        if (i === undefined) return false;
        const last = this._n - 1;
        if (i !== last) {
            // swap-remove keeps the arrays dense
            this._lat[i] = this._lat[last];
            this._lng[i] = this._lng[last];
            this._ids[i] = this._ids[last];
            this._pos.set(this._ids[i], i);
        }
        this._ids[last] = undefined;
        this._n = last;
        this._pos.delete(docId);
        this._dirty = true;
        return true;
    }

    updatePoint(docId, newCoords) {
        this.addPoint(newCoords, docId);
    }

    // ---- Grid ----

    static _cellRow(lat) { return Math.floor((lat + 90) / GeoIndex.CELL_DEG) | 0; }
    static _cellCol(lng) { return Math.floor((lng + 180) / GeoIndex.CELL_DEG) | 0; }

    _buildGrid() {
        const n = this._n;
        const keys = new Int32Array(n);
        const lat = this._lat, lng = this._lng, cell = GeoIndex.CELL_DEG, cols = GeoIndex._COLS;
        for (let i = 0; i < n; i++) {
            keys[i] = (Math.floor((lat[i] + 90) / cell) | 0) * cols + (Math.floor((lng[i] + 180) / cell) | 0);
        }
        const order = GeoIndex._radixSortIndices(keys, n);

        // CSR: unique keys in sorted order + start offset of each key's run
        let unique = 0;
        for (let i = 0; i < n; i++) if (i === 0 || keys[order[i]] !== keys[order[i - 1]]) unique++;
        const gkeys = new Int32Array(unique);
        const starts = new Int32Array(unique + 1);
        let u = 0;
        for (let i = 0; i < n; i++) {
            if (i === 0 || keys[order[i]] !== keys[order[i - 1]]) { gkeys[u] = keys[order[i]]; starts[u] = i; u++; }
        }
        starts[unique] = n;
        this._grid = { keys: gkeys, starts, order };
        this._dirty = false;
    }

    /** Indices 0..n-1 ordered by keys[i] (>= 0) — LSD radix sort, 2 passes of 16 bits, integer-only. */
    static _radixSortIndices(keys, n) {
        let src = new Int32Array(n);
        let dst = new Int32Array(n);
        for (let i = 0; i < n; i++) src[i] = i;
        const count = new Int32Array(65537);
        for (let pass = 0; pass < 2; pass++) {
            const shift = pass << 4;
            count.fill(0);
            for (let i = 0; i < n; i++) count[((keys[src[i]] >>> shift) & 0xffff) + 1]++;
            for (let b = 0; b < 65536; b++) count[b + 1] += count[b];
            for (let i = 0; i < n; i++) {
                const s = src[i];
                dst[count[(keys[s] >>> shift) & 0xffff]++] = s;
            }
            const tmp = src; src = dst; dst = tmp;
        }
        return src;
    }

    _findCell(key) {
        const keys = this._grid.keys;
        let lo = 0, hi = keys.length;
        while (lo < hi) {
            const mid = (lo + hi) >>> 1;
            if (keys[mid] < key) lo = mid + 1; else hi = mid;
        }
        return lo < keys.length && keys[lo] === key ? lo : -1;
    }

    /**
     * Run `visit(i)` for every point whose slot could lie in the box. Decides
     * between the grid and a linear scan by how many cells the box covers.
     */
    _forCandidates(minLat, maxLat, minLng, maxLng, visit) {
        const n = this._n;
        if (n === 0) return;
        if (this._offMap || ![minLat, maxLat, minLng, maxLng].every(Number.isFinite)) {
            for (let i = 0; i < n; i++) visit(i);
            return;
        }
        const rows = GeoIndex._cellRow(maxLat) - GeoIndex._cellRow(minLat) + 1;
        const colsN = GeoIndex._cellCol(maxLng) - GeoIndex._cellCol(minLng) + 1;
        const cells = rows * colsN;

        if (n < 512 || cells > (n >> 3) || cells > 65536) {
            for (let i = 0; i < n; i++) visit(i);
            return;
        }
        if (this._dirty || this._grid === null) this._buildGrid();
        const grid = this._grid;
        const r0 = GeoIndex._cellRow(minLat), r1 = GeoIndex._cellRow(maxLat);
        const c0 = GeoIndex._cellCol(minLng), c1 = GeoIndex._cellCol(maxLng);
        for (let r = r0; r <= r1; r++) {
            for (let c = c0; c <= c1; c++) {
                const k = this._findCell(r * GeoIndex._COLS + c);
                if (k < 0) continue;
                const end = grid.starts[k + 1];
                for (let j = grid.starts[k]; j < end; j++) visit(grid.order[j]);
            }
        }
    }

    _scratch(k) {
        if (k >= this._qIdx.length) {
            let cap = this._qIdx.length;
            while (cap <= k) cap = cap * 2;
            const idx = new Int32Array(cap); idx.set(this._qIdx); this._qIdx = idx;
            const dist = new Float64Array(cap); dist.set(this._qDist); this._qDist = dist;
        }
    }

    // ---- Queries ----

    /**
     * Document ids within `maxDistance` METERS of `center`, nearest first.
     * @param {{lat: number, lng: number}} center
     * @param {number} maxDistance meters
     * @returns {Array<string>}
     */
    findNear(center, maxDistance) {
        if (!_isGeoPoint(center) || !(maxDistance >= 0)) return [];

        // Bounding box in degrees: 1° of latitude ≈ 111.32 km everywhere, but a
        // degree of longitude shrinks with cos(latitude). Pad by 2% so the box
        // (and the fast reject below) never excludes a true hit.
        const latDeg = maxDistance === Infinity ? 180 : (maxDistance / 111320) * 1.02;
        const cosLat = Math.max(Math.cos(center.lat * Math.PI / 180), 1e-6);
        const lngDeg = Math.min(latDeg / cosLat, 360);
        const clat = center.lat, clng = center.lng;
        let minLat = clat - latDeg, maxLat = clat + latDeg;
        let minLng = clng - lngDeg, maxLng = clng + lngDeg;
        let threshSq = latDeg * latDeg;
        // That holds as long as the area is nearly flat: not for long distances, close to a pole or
        // across the 180th meridian. There every point is measured.
        const flat = !this._offMap && maxDistance < 500000 && Math.abs(Math.tan(clat * Math.PI / 180)) * maxDistance / 6371000 < 0.015 &&
            minLat >= -90 && maxLat <= 90 && minLng >= -180 && maxLng <= 180;
        if (!flat) {
            minLat = minLng = -Infinity;
            maxLat = maxLng = threshSq = Infinity;
        }
        const lat = this._lat, lng = this._lng;

        // Haversine with the centre's trig hoisted out of the loop and no
        // per-candidate object: sin²(Δlat/2) + cos(lat1)·cos(lat2)·sin²(Δlng/2)
        const RAD = Math.PI / 180;
        const clatRad = clat * RAD, clngRad = clng * RAD;
        const cosClat = Math.cos(clatRad);
        const qIdx = this._qIdx, qDist = this._qDist;

        let k = 0;
        this._forCandidates(minLat, maxLat, minLng, maxLng, (i) => {
            const y = lat[i], x = lng[i];
            if (y < minLat || y > maxLat || x < minLng || x > maxLng) return;
            const dx = (x - clng) * cosLat; // scale longitude to "latitude degrees"
            const dy = y - clat;
            if (dx * dx + dy * dy > threshSq) return; // cheap rejection before the trig
            const sLat = Math.sin((y * RAD - clatRad) * 0.5);
            const sLng = Math.sin((x * RAD - clngRad) * 0.5);
            const h = sLat * sLat + cosClat * Math.cos(y * RAD) * sLng * sLng;
            const distance = 12742000 * Math.asin(Math.sqrt(h < 0 ? 0 : (h > 1 ? 1 : h)));
            if (distance <= maxDistance) {
                if (k === this._qIdx.length) this._scratch(k);
                this._qIdx[k] = i;
                this._qDist[k] = distance;
                k++;
            }
        });

        if (k === 0) return [];
        // Order by distance with a native typed-array sort: each key packs the
        // distance at 1/16 m resolution (29 bits) above the result index (24 bits).
        const keys = new Float64Array(k);
        const idx = this._qIdx, dist = this._qDist;
        for (let i = 0; i < k; i++) keys[i] = Math.round(dist[i] * 16) * 16777216 + i;
        keys.sort();
        const ids = new Array(k);
        for (let i = 0; i < k; i++) ids[i] = this._ids[idx[keys[i] % 16777216]];
        return ids;
    }

    /**
     * Document ids inside a bounding box { minLat, maxLat, minLng, maxLng }.
     * @returns {Array<string>}
     */
    findWithin(bounds) {
        if (!bounds) return [];
        const minLat = +bounds.minLat, maxLat = +bounds.maxLat, minLng = +bounds.minLng, maxLng = +bounds.maxLng;
        if (!(minLat <= maxLat) || !(minLng <= maxLng)) return [];
        const lat = this._lat, lng = this._lng;
        const ids = [];
        this._forCandidates(minLat, maxLat, minLng, maxLng, (i) => {
            const y = lat[i], x = lng[i];
            if (y >= minLat && y <= maxLat && x >= minLng && x <= maxLng) ids.push(this._ids[i]);
        });
        return ids;
    }

    /** Distance in meters. */
    _haversine(coord1, coord2) {
        return _haversineMeters(coord1, coord2);
    }

    get size() {
        return this._n;
    }

    clear() {
        this._n = 0;
        this._ids = new Array(64);
        this._lat = new Float64Array(64);
        this._lng = new Float64Array(64);
        this._pos.clear();
        this._grid = null;
        this._dirty = false;
        this._offMap = false;
    }

    // ---- Persistence ----

    /**
     * Export all points for persistence (TurboSerial handles TypedArrays natively).
     * Format: { coords: Float64Array([lng0, lat0, lng1, lat1, ...]), docIds: [id0, id1, ...] }
     * @returns {Object}
     */
    toSerializable() {
        const n = this._n;
        const coords = new Float64Array(n * 2);
        const docIds = new Array(n);
        for (let i = 0; i < n; i++) {
            coords[i * 2] = this._lng[i];
            coords[i * 2 + 1] = this._lat[i];
            docIds[i] = this._ids[i];
        }
        return { coords, docIds };
    }

    /**
     * Restore from persisted data: two array copies and one Map build.
     * @param {Object} data - { coords: Float64Array, docIds: Array }
     * @returns {GeoIndex}
     */
    static fromSerialized(data) {
        const idx = new GeoIndex();
        if (!data || !data.coords || !Array.isArray(data.docIds)) return idx;
        const coords = data.coords instanceof Float64Array ? data.coords : Float64Array.from(data.coords);
        const n = Math.min(data.docIds.length, coords.length >> 1);
        idx._ensureCapacity(n);
        for (let i = 0; i < n; i++) {
            const id = data.docIds[i];
            if (id === null || id === undefined || idx._pos.has(id)) continue;
            const slot = idx._n;
            idx._lng[slot] = coords[i * 2];
            idx._lat[slot] = coords[i * 2 + 1];
            idx._ids[slot] = id;
            idx._pos.set(id, slot);
            idx._n = slot + 1;
            idx._placed(slot);
        }
        return idx;
    }

    /**
     * Verify index integrity.
     * @returns {{ healthy: boolean, issues: Array, requiresRebuild: boolean }}
     */
    verify() {
        const issues = [];
        if (this._pos.size !== this._n) {
            issues.push(`Size mismatch: slots=${this._n}, ids=${this._pos.size}`);
        }
        return {
            healthy: issues.length === 0,
            issues,
            requiresRebuild: issues.length > 0
        };
    }
}

// ========================
// Hash Index (O(1) Lookup)
// ========================

class HashIndex {
    constructor() {
        this._map = new Map(); // key → docId, or Set<docId> from the second document on
        this._count = 0;
    }

    /** Dates are indexed by their time; other objects cannot be looked up by value. */
    static _keyOf(value) {
        if (value === null || typeof value !== 'object') return value === null ? undefined : value;
        return value instanceof Date ? `\u0000date:${value.getTime()}` : undefined;
    }

    insert(value, docId) {
        const key = HashIndex._keyOf(value);
        if (key === undefined) return;
        const held = this._map.get(key);
        if (held === undefined) {
            this._map.set(key, docId);
        } else if (held instanceof Set) {
            if (held.has(docId)) return;
            held.add(docId);
        } else {
            if (held === docId) return;
            this._map.set(key, new Set([held, docId]));
        }
        this._count++;
    }

    find(value) {
        const held = this._map.get(HashIndex._keyOf(value));
        return held === undefined ? [] : _idsOf(held);
    }

    /** @returns {boolean} whether the document was there, or can't be */
    remove(value, docId) {
        const key = HashIndex._keyOf(value);
        return key === undefined || this._remove(key, docId);
    }

    _remove(key, docId) {
        const held = this._map.get(key);
        if (held instanceof Set) {
            if (!held.delete(docId)) return false;
            if (held.size === 1) this._map.set(key, held.values().next().value);
        } else {
            if (held === undefined || held !== docId) return false;
            this._map.delete(key);
        }
        this._count--;
        return true;
    }

    /** Remove a document whatever its values are. Slow: they have to be looked for. */
    keysHolding(docIds) { return _keysHolding(docIds, visit => this._map.forEach((held, key) => visit(key, held))); }
    removeKey(key, docId) { this._remove(key, docId); }

    has(value) {
        return this._map.has(HashIndex._keyOf(value));
    }

    clear() {
        this._map.clear();
        this._count = 0;
    }

    get size() {
        return this._count;
    }

    /** Export for persistence; see _packPostings(). */
    toSerializable() {
        return _packPostings(visit => this._map.forEach((held, key) => visit(key, held)));
    }

    /**
     * Restore from toSerializable() output, or from the [[value, [docId, ...]], ...] of 0.16 and before.
     * @param {object|Array} data
     * @returns {HashIndex|null} null if the shape is not recognised
     */
    static fromSerialized(data) {
        const index = new HashIndex();
        if (Array.isArray(data)) {
            for (const [value, docIds] of data) for (const id of docIds) index.insert(value, id);
            return index;
        }
        const parts = _unpackPostings(data);
        if (parts === null) return null;
        for (let i = 0; i < parts.held.length; i++) index._map.set(parts.keys[i], parts.held[i]);
        index._count = parts.size;
        return index;
    }

    /**
     * Verify index integrity.
     * @returns {{ healthy: boolean, issues: Array, requiresRebuild: boolean }}
     */
    verify() {
        const issues = [];
        let count = 0;
        for (const held of this._map.values()) count += _idCount(held);
        if (count !== this._count) issues.push(`Size mismatch: ${count} entries, ${this._count} counted`);
        return {
            healthy: issues.length === 0,
            issues,
            requiresRebuild: issues.length > 0
        };
    }
}

// ========================
// Index Manager (Background restore)
// ========================

/** Tells the IndexManagers of all tabs apart. */
const _TAB_ID = Date.now().toString(36) + Math.random().toString(36).slice(2);
let _managers = 0;

/**
 * Index lifecycle:
 *
 *   definitions ──▶ restore from __meta blob ──▶ ready
 *                └─▶ (missing / stale / unreadable) ──▶ build by scanning ──▶ ready
 *
 * Neither path blocks Collection.init(). While an index is 'restoring' or 'rebuilding', writes that
 * touch it are buffered and applied before it is marked ready, so the structure never misses a
 * change. Queries can use an index that is 'ready'; one that is 'restoring' is awaited (fast: a
 * decode); one that is 'rebuilding' is skipped in favour of a scan. Indexes that need building at
 * the same time are built in one pass over the collection.
 *
 * Writes: a write asks plan() what it changes before it goes to IndexedDB, and hands the plan to
 * apply() when its transaction has committed.
 *
 * Persistence: each index is one record in the __meta store whose `_blob` is TurboSerial data. The
 * blobs are written seconds after the documents, so they can be out of date when a tab closes, and
 * no tab sees what another one writes. To notice, there are more records per collection:
 *
 *   mark   One for each tab that has written documents, put in the same transaction. It stands for
 *          all writes of the next MARK_MS too, so that not every one needs its own; then it is
 *          replaced: { number } is new each time. { affecting } tells whether an index has been
 *          touched since the blobs were saved. { defs } are the index definitions the tab has: it
 *          can't tell what touches an index that it does not know.
 *   saved  { defs } are the definitions as they are now, { generation } is new each time the blobs
 *          are saved, which removes the marks.
 *
 * Blobs are only trusted if no mark says that an index was, or may have been, touched. And a tab only
 * saves them if its indexes have heard of everything: nobody else has saved since it read the blobs
 * or the documents, and there is no such mark that was not there then. Otherwise it leaves that to
 * the next start, which builds the indexes anew. A tab that saves keeps the blobs of the indexes in
 * { defs } up to date and no others, so those go when the definitions change: see _putDefs().
 */
class IndexManager {
    constructor(collection) {
        this._collection = collection;
        this._store = collection._store;
        this._serializer = collection.database._serializer;
        this._base64 = collection.database._base64;
        this._indexes = new Map();       // name → definition
        this._indexData = new Map();     // name → structure (present once ready)
        this._state = new Map();         // name → 'restoring' | 'rebuilding' | 'ready' | 'failed'
        this._ready = new Map();         // name → { promise, resolve, settled }
        this._errors = new Map();        // name → why it failed
        this._pendingWrites = new Map(); // name → Map(docId → { old, next }) while not ready
        this._reserved = new Map();      // name of a unique index → Map(key → docId) of the writes under way

        // Bumped when the definitions change: a plan made before an index existed does not cover it
        this._epoch = 0;
        this._defs = '';                 // the definitions, in a form to be compared
        this._storedDefs = '';           // as this tab has last seen or written them

        this._builds = new Set();        // names waiting for the next pass over the collection
        this._fresh = new Set();         // names of indexes that have never been built
        this._jobs = [];                 // builds of the current pass
        this._building = null;
        this._destroyed = false;

        // Debounced persistence — coalesce many writes into one IDB save
        this._dirtyIndexes = new Set();
        this._markKey = `${IndexManager.markRange(this._dbName, this._collName)[0]}${_TAB_ID}.${++_managers}`;
        this._number = 0;                // as in the mark, see above
        this._affecting = false;
        this._markedAt = null;           // when the last mark was put: { ticks, time }
        this._generation = undefined;    // when the blobs or the documents were read
        this._known = new Map();         // marks that were there when the documents were read
        this._tidy = false;              // whether marks have piled up
        // Whether the collection was packed when this started. If it was not, its documents may have been
        // moved since, and with them some of an older version that has had no time to tell, or this is 0.17
        // with a store of its own. So the blobs say which it was, and are only used if it still is the same.
        this._packed = false;
        this._incomplete = false;        // whether there are documents the indexes have not heard of
        this._persistTimer = null;
        this._persistCost = 0;           // ms the last one kept the thread busy
        this._persisting = null;
        this._legacyRecords = new Set(); // index records of 0.14 in the documents store, to delete
    }

    get indexes() {
        return this._indexes;
    }

    get size() {
        return this._indexes.size;
    }

    /** Whether some index stores hashes of its keys, which only the asynchronous Web Crypto API can make. */
    get hashed() {
        for (const index of this._indexes.values()) if (index.hashed) return true;
        return false;
    }

    /** Legacy reserved _id prefix: index blobs used to live in the documents store */
    static get IDX_PREFIX() { return '__lacerta_idx_'; }

    /** Version of the persisted form. */
    static get BLOB_VERSION() { return 2; }

    /** How long a mark stands for further writes as well, and when the others can rely on its being over. */
    static get MARK_MS() { return 200; }
    static get MARK_OVER_MS() { return 250; }

    /** __meta key prefix under which this collection's index blobs live */
    static blobPrefix(dbName, collName) {
        return `idx2\u0000${dbName}\u0000${collName}\u0000`;
    }

    /**
     * [lower, upper] key range where 0.16 and before save the index blobs of a collection. A tab with
     * such a version leaves no marks, but a blob here tells that it has written.
     */
    static formerBlobRange(dbName, collName) {
        const prefix = `idx\u0000${dbName}\u0000${collName}\u0000`;
        return [prefix, prefix + '\uffff'];
    }

    /** [lower, upper] key range covering every index blob of a collection */
    static blobRange(dbName, collName) {
        const prefix = IndexManager.blobPrefix(dbName, collName);
        return [prefix, prefix + '\uffff'];
    }

    /** __meta key of the record about the saved index blobs */
    static savedKey(dbName, collName) {
        return `idxsaved_${dbName}_${collName}`;
    }

    /** [lower, upper] key range covering the marks that tabs leave when they write to a collection */
    static markRange(dbName, collName) {
        const prefix = `idxmark\u0000${dbName}\u0000${collName}\u0000`;
        return [prefix, prefix + '\uffff'];
    }

    get _dbName() { return this._collection.database.name; }
    get _collName() { return this._collection.name; }
    _metaKey() { return `idxmeta_${this._dbName}_${this._collName}`; }
    _savedKey() { return IndexManager.savedKey(this._dbName, this._collName); }
    _markRange() { return IDBKeyRange.bound(...IndexManager.markRange(this._dbName, this._collName)); }
    _formerBlobRange() { return IDBKeyRange.bound(...IndexManager.formerBlobRange(this._dbName, this._collName)); }
    _blobKey(indexName) { return `${IndexManager.blobPrefix(this._dbName, this._collName)}${indexName}`; }

    // ---- State ----

    /** @returns {'restoring'|'rebuilding'|'ready'|'failed'|null} */
    state(indexName) {
        return this._state.get(indexName) || null;
    }

    isReady(indexName) {
        return this._state.get(indexName) === 'ready';
    }

    /** Resolves once the index is ready (or has failed). */
    whenReady(indexName) {
        const entry = this._ready.get(indexName);
        return entry ? entry.promise : Promise.resolve();
    }

    /** Resolves once every defined index has settled. */
    ready() {
        return Promise.all(Array.from(this._ready.values(), e => e.promise));
    }

    _setState(indexName, state, error = null) {
        this._state.set(indexName, state);
        if (state === 'restoring' || state === 'rebuilding') {
            const existing = this._ready.get(indexName);
            if (!existing || existing.settled) {
                const entry = { settled: false };
                entry.promise = new Promise(resolve => { entry.resolve = resolve; });
                this._ready.set(indexName, entry);
            }
            if (!this._pendingWrites.has(indexName)) this._pendingWrites.set(indexName, new Map());
            return;
        }
        this._pendingWrites.delete(indexName);
        if (state === 'failed') this._errors.set(indexName, error); else this._errors.delete(indexName);
        const entry = this._ready.get(indexName);
        if (entry && !entry.settled) {
            entry.settled = true;
            entry.resolve(state);
        }
    }

    // ---- Definitions ----

    /**
     * Define and build an index. Waits for the build to finish.
     * @param {string} fieldPath
     * @param {object} [options]
     * @returns {Promise<string>} index name
     */
    async createIndex(fieldPath, options = {}) {
        const indexName = this._define(fieldPath, options);
        const index = this._indexes.get(indexName);
        try {
            // Built while the definition is being saved: should the tab close in between, the index
            // is found without a blob at the next start and built then.
            await Promise.all([this._saveIndexMetadata(), this._build(indexName)]);
        } catch (e) {
            if (this._indexes.get(indexName) === index) {
                this._forget(indexName);
                this._saveIndexMetadata().catch(() => {});
            }
            throw e;
        }
        return indexName;
    }

    /**
     * Define an index and build it in the background. Returns as soon as the
     * definition is persisted; use whenReady(name) to wait for the build.
     * @param {string} fieldPath
     * @param {object} [options]
     * @returns {Promise<string>} index name
     */
    async defineIndex(fieldPath, options = {}) {
        const indexName = this._define(fieldPath, options);
        this._enqueueBuild(indexName);
        await this._saveIndexMetadata();
        return indexName;
    }

    /** Refuse options that make no sense. */
    static checkOptions({ type = 'btree', hashed }) {
        if (hashed && !IndexManager._isKeyedType(type)) {
            throw new LacertaDBError(`An index of type '${type}' cannot be hashed: only equal values have equal hashes`, 'INVALID_INDEX');
        }
    }

    /** The collection has been shut down. */
    _ensureAlive() {
        if (!this._destroyed) return;
        throw new LacertaDBError(`Collection '${this._collName}' was closed or dropped`, 'DATABASE_CLOSED');
    }

    _define(fieldPath, options) {
        this._ensureAlive();
        IndexManager.checkOptions(options);
        const indexName = options.name || fieldPath;

        if (this._indexes.has(indexName)) {
            throw new LacertaDBError(`Index '${indexName}' already exists`, 'INDEX_EXISTS');
        }

        this._fresh.add(indexName);
        this._addDefinition(indexName, {
            fieldPath,
            unique: options.unique || false,
            sparse: options.sparse || false,
            type: options.type || 'btree',
            hashed: options.hashed || false,
            collation: options.collation || null,
            createdAt: Date.now()
        });
        return indexName;
    }

    _addDefinition(indexName, index) {
        this._indexes.set(indexName, index);
        this._redefined();
    }

    _redefined() {
        this._epoch++;
        const defs = Array.from(this._indexes, ([name, index]) => [name, ...Object.values(index)]);
        this._defs = defs.length > 0 ? JSON.stringify(defs.sort()) : '';
        this._markedAt = null; // the last mark speaks of other definitions
    }

    /** Remove every trace of an index from memory. */
    _forget(indexName) {
        this._indexes.delete(indexName);
        this._redefined();
        this._indexData.delete(indexName);
        this._dirtyIndexes.delete(indexName);
        this._builds.delete(indexName);
        this._fresh.delete(indexName);
        this._reserved.delete(indexName);
        this._setState(indexName, 'failed'); // settles any waiter
        this._state.delete(indexName);
        this._errors.delete(indexName);
        this._ready.delete(indexName);
    }

    // ---- Building ----

    /**
     * Build an index again from the documents. Writes that arrive meanwhile are not missed.
     * @param {string} indexName
     */
    async rebuildIndex(indexName) {
        await this._build(indexName);
    }

    async _build(indexName) {
        this._enqueueBuild(indexName);
        await this.whenReady(indexName);
        this._ensureAlive();
        if (this._state.get(indexName) === 'failed') {
            throw this._errors.get(indexName) || new LacertaDBError(`Index '${indexName}' could not be built`, 'INDEX_NOT_READY');
        }
    }

    /** Have the next pass over the collection build this index. */
    _enqueueBuild(indexName) {
        this._ensureAlive();
        if (!this._indexes.has(indexName)) {
            throw new LacertaDBError(`Index '${indexName}' not found`, 'INDEX_NOT_FOUND');
        }
        this._setState(indexName, 'rebuilding');
        this._indexData.delete(indexName);
        this._builds.add(indexName);
        for (const job of this._jobs) if (job.name === indexName) job.obsolete = true;
        if (!this._building) {
            // In a microtask: indexes created together are built together
            this._building = Promise.resolve().then(() => this._runBuilds());
        }
    }

    async _runBuilds() {
        try {
            while (this._builds.size > 0 && !this._destroyed) {
                this._jobs = Array.from(this._builds, name => {
                    const index = this._indexes.get(name);
                    return { name, index, data: IndexManager._createStructure(index.type), error: null, obsolete: false };
                });
                this._builds.clear();
                try {
                    await this._beginPass();
                    await this._scanInto(this._jobs);
                } catch (e) {
                    for (const job of this._jobs) job.error = job.error || e;
                }
                const jobs = this._jobs;
                this._jobs = [];
                for (const job of jobs) this._finishBuild(job);
                this._persistNow();
            }
        } finally {
            this._building = null;
        }
    }

    /**
     * Get the record about the saved blobs, the marks, and the number of blobs from a tab with 0.16,
     * in a transaction of __meta.
     */
    _readMarks(meta, callback) {
        let saved, marks;
        meta.get(this._savedKey()).onsuccess = event => { saved = event.target.result || { _id: this._savedKey(), defs: '' }; };
        meta.getAll(this._markRange()).onsuccess = event => { marks = event.target.result; };
        meta.count(this._formerBlobRange()).onsuccess = event => {
            if (!this._destroyed) callback(saved, marks, event.target.result);
        };
    }

    /** Before the collection is read. From here on, the marks of other tabs count for the definitions we have. */
    async _beginPass() {
        let seen = new Map();
        for (let attempt = 0; ; attempt++) {
            let current = [];
            await this._collection.database._withConnection(db => {
                const tx = db.transaction('__meta', 'readwrite');
                const meta = tx.objectStore('__meta');
                this._readMarks(meta, (saved, marks, former) => {
                    const building = new Set(this._jobs.map(job => job.name));
                    if (Array.from(this._state).every(([name, state]) => state === 'failed' || building.has(name))) {
                        // Every index is about to hear of every document. What a mark stands for has
                        // been written once its time is over, or if it is the same after that long.
                        const over = m => m.until < Date.now() || seen.get(m._id) === m.number;
                        current = marks.filter(m => !over(m) && !this._isIncluded(m));
                        if (former > 0) {
                            saved.generation = `${this._markKey}.${Date.now()}.${Math.random()}`;
                            meta.put({ ...saved });
                            meta.delete(IDBKeyRange.bound(...IndexManager.blobRange(this._dbName, this._collName)));
                        }
                        this._generation = saved.generation;
                        this._known = new Map(marks.filter(over).map(m => [m._id, m.number]));
                        this._incomplete = false;
                        this.heardAt = Date.now();
                        if (former > 0) meta.delete(this._formerBlobRange());
                    }
                    // What has been written up to here is going to be read
                    for (const name of building) if (this._pendingWrites.has(name)) this._pendingWrites.get(name).clear();
                    this._putDefs(meta, saved);
                });
                return _committed(tx);
            });
            if (current.length === 0 || attempt === 2) return; // or another tab is busy: see _isIncluded()
            seen = new Map(current.map(m => [m._id, m.number]));
            await _sleep(IndexManager.MARK_OVER_MS + 5);
        }
    }

    _finishBuild({ name, index, data, error, obsolete }) {
        if (obsolete || this._indexes.get(name) !== index) return; // dropped, or to be built again
        try {
            if (error) throw error;
            this._install(name, index, data);
            this._fresh.delete(name);
            this._dirtyIndexes.add(name);
        } catch (e) {
            this._setState(name, 'failed', e);
            console.warn(`[IndexManager] Building index '${name}' failed:`, e.message);
        }
    }

    /** Apply the writes buffered while `data` was being prepared, and start using it. */
    _install(indexName, index, data) {
        const pending = this._pendingWrites.get(indexName);
        for (const [docId, { old, next }] of pending) {
            this._checkUnique(indexName, index, data, docId, next);
            this._change(index, data, docId, old, next);
        }
        if (pending.size > 0) this._dirtyIndexes.add(indexName);
        this._indexData.set(indexName, data);
        this._setState(indexName, 'ready');
    }

    /** While a unique index is being filled: refuse a value that another document has. */
    _checkUnique(name, index, data, docId, value) {
        if (!index.unique || !IndexManager._isKeyedType(index.type)) return;
        for (const key of IndexManager._keysOf(value)) {
            const holders = data.find(key);
            if (holders.length === 0 || holders[0] === docId) continue;
            const text = `Unique index '${name}': value ${IndexManager._describeKey(key)} appears in more than one document`;
            // An index that has existed for some time goes on keeping others out. It would not if it
            // failed because of what earlier versions or another tab have let in.
            if (this._fresh.has(name)) throw new LacertaDBError(text, 'UNIQUE_CONSTRAINT_VIOLATION');
            console.warn(`[IndexManager] ${text}: '${holders[0]}' and '${docId}'`);
        }
    }

    async _scanInto(jobs) {
        for await (const records of this._store.pages()) {
            let docs = this._collection._decodeAll(records);
            if (docs instanceof Promise) docs = await docs;

            const { encryption } = this._collection.database;
            for (const { _id, _encrypted } of records) {
                if (_isLegacyIndexRecord(_id)) this._legacyRecords.add(_id);
                if (_encrypted && !encryption) this._incomplete = true; // opened without the PIN
            }

            let busy = false;
            for (const job of jobs) {
                if (job.error || job.obsolete || this._destroyed) continue;
                busy = true;
                try {
                    await this._feed(job, docs);
                } catch (e) {
                    job.error = e;
                }
            }
            if (!busy) return;
        }
    }

    /** Add a page of documents to the index of a job. */
    async _feed({ name, index, data }, docs) {
        for (const doc of docs) {
            if (!doc) continue;
            let value = this._extract(index, doc);
            if (index.hashed) value = await this._hashKeys(value);

            // Written since the scan began: what the document holds now is in the buffer
            if (this._pendingWrites.get(name).has(doc._id)) continue;

            this._checkUnique(name, index, data, doc._id, value);
            this._change(index, data, doc._id, null, value);
        }
    }

    /** The collection was emptied: start every index over. */
    reset() {
        for (const pending of this._pendingWrites.values()) pending.clear();
        for (const [name, index] of this._indexes) {
            if (this.isReady(name)) {
                this._indexData.set(name, IndexManager._createStructure(index.type));
                this._dirtyIndexes.add(name);
            } else {
                this._enqueueBuild(name); // also abandons a restore or a build under way
            }
        }
        this._schedulePersist();
    }

    // ---- Restore ----

    /**
     * Load index definitions and start restoring their data in the background.
     * @param {{ definitions: object|null, blobs: Array<object>, saved: object|null, marks: Array<object>, former: number, packed: boolean }} stored
     *        records read by Collection.init() in a single __meta transaction
     */
    async loadIndexMetadata({ definitions, blobs, saved, marks, former, packed }) {
        this._packed = packed;
        this._generation = saved ? saved.generation : undefined;
        this._storedDefs = saved ? saved.defs : '';
        this._tidy = marks.length > 8;
        this.heardAt = Date.now();

        let bytes = _metaBytes(definitions, this._base64);
        let legacyLsKey = null;

        // Fallback: localStorage (for migration)
        if (!bytes) {
            const lsKey = `lacertadb_${this._dbName}_${this._collName}_indexes`;
            const lsStored = _lsGet(lsKey);
            if (lsStored) {
                try {
                    bytes = this._base64.decode(lsStored);
                    legacyLsKey = lsKey;
                } catch (e) { /* ignore corrupt legacy data */ }
            }
        }

        if (!bytes) {
            if (this._storedDefs !== '') await this._forgetFormer();
            this._known = new Map(marks.filter(m => m.until < Date.now()).map(m => [m._id, m.number]));
            this._tidy = marks.length > 0; // nobody else will: there is nothing to save
            this._schedulePersist();
            return;
        }

        let metadata;
        try {
            metadata = this._serializer.deserialize(bytes);
        } catch (error) {
            console.error('Failed to load index metadata:', error);
            return;
        }
        if (!metadata || !Array.isArray(metadata.indexes)) return;

        for (const { name, ...index } of metadata.indexes) this._addDefinition(name, index);
        if (this._indexes.size === 0) {
            if (this._storedDefs !== '') await this._forgetFormer();
            this._known = new Map(marks.filter(m => m.until < Date.now()).map(m => [m._id, m.number]));
            this._tidy = marks.length > 0;
            this._schedulePersist();
            return;
        }

        if (legacyLsKey) {
            // Migrate definitions to IDB; drop the localStorage copy once written
            this._saveIndexMetadata().then(() => _lsRemove(legacyLsKey)).catch(() => {});
        }

        const current = former === 0 && saved !== null && saved.defs === this._defs && marks.every(mark => this._isIncluded(mark));
        // What these stand for has been written, so an index that is created from here on hears of it
        if (current) this._known = new Map(marks.filter(m => m.until < Date.now()).map(m => [m._id, m.number]));
        const blobByKey = new Map(blobs.map(record => [record._id, record]));
        for (const [name, index] of this._indexes) {
            const record = blobByKey.get(this._blobKey(name));
            const usable = current && record && record._v === IndexManager.BLOB_VERSION && record._type === index.type &&
                !!record._packed === packed;
            if (usable) this._startRestore(name, index, record);
            else this._enqueueBuild(name);
        }
    }

    /** There are no definitions any more, but something of the former ones is left. 0.16 does not know of it. */
    async _forgetFormer() {
        await this._collection.database._withConnection(db => {
            const tx = db.transaction('__meta', 'readwrite');
            const meta = tx.objectStore('__meta');
            meta.get(this._metaKey()).onsuccess = event => {
                const bytes = _metaBytes(event.target.result, this._base64);
                if (bytes && this._serializer.deserialize(bytes).indexes.length > 0) return; // new ones, of another tab
                this._readMarks(meta, saved => this._putDefs(meta, saved, ''));
            };
            return _committed(tx);
        });
    }

    _startRestore(indexName, index, record) {
        this._setState(indexName, 'restoring');
        // A macrotask each: init() resolves first, and no index holds up the others
        setTimeout(() => {
            if (this._destroyed || this._indexes.get(indexName) !== index || this._state.get(indexName) !== 'restoring') return;
            try {
                const data = IndexManager._structureFromBody(index.type, this._serializer.deserialize(record._blob));
                if (data !== null) {
                    this._install(indexName, index, data);
                    this._schedulePersist();
                    return;
                }
            } catch (e) {
                console.warn(`[IndexManager] Persisted index '${indexName}' is unreadable, will rebuild:`, e.message);
            }
            this._enqueueBuild(indexName);
        }, 0);
    }

    /** Rebuild a structure from the body of its blob, or return null when it can't be used. */
    static _structureFromBody(type, body) {
        switch (type) {
            case 'btree':
                return BTreeIndex.fromPersistable(body);
            case 'hash':
                return HashIndex.fromSerialized(body);
            case 'text':
                // Only postings of the current tokenizer are restored; others are rebuilt
                if (!body.data || !body.data.postings || body.data.tokv !== TextIndex.TOKENIZER_VERSION) return null;
                return TextIndex.fromSerialized(body.data);
            case 'geo':
                if (!body.data || !body.data.coords || !body.data.docIds) return null;
                return GeoIndex.fromSerialized(body.data);
            default:
                return null;
        }
    }

    static _bodyOfStructure(type, data) {
        switch (type) {
            case 'btree': return data.toPersistable();
            case 'hash': return data.toSerializable();
            default: return { data: data.toSerializable() };
        }
    }

    // ---- Persistence ----

    /**
     * For the marks of a transaction that writes documents. To be called when it is created.
     * @param {IDBTransaction} tx which must include __meta
     * @returns {function(object|null)} takes the plan of each write (null: all documents are deleted)
     */
    marker(tx) {
        // By both clocks: one can be set, the other may stand still while the computer sleeps
        const since = at => at !== null && performance.now() - at.ticks < IndexManager.MARK_MS && Math.abs(Date.now() - at.time) < IndexManager.MARK_MS;
        let marked = since(this._markedAt);
        return plan => {
            const affecting = this._indexes.size > 0 && (plan === null || plan.changes.length > 0);
            if (marked && (this._affecting || !affecting)) return;
            marked = true;
            this._affecting = this._affecting || affecting;
            this._markedAt = { ticks: performance.now(), time: Date.now() };
            tx.objectStore('__meta').put({
                _id: this._markKey, defs: this._defs, number: ++this._number, affecting: this._affecting,
                until: this._markedAt.time + IndexManager.MARK_OVER_MS
            });
        };
    }

    /** A transaction that may have put a mark was aborted. */
    markLost() {
        this._markedAt = null;
    }

    /** Whether the indexes have heard of every write that a mark stands for, as far as they are concerned. */
    _isIncluded({ _id, defs, number, affecting }) {
        return _id === this._markKey || (defs === this._defs && !affecting) || this._known.get(_id) === number;
    }

    /** Whether an index may hold several values of a document, which can match a condition together. */
    mayArray(name) {
        const data = this._indexData.get(name);
        return !data || data.mayArray;
    }

    /** Whether the indexes have heard of everything, whichever tab has written it. */
    async upToDate() {
        if (this._incomplete) return false;
        const at = Date.now();
        let result = false;
        await this._collection.database._withConnection(db => {
            const tx = db.transaction('__meta', 'readonly');
            this._readMarks(tx.objectStore('__meta'), (saved, marks, former) => { result = this._matches(saved, marks, former); });
            return _committed(tx);
        });
        if (result) this.heardAt = at;
        return result;
    }

    _matches(saved, marks, former) {
        return former === 0 && saved.defs === this._defs && saved.generation === this._generation && marks.every(mark => this._isIncluded(mark));
    }

    get _needsPersist() {
        return this._tidy || this._legacyRecords.size > 0 ||
            (!this._incomplete && (this._dirtyIndexes.size > 0 || this._affecting));
    }

    /**
     * Schedule a debounced persist for modified indexes.
     * Coalesces rapid writes into a single IDB save: large indexes, which take longer, less often.
     */
    _schedulePersist() {
        if (this._persistTimer || this._destroyed || !this._needsPersist) return;

        this._persistTimer = setTimeout(() => {
            this._persistTimer = null;
            this._persistNow();
        }, Math.min(30000, Math.max(2000, this._persistCost * 40)));
    }

    /**
     * Persist what has changed. Never rejects: a failure is retried later.
     * @returns {Promise<void>}
     */
    _persistNow() {
        if (this._persistTimer) {
            clearTimeout(this._persistTimer);
            this._persistTimer = null;
        }
        if (this._persisting) return this._persisting.then(() => this._persistNow());
        if (!this._needsPersist) return Promise.resolve();

        // Between two document writes, when the structures match the documents exactly
        this._persisting = this._store.between(db => (this._destroyed ? null : this._persistIn(db))).then(() => {
            this._persisting = null;
        }, e => {
            this._persisting = null;
            if (this._destroyed) return;
            console.warn('[IndexManager] Failed to persist index data; will retry:', e.message);
            this._schedulePersist();
        });
        return this._persisting;
    }

    /** Synchronous up to the creation of the transaction, which the caller relies on. */
    _persistIn(db) {
        const legacy = db.objectStoreNames.contains(this._collName) ? Array.from(this._legacyRecords) : [];
        const tx = db.transaction(legacy.length > 0 ? ['__meta', this._collName] : '__meta', 'readwrite');
        const meta = tx.objectStore('__meta');
        const number = this._number;
        let names = [];
        let generation = null;
        this._markedAt = null; // the mark goes: the next write needs another

        // Document writes from here on get a later transaction: they are not in the indexes yet
        this._readMarks(meta, (saved, marks, former) => {
            this._tidy = false;
            if (saved.defs !== this._defs && saved.defs === this._storedDefs) return; // see _saveIndexMetadata()
            if (!this._matches(saved, marks, this._indexes.size > 0 ? former : 0)) this._incomplete = true;
            if (this._incomplete) return;

            const started = performance.now();
            names = Array.from(this._dirtyIndexes).filter(name => this.isReady(name));
            for (const name of names) {
                const index = this._indexes.get(name);
                const data = this._indexData.get(name);
                meta.put({
                    _id: this._blobKey(name),
                    _index: name,
                    _type: index.type,
                    _v: IndexManager.BLOB_VERSION,
                    _packed: this._packed,
                    _persisted_at: Date.now(),
                    _size: data.size,
                    _blob: this._serializer.serialize(IndexManager._bodyOfStructure(index.type, data))
                });
                this._dirtyIndexes.delete(name);
            }
            if (Array.from(this._state.values()).every(state => state === 'ready' || state === 'failed')) {
                generation = `${this._markKey}.${Date.now()}.${Math.random()}`;
                meta.put({ ...saved, generation });
                if (former > 0) meta.delete(this._formerBlobRange()); // of indexes that are gone
                for (const { _id, until, number } of marks) {
                    if (_id === this._markKey || until < Date.now() || this._known.get(_id) === number) meta.delete(_id);
                }
                for (const [name, state] of this._state) if (state === 'failed') meta.delete(this._blobKey(name));
            }
            this._persistCost = performance.now() - started;
        });
        for (const id of legacy) tx.objectStore(this._collName).delete(id);

        return _committed(tx).then(() => {
            for (const id of legacy) this._legacyRecords.delete(id);
            if (generation === null) return;
            this._generation = generation;
            if (this._number === number) this._affecting = false; // or a later write has left a mark that says so
        }, e => {
            for (const name of names) if (this._indexes.has(name)) this._dirtyIndexes.add(name);
            throw e;
        });
    }

    /** Flush any pending index persistence immediately (e.g., before close) */
    async flushPersistence() {
        await this._persistNow();
    }

    /** Write the definitions, for the next start and for the other tabs. */
    async _saveIndexMetadata() {
        await this._collection.database._withConnection(db => {
            if (this._destroyed) return undefined;
            const metadata = {
                indexes: Array.from(this._indexes, ([name, index]) => ({ name, ...index }))
            };
            const tx = db.transaction('__meta', 'readwrite');
            const meta = tx.objectStore('__meta');
            meta.put({ _id: this._metaKey(), bytes: this._serializer.serialize(metadata) });
            const { _defs: defs } = this;
            this._readMarks(meta, saved => this._putDefs(meta, saved, defs));
            return _committed(tx);
        });
        this._schedulePersist();
    }

    _putDefs(meta, saved, defs = this._defs) {
        this._storedDefs = defs;
        if (saved.defs === defs) return;
        // Of an index that is not in both, no blob may remain: nobody has kept it up to date
        const [before, after] = [saved.defs, defs].map(text => (text ? JSON.parse(text) : []));
        const has = (list, def) => list.some(other => JSON.stringify(other) === JSON.stringify(def));
        for (const def of before) if (!has(after, def)) meta.delete(this._blobKey(def[0]));
        for (const def of after) if (!has(before, def)) meta.delete(this._blobKey(def[0]));
        meta.put({ ...saved, defs });
    }

    /** Delete what is stored about the indexes, in the transaction that deletes the collection. */
    erase(meta) {
        meta.delete(this._metaKey());
        meta.delete(this._savedKey());
        meta.delete(IDBKeyRange.bound(...IndexManager.blobRange(this._dbName, this._collName)));
        meta.delete(this._formerBlobRange());
        // Another tab may go on writing, and a mark of the last moments stands for that as well
        meta.getAll(this._markRange()).onsuccess = event => {
            for (const { _id, until } of event.target.result) if (_id === this._markKey || until < Date.now()) meta.delete(_id);
        };
    }

    // ---- Structures ----

    static _createStructure(type) {
        switch (type) {
            case 'btree':
                return new BTreeIndex();
            case 'text':
                return new TextIndex();
            case 'geo':
                return new GeoIndex();
            default:
                return new HashIndex();
        }
    }

    /** B-tree and hash indexes are keyed; text and geo indexes are not. */
    static _isKeyedType(type) {
        return type !== 'text' && type !== 'geo';
    }

    static _describeKey(key) {
        try { return JSON.stringify(key); } catch (e) { return String(key); }
    }

    /**
     * What an index stores of a document; undefined if nothing. The result shares nothing mutable
     * with the document.
     *   keyed: the value, or an array of keys for an array value. Each element is indexed (MongoDB
     *          semantics), so { tags: 'a' } finds { tags: ['a', 'b'] } through the index exactly as
     *          the scan does. null and undefined never produce keys.
     *   text:  the text, or an array of them
     *   geo:   { lat, lng }
     */
    _extract(index, doc) {
        const value = queryEngine.getFieldValue(doc, index.fieldPath);
        if (value === undefined || value === null) return undefined;
        if (index.type === 'text') {
            if (typeof value === 'string') return value;
            if (!Array.isArray(value)) return undefined;
            const texts = value.filter(v => typeof v === 'string');
            return texts.length > 0 ? texts : undefined;
        }
        if (index.type === 'geo') return _isGeoPoint(value) ? { lat: value.lat, lng: value.lng } : undefined;

        const own = v => {
            if (v === null || typeof v !== 'object') return v;
            try { return _cloneTree(v); } catch (e) { return v; } // a cycle
        };
        return Array.isArray(value)
            ? value.filter(v => v !== undefined && v !== null && !Array.isArray(v)).map(own)
            : own(value);
    }

    /** The keys in what _extract() returned (null: there is no document). */
    static _keysOf(extracted) {
        if (extracted === undefined || extracted === null) return [];
        return Array.isArray(extracted) ? Array.from(new Set(extracted)) : [extracted];
    }

    /**
     * Replace what an index holds for a document. `old` and `next` come from _extract(); null: no
     * such document. An index in use must have the old keys, unless another tab has written the
     * document since: then those it has are looked for, as for _UNKNOWN.
     */
    _change(index, data, docId, old, next, inUse = false) {
        if (index.type === 'text') {
            if (Array.isArray(next)) data.mayArray = true;
            data.updateDocument(docId, next, old);
        } else if (index.type === 'geo') {
            if (next) data.addPoint(next, docId); else data.removePoint(docId);
        } else {
            let known = old !== _UNKNOWN;
            if (known) for (const key of IndexManager._keysOf(old)) if (!data.remove(key, docId) && inUse) known = false;
            if (!known) {
                inUse = inUse || { ids: () => [docId], held: new Map() };
                let held = inUse.held.get(data);
                if (held === undefined) inUse.held.set(data, held = data.keysHolding(new Set(inUse.ids())));
                for (const key of held.get(docId) || []) data.removeKey(key, docId);
            }
            for (const key of IndexManager._keysOf(next)) data.insert(key, docId);
            if (next === undefined) data.mayMiss = true;
            else if (Array.isArray(next)) data.mayArray = true;
        }
    }

    async _hashVal(val) {
        const msg = new TextEncoder().encode(String(val));
        const hash = await crypto.subtle.digest('SHA-256', msg);
        return this._base64.encode(new Uint8Array(hash));
    }

    /** Hash what _extract() returned for a hashed index — element-wise for arrays (multikey). */
    async _hashKeys(value) {
        if (value === undefined || value === null) return value;
        return Array.isArray(value) ? Promise.all(value.map(v => this._hashVal(v))) : this._hashVal(value);
    }

    // ---- Writes ----

    /**
     * What a write changes in the indexes.
     * @param {string} docId
     * @param {object|null} old the document before (null: a new one; or _UNKNOWN)
     * @param {object|null} next the document after (null: deleted)
     */
    plan(docId, old, next) {
        const plan = { docId, epoch: this._epoch, changes: [], reserved: [] };
        for (const [name, index] of this._indexes) {
            if (old === _UNKNOWN) {
                plan.changes.push({ name, index, old, next: null });
                continue;
            }
            const a = old ? this._extract(index, old) : null;
            const b = next ? this._extract(index, next) : null;
            // A new document without a value is no news, except to a B-tree: see mayMiss
            if (a === null && b === undefined ? index.type === 'btree' : a === undefined && b === null ? false : !_deepEqual(a, b)) {
                plan.changes.push({ name, index, old: a, next: b });
            }
        }
        return plan;
    }

    /** Hash the keys of a plan that go into hashed indexes. */
    async hashPlan(plan) {
        for (const change of plan.changes) {
            if (!change.index.hashed) continue;
            if (change.old !== _UNKNOWN) change.old = await this._hashKeys(change.old);
            change.next = await this._hashKeys(change.next);
        }
    }

    /** Whether a plan is still complete, and what it reserves is known to be free. */
    covers(plan) {
        return plan.epoch === this._epoch && this.uniqueReady() === null;
    }

    /** A promise to wait for before reserve() can tell whether a value is taken, or null. */
    uniqueReady() {
        const waits = [];
        for (const [name, index] of this._indexes) {
            if (!index.unique) continue;
            const state = this._state.get(name);
            if (state === 'restoring' || state === 'rebuilding') waits.push(this.whenReady(name));
        }
        return waits.length > 0 ? Promise.all(waits) : null;
    }

    /**
     * Check a plan against every unique index and claim its values until release(), so that writes
     * under way at the same time cannot both take one.
     * @returns {string|null} violation message, or null when clear
     */
    reserve(plan) {
        for (const { name, index, next } of plan.changes) {
            if (!index.unique || !IndexManager._isKeyedType(index.type)) continue;
            const data = this._indexData.get(name);
            if (!data && this._state.get(name) !== 'failed') plan.epoch = -1; // being built: covers() must not agree
            let taken = this._reserved.get(name);
            if (taken === undefined) this._reserved.set(name, taken = new Map());
            for (const key of IndexManager._keysOf(next)) {
                const claim = key instanceof Date ? `\u0000date:${key.getTime()}` : key;
                const owner = taken.get(claim);
                if ((owner !== undefined && owner !== plan.docId) || (data && data.find(key).some(id => id !== plan.docId))) {
                    this.release(plan);
                    return `Unique index '${name}': value ${IndexManager._describeKey(key)} already exists`;
                }
                taken.set(claim, plan.docId);
                plan.reserved.push([taken, claim]);
            }
        }
        return null;
    }

    /** Give up the claims of reserve(). */
    release(plan) {
        for (const [taken, claim] of plan.reserved) taken.delete(claim);
        plan.reserved = [];
    }

    /** Carry out a plan whose write has been committed. */
    apply(plan, batch = { ids: () => [plan.docId], held: new Map() }) {
        for (const { name, index, old, next } of plan.changes) {
            if (this._indexes.get(name) !== index) continue; // dropped meanwhile

            const pending = this._pendingWrites.get(name);
            if (pending) {
                const earlier = pending.get(plan.docId);
                if (earlier) earlier.next = next; else pending.set(plan.docId, { old, next });
                continue;
            }
            const data = this._indexData.get(name);
            if (!data) continue; // failed
            if (old === null && next === undefined && data.mayMiss) continue; // known

            try {
                this._change(index, data, plan.docId, old, next, batch);
                this._dirtyIndexes.add(name);
            } catch (e) {
                console.warn(`[IndexManager] Updating index '${name}' failed, will rebuild:`, e.message);
                this._enqueueBuild(name);
            }
        }
        this._schedulePersist();
    }

    // ---- Queries ----

    /**
     * The part of a field condition an index can answer, or null when the
     * index cannot be used for it. The result is only ever a SUPERSET of the
     * true matches: Collection.query() re-applies the full filter afterwards.
     *
     *   btree: equality, $eq, $in, $gt/$gte/$lt/$lte (ranges not on hashed indexes)
     *   hash:  equality, $eq, $in
     *   text:  $search
     *   geo:   $near, $within
     * null literals, object/array literals and RegExps always scan.
     */
    usablePredicate(indexName, cond) {
        const index = this._indexes.get(indexName);
        if (!index) return null;

        if (!IndexManager._isKeyedType(index.type)) {
            if (!_isPlainObject(cond) || index.hashed) return null; // of a hash there is nothing to find
            if (index.type === 'text') return typeof cond.$search === 'string' ? { $search: cond.$search } : null;
            if (cond.$near && _isGeoPoint(cond.$near.coordinates)) return { $near: cond.$near };
            return cond.$within ? { $within: cond.$within } : null;
        }

        const keyable = v => v !== undefined && v !== null && (typeof v !== 'object' || v instanceof Date);

        if (!_isPlainObject(cond) || Object.keys(cond).length === 0 || Object.keys(cond)[0].charCodeAt(0) !== 36) {
            return keyable(cond) ? { $eq: cond } : null; // literal
        }

        if (cond.$eq !== undefined) return keyable(cond.$eq) ? { $eq: cond.$eq } : null;
        if (cond.$in !== undefined) {
            return Array.isArray(cond.$in) && cond.$in.length > 0 && cond.$in.every(keyable) ? { $in: cond.$in } : null;
        }
        if (index.type === 'btree' && !index.hashed) {
            const range = {};
            for (const op of ['$gt', '$gte', '$lt', '$lte']) {
                if (cond[op] !== undefined && keyable(cond[op])) range[op] = cond[op];
            }
            if (Object.keys(range).length > 0) return range;
        }
        return null;
    }

    /**
     * Ids of the documents an index finds for a predicate. Those of a range can contain one twice, if
     * another tab has changed the document.
     */
    async query(indexName, predicate) {
        const index = this._indexes.get(indexName);
        if (!index) {
            throw new LacertaDBError(`Index '${indexName}' not found`, 'INDEX_NOT_FOUND');
        }

        // restoring (a decode) or rebuilding (a scan): wait rather than answer from nothing.
        // Collection.query() avoids picking a rebuilding index in the first place.
        if (!this.isReady(indexName)) await this.whenReady(indexName);

        if (index.hashed) {
            if (_isPlainObject(predicate)) {
                const hashed = {};
                if (predicate.$eq !== undefined) hashed.$eq = await this._hashVal(predicate.$eq);
                if (Array.isArray(predicate.$in)) hashed.$in = await Promise.all(predicate.$in.map(v => this._hashVal(v)));
                predicate = hashed; // ranges are meaningless on hashed keys and are dropped
            } else {
                predicate = await this._hashVal(predicate);
            }
        }

        const data = this._indexData.get(indexName);
        if (!data) {
            throw new LacertaDBError(`Index '${indexName}' is not ready`, 'INDEX_NOT_READY');
        }
        return IndexManager._lookup(index.type, data, predicate);
    }

    static _lookup(type, data, predicate) {
        if (type === 'text') return predicate.$search ? data.search(predicate.$search) : [];
        if (type === 'geo') {
            if (predicate.$near) {
                const { coordinates, maxDistance } = predicate.$near;
                return data.findNear(coordinates, maxDistance === undefined ? Infinity : maxDistance);
            }
            return predicate.$within ? data.findWithin(predicate.$within) : [];
        }

        if (!_isPlainObject(predicate)) return data.find(predicate);
        if (predicate.$eq !== undefined) return data.find(predicate.$eq);
        if (Array.isArray(predicate.$in)) {
            const ids = new Set();
            for (const value of predicate.$in) for (const id of data.find(value)) ids.add(id);
            return Array.from(ids);
        }
        if (type !== 'btree') return [];

        const { $gte, $gt, $lte, $lt } = predicate;
        if ($gte === undefined && $gt === undefined && $lte === undefined && $lt === undefined) return [];
        const min = $gte !== undefined ? $gte : $gt !== undefined ? $gt : null;
        const max = $lte !== undefined ? $lte : $lt !== undefined ? $lt : null;
        if (!data.mayArray) return data.range(min, max, $gte === undefined, $lte === undefined);

        // One element of an array can meet one bound and another the other, and several the same
        const above = min === null ? null : new Set(data.rangeFrom(min, $gte === undefined));
        const below = max === null ? null : new Set(data.rangeTo(max, $lte === undefined));
        if (above === null || below === null) return Array.from(above || below);
        return Array.from(above).filter(id => below.has(id));
    }

    async dropIndex(indexName) {
        this._forget(indexName);
        await this._saveIndexMetadata();
    }

    getIndexStats() {
        const stats = {};
        for (const [name, index] of this._indexes) {
            const indexData = this._indexData.get(name);
            stats[name] = {
                ...index,
                state: this._state.get(name) || 'unknown',
                size: indexData ? indexData.size : 0,
                memoryUsage: this._estimateMemoryUsage(indexData)
            };
        }
        return stats;
    }

    _estimateMemoryUsage(indexData) {
        if (!indexData) return 0;
        if (indexData instanceof TextIndex) {
            // tokens + 4 bytes per posting + the ordinal table
            let bytes = indexData._docIds.length * 48;
            for (const [token, p] of indexData._postings) {
                bytes += token.length * 2 + 32 + p.len * 4;
            }
            return bytes;
        }
        if (indexData instanceof GeoIndex) return indexData.size * 80;
        if (indexData instanceof HashIndex) return indexData.size * 60;
        return indexData.size * 40;
    }

    /**
     * Verify every index (waits for in-flight restores first) and rebuild the
     * ones that fail. Opt-in: this is no longer run on every load.
     */
    async verifyIndexes() {
        await this.ready();
        const report = {};
        for (const name of Array.from(this._indexes.keys())) {
            const indexData = this._indexData.get(name);
            const result = indexData ? indexData.verify() : { status: 'missing', requiresRebuild: true };
            if (result.requiresRebuild) {
                await this.rebuildIndex(name);
                result.rebuilt = true;
            }
            report[name] = result;
        }
        return report;
    }

    /**
     * Tear down.
     * @param {boolean} [flush=true] write what is pending first
     * @returns {Promise<void>}
     */
    async destroy(flush = true) {
        if (flush) await this.flushPersistence();
        this._destroyed = true;
        clearTimeout(this._persistTimer);
        this._persistTimer = null;
        for (const name of Array.from(this._indexes.keys())) this._forget(name);
        if (this._persisting) await this._persisting;
    }
}

class OPFSUtility {
    /** @param {string} [prefix] of the file names, to keep them from replacing earlier files of the document */
    async saveAttachments(dbName, collectionName, documentId, attachments, prefix = '') {
        const attachmentPaths = [];
        const openDirectory = async () => {
            const root = await navigator.storage.getDirectory();
            const dbDir = await root.getDirectoryHandle(dbName, { create: true });
            const collDir = await dbDir.getDirectoryHandle(collectionName, { create: true });
            return collDir.getDirectoryHandle(documentId, { create: true });
        };
        try {
            let docDir = await openDirectory();
            const openFile = filename => docDir.getFileHandle(filename, { create: true });

            for (const [index, attachment] of attachments.entries()) {
                const filename = `${prefix}${index}_${attachment.name || 'file'}`;
                let dataToWrite;
                if (attachment.data instanceof Uint8Array) {
                    dataToWrite = attachment.data;
                } else if (attachment.data instanceof ArrayBuffer) {
                    dataToWrite = new Uint8Array(attachment.data);
                } else if (attachment.data instanceof Blob) {
                    dataToWrite = new Uint8Array(await attachment.data.arrayBuffer());
                } else {
                    throw new TypeError('Unsupported attachment data type');
                }

                const path = `/${dbName}/${collectionName}/${documentId}/${filename}`;
                attachmentPaths.push({
                    path,
                    name: attachment.name,
                    type: attachment.type,
                    size: dataToWrite.byteLength,
                    originalName: attachment.originalName || attachment.name
                });

                const fileHandle = await openFile(filename).catch(async e => {
                    if (e.name !== 'NotFoundError') throw e;
                    docDir = await openDirectory(); // it was empty, and has been removed since
                    return openFile(filename);
                });
                const writable = await fileHandle.createWritable();
                const blob = new Blob([dataToWrite], { type: attachment.type || 'application/octet-stream' });
                await writable.write(blob);
                await writable.close();
            }
            return attachmentPaths;
        } catch (error) {
            await this.deleteFiles(attachmentPaths);
            throw new LacertaDBError('Failed to save attachments', 'ATTACHMENT_SAVE_FAILED', error);
        }
    }

    async getAttachments(attachmentPaths) {
        const attachments = [];
        const root = await navigator.storage.getDirectory();

        for (const attachmentInfo of attachmentPaths) {
            try {
                const pathParts = attachmentInfo.path.split('/').filter(p => p);
                let currentDir = root;

                for (let i = 0; i < pathParts.length - 1; i++) {
                    currentDir = await currentDir.getDirectoryHandle(pathParts[i]);
                }

                const fileHandle = await currentDir.getFileHandle(pathParts[pathParts.length - 1]);
                const file = await fileHandle.getFile();
                const data = await file.arrayBuffer();

                attachments.push({
                    name: attachmentInfo.originalName || attachmentInfo.name,
                    type: attachmentInfo.type,
                    data: new Uint8Array(data),
                    size: attachmentInfo.size
                });
            } catch (error) {
                console.error(`Failed to get attachment: ${attachmentInfo.path}`, error);
            }
        }
        return attachments;
    }

    /**
     * Delete the files that a record lists as its attachments.
     * @param {Array<{path: string}>} attachmentPaths
     */
    async deleteFiles(attachmentPaths) {
        for (const { path } of attachmentPaths) {
            await OPFSUtility._unlessGone(async () => {
                const parts = path.split('/').filter(p => p);
                let dir = await navigator.storage.getDirectory();
                for (const part of parts.slice(0, -1)) dir = await dir.getDirectoryHandle(part);
                await dir.removeEntry(parts[parts.length - 1]);
            }, path);
        }
    }

    /**
     * Delete the files of several documents of a collection, and the directory of each document if
     * nothing else is in it.
     * @param {Array<{id: string, files: Array<{path: string}>}>} documents
     */
    async deleteFilesOf(dbName, collectionName, documents) {
        const collDir = await OPFSUtility._unlessGone(async () => {
            const root = await navigator.storage.getDirectory();
            return (await root.getDirectoryHandle(dbName)).getDirectoryHandle(collectionName);
        }, `${dbName}/${collectionName}`);
        if (!collDir) return;

        await _mapLimited(documents, 8, async ({ id, files }) => {
            const dir = await OPFSUtility._unlessGone(() => collDir.getDirectoryHandle(id), id);
            if (!dir) return;
            for (const { path } of files) {
                await OPFSUtility._unlessGone(() => dir.removeEntry(path.slice(path.lastIndexOf('/') + 1)), path);
            }
            await OPFSUtility._unlessGone(() => collDir.removeEntry(id), id);
        });
    }

    /** Never rejects: what was to be deleted may be gone already, or be a directory that is not empty. */
    static async _unlessGone(task, what) {
        try {
            return await task();
        } catch (error) {
            if (error.name !== 'NotFoundError' && error.name !== 'InvalidModificationError') {
                console.error(`Failed to delete attachments of ${what}:`, error);
            }
            return null;
        }
    }

    async deleteAttachments(dbName, collectionName, documentId) {
        try {
            const root = await navigator.storage.getDirectory();
            const dbDir = await root.getDirectoryHandle(dbName);
            const collDir = await dbDir.getDirectoryHandle(collectionName);
            await collDir.removeEntry(documentId, { recursive: true });
        } catch (error) {
            if (error.name !== 'NotFoundError') {
                console.error(`Failed to delete attachments for ${documentId}:`, error);
            }
        }
    }

    static async prepareAttachment(file, name) {
        let data;
        if (file instanceof File || file instanceof Blob) {
            const buffer = await file.arrayBuffer();
            data = new Uint8Array(buffer);
        } else if (file instanceof ArrayBuffer) {
            data = new Uint8Array(file);
        } else if (file instanceof Uint8Array) {
            data = file;
        } else {
            throw new TypeError('Unsupported file type for attachment');
        }

        return {
            name: name || file.name || 'unnamed',
            type: file.type || 'application/octet-stream',
            data,
            originalName: file.name || name
        };
    }
}

// ========================
// IndexedDB Access
// ========================

/** Resolves when a transaction has committed, rejects when it was aborted. */
function _committed(tx) {
    return new Promise((resolve, reject) => {
        tx.oncomplete = () => resolve();
        tx.onabort = () => reject(tx.error || new DOMException('Transaction aborted', 'AbortError'));
    });
}

/** Run `task(connection)`; `idb` is a connection, or Database._withConnection(), which also reopens it. */
const _withIDB = (idb, task) => (typeof idb === 'function' ? idb(task) : task(idb));

/** Errors about the moment rather than about the data: the same transaction may well succeed again. */
const _isTransient = e => ['InvalidStateError', 'AbortError', 'UnknownError', 'TransactionInactiveError'].includes(_causeOf(e).name);

/** What a browser API reported, if that is what an error is about. */
const _causeOf = e => (e instanceof LacertaDBError && e.originalError) || e;

/** Whether the database can't be used, now or ever, so that there is no point in trying the same again at once. */
const _isHopeless = e => ['DATABASE_CLOSED', 'DATABASE_OPEN_BLOCKED'].includes(e.code);

const _asTransactionError = e => (e instanceof LacertaDBError ? e : new LacertaDBError(
    `Transaction failed${e && e.message ? `: ${e.message}` : ''}`, 'TRANSACTION_FAILED', e
));

/** Whether IndexedDB takes a value as the key of a record. */
function _isKey(id) {
    if (typeof id === 'string') return true;
    try { return indexedDB.cmp(id, id) === 0; } catch (e) { return false; }
}

/** Index blobs of 0.14 and before lie among the documents, under a reserved id. */
const _isLegacyIndexRecord = id => typeof id === 'string' && id.startsWith(IndexManager.IDX_PREFIX);

/** What an edit returns to have the document deleted. */
const _DELETE = Symbol('delete');

/** For IndexManager.plan(): the document that is deleted cannot be read. */
const _UNKNOWN = Symbol('unknown');

/** The order of keys in IndexedDB. */
const _compareIds = (a, b) => (typeof a === 'string' && typeof b === 'string'
    ? (a < b ? -1 : a > b ? 1 : 0)
    : indexedDB.cmp(a, b));

/**
 * Many documents in each record of an object store, for collections that are created with
 * `packed: true`. A request to IndexedDB costs more than what is in it, so scans, and batches of
 * neighbouring documents, get faster. What concerns a single document, or some that are far apart,
 * gets slower: a page is read and written as a whole.
 *
 * A record is a *page*. It holds all documents from its key up to the key of the next page, in the
 * order of their ids. The first one starts with the lowest key there is. A page that has grown too
 * large is split; one that has become empty is deleted, and what it covered falls to the page before,
 * or if that was the first one, to a new one as soon as there is a document for it. A scan that takes
 * more than one transaction therefore goes on with the page that covers the last id it has.
 *
 * Towards the rest of LacertaDB, documents are the same records as in a store of their own (see
 * Collection._record()), with a view of the page as `packedData`. Pages are:
 *   _id        key
 *   _modified  when the last of the documents was modified
 *   ids, created, modified   of each document
 *   ends       where the data of each document end in
 *   bytes      the data of all, one after the other
 *   extra      { number of a document: whatever else is in its record }, or missing
 */
class _Pages {
    constructor() {
        this.reset();
    }

    /** At first, after a transaction was aborted, or when the store was cleared. */
    reset() {
        // The keys of all pages, in order. Only a hint, as other tabs split and delete pages, too.
        this._keys = null;
        this._searches = 0; // how often pages were looked for without the keys
    }

    /** The object store for the pages of a collection. */
    static storeName(collectionName) { return `${collectionName}\0packed`; }

    /** The collection an object store belongs to. */
    static collectionOf(storeName) { return String(storeName).endsWith('\0packed') ? storeName.slice(0, -7) : storeName; }

    static get LOWEST() { return -Infinity; }
    static get MAX_BYTES() { return 24576; }

    /** The most pages to read at once. */
    static get BATCH() { return 32; }

    /** What a document takes up in a page, roughly. */
    static _weigh({ packedData }) { return 64 + ((packedData && packedData.byteLength) || 0); }

    // ---- One page ----

    /** Where an id is among sorted ones; if it is not, -1 minus where it would be. */
    static _search(ids, id) {
        let low = 0;
        let high = ids.length - 1;
        while (low <= high) {
            const middle = (low + high) >>> 1;
            const order = _compareIds(ids[middle], id);
            if (order === 0) return middle;
            if (order < 0) low = middle + 1; else high = middle - 1;
        }
        return -1 - low;
    }

    /** The record of the document with a number. */
    static _record(page, i) {
        const record = {
            _id: page.ids[i],
            _created: page.created[i],
            _modified: page.modified[i],
            packedData: page.bytes.subarray(i > 0 ? page.ends[i - 1] : 0, page.ends[i])
        };
        const extra = page.extra && page.extra[i];
        return extra ? Object.assign(record, extra) : record;
    }

    static _page(key, records) {
        const count = records.length;
        let size = 0;
        for (const { packedData } of records) if (packedData instanceof Uint8Array) size += packedData.byteLength;
        const page = {
            _id: key, _modified: 0,
            ids: new Array(count), created: new Float64Array(count), modified: new Float64Array(count),
            ends: new Uint32Array(count), bytes: new Uint8Array(size)
        };
        let end = 0;
        for (let i = 0; i < count; i++) {
            const { _id, _created, _modified, packedData, ...extra } = records[i];
            page.ids[i] = _id;
            if (typeof _created === 'number') page.created[i] = _created; else extra._created = _created;
            if (typeof _modified === 'number') page.modified[i] = _modified; else extra._modified = _modified;
            if (_modified > page._modified) page._modified = _modified;
            if (packedData instanceof Uint8Array) {
                page.bytes.set(packedData, end);
                end += packedData.byteLength;
            } else {
                extra.packedData = packedData; // unreadable, and stays so
            }
            page.ends[i] = end;
            for (const _ in extra) {
                page.extra = page.extra || {};
                page.extra[i] = extra;
                break;
            }
        }
        return page;
    }

    /**
     * Divide the documents of a page that has got too large.
     * @param {Array<object>} records
     * @param {number} added how many at the end are new, and come after all others
     */
    static _split(records, added) {
        const weights = records.map(_Pages._weigh);
        const total = weights.reduce((sum, weight) => sum + weight, 0);
        if (total <= _Pages.MAX_BYTES) return [records];

        // Documents that arrive in the order of their ids leave full pages behind. Anywhere else there
        // will be more in between, so there has to be room.
        let before = total;
        for (let i = records.length - added; i < records.length; i++) before -= weights[i];
        const most = before <= _Pages.MAX_BYTES ? _Pages.MAX_BYTES : total / Math.ceil(total / (_Pages.MAX_BYTES * 0.7));

        const parts = [];
        let from = 0;
        let sum = 0;
        for (let i = 0; i < records.length; i++) {
            const isFull = sum + weights[i] > _Pages.MAX_BYTES || (most < _Pages.MAX_BYTES && sum + weights[i] / 2 > most);
            if (isFull && i > from) {
                parts.push(records.slice(from, i));
                from = i;
                sum = 0;
            }
            sum += weights[i];
        }
        parts.push(records.slice(from));
        return parts;
    }

    // ---- Reads: `store` belongs to a transaction, callbacks are called in it ----

    /**
     * Find the pages that ids belong to.
     * @param {IDBObjectStore} store
     * @param {Array<{id: *}>} wanted sorted by id
     * @param {function((object|null), object)} each gets a page and one of `wanted`. The page can be
     *        without it; it is null if there is none for so low an id.
     * @param {function()} done
     */
    _find(store, wanted, each, done) {
        // The last page with a key up to that of the last one wanted is also the one for the others from there on
        const search = left => {
            if (left.length === 0) return done();
            store.openCursor(IDBKeyRange.upperBound(left[left.length - 1].id), 'prev').onsuccess = event => {
                const page = event.target.result ? event.target.result.value : null;
                if (page !== null) this._learn(page._id);
                while (left.length > 0 && (page === null || _compareIds(left[left.length - 1].id, page._id) >= 0)) each(page, left.pop());
                search(left);
            };
        };

        const begin = () => {
            const left = []; // for a search
            const groups = [];
            let group = null;
            for (const want of wanted) {
                const at = _Pages._search(this._keys, want.id);
                const n = at >= 0 ? at : -2 - at;
                if (n < 0) left.push(want);
                else if (group !== null && group.n === n) group.wanted.push(want);
                else groups.push(group = { n, key: this._keys[n], wanted: [want] });
            }
            if (groups.length === 0) return search(left);

            let open = groups.length;
            const settle = ({ key, wanted: here }, page, next) => { // next: key of the page after, if there is one
                if (page === undefined) this._forget(key);
                if (next !== undefined) this._learn(next);
                for (const want of here) {
                    if (page !== undefined && (next === undefined || _compareIds(want.id, next) < 0)) each(page, want); else left.push(want);
                }
                if (--open === 0) search(left.sort((a, b) => _compareIds(a.id, b.id)));
            };
            for (const group of groups) {
                const { n, key, wanted: here } = group;
                if (n === this._keys.length - 1) {
                    // New documents mostly go to the end, and that may be somewhere else by now
                    store.getAll(IDBKeyRange.lowerBound(key), 2).onsuccess = event => {
                        const [page, next] = event.target.result;
                        if (page && _compareIds(page._id, key) === 0) settle(group, page, next && next._id); else settle(group);
                    };
                    continue;
                }
                store.get(key).onsuccess = event => {
                    const page = event.target.result;
                    const inside = !page || _compareIds(here[here.length - 1].id, page.ids[page.ids.length - 1]) <= 0;
                    if (inside) return settle(group, page);
                    store.getKey(IDBKeyRange.lowerBound(key, true)).onsuccess = event => settle(group, page, event.target.result);
                };
            }
        };

        if (this._keys !== null) begin();
        // Chrome goes through the whole store to get the keys, which does not pay off for a few documents
        else if (wanted.length <= 24 && this._searches++ < 32) search(wanted.slice());
        else store.getAllKeys().onsuccess = event => { this._keys = event.target.result; begin(); };
    }

    _learn(key) {
        if (this._keys === null) return;
        const at = _Pages._search(this._keys, key);
        if (at < 0) this._keys.splice(-1 - at, 0, key);
    }

    _forget(key) {
        if (this._keys === null) return;
        const at = _Pages._search(this._keys, key);
        if (at >= 0) this._keys.splice(at, 1);
    }

    /** Resolves with the records of some ids, in their order; undefined where there is none. */
    getMany(store, ids, resolve) {
        for (const id of ids) if (typeof id !== 'string') indexedDB.cmp(id, id); // throws if it is none
        const records = new Array(ids.length).fill(undefined);
        const wanted = ids.map((id, i) => ({ id, i })).sort((a, b) => _compareIds(a.id, b.id));
        this._find(store, wanted, (page, { id, i }) => {
            const at = page === null ? -1 : _Pages._search(page.ids, id);
            if (at >= 0) records[i] = _Pages._record(page, at);
        }, () => resolve(records));
    }

    /**
     * Resolves with the next records in the order of their ids, see DocumentStore._next().
     * @param {{id: *, key: *, density: number}|{id: *}|null} from
     */
    next(store, from, count, resolve) {
        const density = (from && from.density) || 128;
        let size = Math.max(1, Math.min(_Pages.BATCH, Math.round(Math.min(count, DocumentStore.PAGE) / density)));
        if (from !== null) size++; // the first one has been read, unless it is another by now
        const read = (range, key) => {
            store.getAll(range, size).onsuccess = event => {
                const pages = event.target.result;
                if (key !== undefined) { // the page may be gone, or may have been split since
                    const covers = pages.length > 0 && _compareIds(pages[0]._id, key) === 0 && (pages.length === 1 || _compareIds(pages[1]._id, from.id) > 0);
                    if (!covers) return search();
                }
                const records = [];
                let total = 0;
                for (const page of pages) {
                    total += page.ids.length;
                    let i = 0;
                    if (from !== null) while (i < page.ids.length && _compareIds(page.ids[i], from.id) <= 0) i++;
                    for (; i < page.ids.length; i++) records.push(_Pages._record(page, i));
                }
                if (pages.length < size) return resolve({ records, next: null });
                const { _id, ids } = pages[size - 1];
                resolve({ records, next: { id: ids[ids.length - 1], key: _id, density: total / size } });
            };
        };
        // The answer waits while pages() has its caller decode what came before, which makes that one after the other
        const search = () => {
            store.openKeyCursor(IDBKeyRange.upperBound(from.id), 'prev').onsuccess = event => {
                const cursor = event.target.result;
                read(cursor ? IDBKeyRange.lowerBound(cursor.key) : undefined);
            };
        };
        if (from === null) read(undefined);
        else if (from.key !== undefined) read(IDBKeyRange.lowerBound(from.key), from.key);
        else search(); // until now it was one record for each document
    }

    /** Resolves with the ids of what has been written since a time, or null if that is too much. */
    idsSince(store, time, count, resolve) {
        store.index('modified').getAll(IDBKeyRange.lowerBound(time), _Pages.BATCH).onsuccess = event => {
            const pages = event.target.result;
            const ids = pages.flatMap(page => page.ids.filter((_, i) => page.modified[i] >= time));
            resolve(pages.length === _Pages.BATCH || ids.length > count ? null : ids);
        };
    }

    /** Resolves with { id, modified, size, permanent } of every document. */
    survey(store, resolve) {
        const all = [];
        const next = range => {
            store.getAll(range, _Pages.BATCH).onsuccess = event => {
                const pages = event.target.result;
                for (const page of pages) {
                    page.ids.forEach((id, i) => all.push({
                        id, modified: page.modified[i], size: page.ends[i] - (i > 0 ? page.ends[i - 1] : 0),
                        permanent: !!(page.extra && page.extra[i] && page.extra[i]._permanent)
                    }));
                }
                if (pages.length === _Pages.BATCH) next(IDBKeyRange.lowerBound(pages[pages.length - 1]._id, true)); else resolve(all);
            };
        };
        next(undefined);
    }

    // ---- Writes ----

    /**
     * Carry out operations in their order.
     * @param {IDBObjectStore} store of a transaction that nobody else uses
     * @param {Array<{id: *, step: function(object|undefined): (object|symbol|null)}>} ops `step` gets
     *        the record that is there and returns the new one, _DELETE, or null to leave it alone
     * @param {function()} done when all requests have been made
     */
    write(store, ops, done) {
        const slots = []; // one for each id, in their order
        for (const op of ops.map(op => ({ id: op.id, op })).sort((a, b) => _compareIds(a.id, b.id))) {
            let slot = slots[slots.length - 1];
            if (slot === undefined || _compareIds(slot.id, op.id) !== 0) {
                slots.push(slot = { id: op.id, record: undefined, changed: false });
            }
            op.op.slot = slot;
        }
        this._find(store, slots, (page, slot) => {
            slot.page = page;
            const at = page === null ? -1 : _Pages._search(page.ids, slot.id);
            if (at >= 0) slot.record = _Pages._record(page, at);
        }, () => {
            for (const { slot, step } of ops) {
                const next = step(slot.record);
                if (next === null) continue;
                slot.changed = true;
                slot.record = next === _DELETE ? undefined : next;
            }
            // The same page can have been read twice
            const isSame = (a, b) => a === b || (a !== null && b !== null && _compareIds(a._id, b._id) === 0);
            for (let i = 0; i < slots.length;) {
                const { page } = slots[i];
                const changed = [];
                for (; i < slots.length && isSame(slots[i].page, page); i++) if (slots[i].changed) changed.push(slots[i]);
                if (changed.length > 0) this._rewrite(store, page, changed);
            }
            done();
        });
    }

    /** Carry over what has changed, in the order of the ids, into a page or, if that is null, a new one. */
    _rewrite(store, page, slots) {
        const key = page === null ? _Pages.LOWEST : page._id;
        const count = page === null ? 0 : page.ids.length;
        const records = [];
        let added = 0;
        let n = 0;
        for (let i = 0; i < count; i++) {
            let order = 1;
            while (n < slots.length && (order = _compareIds(slots[n].id, page.ids[i])) < 0) {
                if (slots[n].record !== undefined) records.push(slots[n].record);
                n++;
            }
            if (n === slots.length || order !== 0) records.push(_Pages._record(page, i));
            else if (slots[n].record !== undefined) records.push(slots[n].record);
            if (n < slots.length && order === 0) n++;
        }
        for (; n < slots.length; n++) {
            if (slots[n].record === undefined) continue;
            records.push(slots[n].record);
            added++;
        }

        if (records.length === 0) {
            if (page === null) return;
            store.delete(key);
            this._forget(key);
            return;
        }
        _Pages._split(records, added).forEach((part, i) => {
            const own = i === 0 ? key : part[0]._id;
            store.put(_Pages._page(own, part));
            this._learn(own);
        });
    }

    /** Move all documents from a store with a record for each. Both are of the same transaction. */
    static move(source, target, done) {
        let key = _Pages.LOWEST;
        let part = [];
        let weight = 0;
        const flush = () => {
            if (part.length > 0) target.put(_Pages._page(key, part));
            part = [];
            weight = 0;
        };
        const next = range => {
            source.getAll(range, DocumentStore.PAGE).onsuccess = event => {
                const records = event.target.result;
                for (const record of records) {
                    if (_isLegacyIndexRecord(record._id)) continue;
                    if (part.length > 0 && weight + _Pages._weigh(record) > _Pages.MAX_BYTES) {
                        flush();
                        key = record._id;
                    }
                    part.push(_Pages._tidy(record));
                    weight += _Pages._weigh(record);
                }
                if (records.length === DocumentStore.PAGE) return next(IDBKeyRange.lowerBound(records[records.length - 1]._id, true));
                flush();
                done();
            };
        };
        next(undefined);
    }

    /** Without the flags that are not set, which versions before 0.17 stored as well. */
    static _tidy(record) {
        const tidy = {};
        for (const name in record) {
            const value = record[name];
            if (value !== false && !(name === '_attachments' && (!value || value.length === 0))) tidy[name] = value;
        }
        return tidy;
    }
}

/**
 * The object store of one collection.
 *
 * A transaction costs far more than the requests in it, so they are shared: single reads issued in
 * the same tick go into one, and writes issued while another is being committed go into the next
 * one together. Write transactions never overlap; the effects of one (`done`) are applied before the
 * next begins, so what is in memory always matches a committed state.
 */
class DocumentStore {
    constructor(database, name) {
        this._database = database;
        this._name = name;
        this._gets = null;        // single reads of this tick
        this._queue = [];         // writes that wait for a transaction
        this._draining = false;
        this._pages = new _Pages();
        this.indexManager = null; // set by the collection
    }

    static get PAGE() { return 1000; }

    /**
     * The name of the object store, and what reads and writes pages if that is what is in there. It
     * depends on the connection: another tab can move the documents into pages, but only in an
     * upgrade, for which all others have to give up theirs.
     */
    _layout(db) {
        const name = _Pages.storeName(this._name);
        return db.objectStoreNames.contains(name) ? { name, pages: this._pages } : { name: this._name, pages: null };
    }

    isPacked(db) {
        return this._layout(db).pages !== null;
    }

    async _connected(task) {
        try {
            return await this._database._withConnection(task);
        } catch (e) {
            throw _asTransactionError(e);
        }
    }

    /**
     * Store records from elsewhere, unless `keep(record, current)` prefers what is there. The indexes
     * do not get to know.
     */
    bring(records, keep) {
        return this._connected(db => {
            const { name, pages } = this._layout(db);
            const tx = db.transaction(name, 'readwrite');
            this._bring(tx.objectStore(name), pages, records, keep);
            return _committed(tx);
        });
    }

    _bring(store, pages, records, keep) {
        const choose = (record, current) => (current !== undefined && keep(record, current) ? null : _Pages._tidy(record));
        records = records.filter(record => !_isLegacyIndexRecord(record._id));
        if (pages !== null) {
            pages.write(store, records.map(record => ({ id: record._id, step: current => choose(record, current) })), () => {});
            return;
        }
        for (const record of records) {
            store.get(record._id).onsuccess = event => {
                const next = choose(record, event.target.result);
                if (next !== null) store.put(next);
            };
        }
    }

    /**
     * Versions before 0.17 know nothing of pages. Take over what one of them has written since the
     * documents were moved into them.
     * @returns {Promise<boolean>} whether there was anything
     */
    async adopt() {
        let found = false;
        await this._connected(db => {
            const { name, pages } = this._layout(db);
            if (pages === null || !db.objectStoreNames.contains(this._name)) return undefined;
            const tx = db.transaction([this._name, name, '__meta'], 'readwrite');
            const source = tx.objectStore(this._name);
            source.getAll().onsuccess = event => {
                const records = event.target.result;
                found = records.length > 0;
                if (!found) return;
                source.clear();
                this._outdateMeta(tx.objectStore('__meta'));
                this._bring(tx.objectStore(name), pages, records, (record, current) => current._modified > record._modified);
            };
            return _committed(tx);
        });
        this._pages.reset();
        return found;
    }

    /** What is saved of the indexes and the counts does not hold any more. */
    _outdateMeta(meta) {
        const { name: dbName, _serializer: serializer, _base64: base64 } = this._database;
        meta.delete(IndexManager.savedKey(dbName, this._name));
        meta.delete(IDBKeyRange.bound(...IndexManager.blobRange(dbName, this._name)));
        // A length of 0 makes Collection._init() count, also if this tab does not live to save the result
        const key = `collmeta_${dbName}_${this._name}`;
        meta.get(key).onsuccess = event => {
            try {
                const bytes = _metaBytes(event.target.result, base64);
                if (bytes) meta.put({ _id: key, bytes: serializer.serialize({ ...serializer.deserialize(bytes), length: 0 }) });
            } catch (_) {
                meta.delete(key); // unreadable
            }
        };
    }

    // ---- Reads ----

    /**
     * Run `start(store, resolve, pages)` in a read transaction. Resolves as soon as it has its result.
     * `pages` is null if there is a record for each document.
     */
    _read(start) {
        return this._connected(db => new Promise((resolve, reject) => {
            const { name, pages } = this._layout(db);
            const tx = db.transaction(name, 'readonly');
            tx.onabort = () => reject(tx.error || new DOMException('Transaction aborted', 'AbortError'));
            start(tx.objectStore(name), resolve, pages);
        }));
    }

    /** @returns {Promise<object|undefined>} the record */
    get(key) {
        return new Promise((resolve, reject) => {
            if (this._gets === null) {
                this._gets = [];
                Promise.resolve().then(() => {
                    const gets = this._gets;
                    this._gets = null;
                    this.getMany(gets.map(g => g.key)).then(
                        records => gets.forEach((g, i) => g.resolve(records[i])),
                        // One of them may be to blame, such as an invalid key
                        e => (gets.length === 1 ? reject(e) : gets.forEach(g => this.getMany([g.key]).then(r => g.resolve(r[0]), g.reject)))
                    );
                });
            }
            this._gets.push({ key, resolve, reject });
        });
    }

    /** @returns {Promise<Array<object|undefined>>} the records, in the order of the keys */
    getMany(keys) {
        if (keys.length === 0) return Promise.resolve([]);
        return this._read((store, resolve, pages) => {
            if (pages !== null) return pages.getMany(store, keys, resolve);
            const records = [];
            const next = event => { // requests of a transaction are answered in order
                if (records.push(event.target.result) === keys.length) resolve(records);
            };
            for (const key of keys) store.get(key).onsuccess = next;
        });
    }

    /**
     * Ids of what has been written since a time.
     * @returns {Promise<Array|null>} null if they are more than `count`
     */
    idsSince(time, count) {
        return this._read((store, resolve, pages) => {
            if (pages !== null) return pages.idsSince(store, time, count, resolve);
            store.index('modified').getAllKeys(IDBKeyRange.lowerBound(time), count + 1).onsuccess = event => {
                resolve(event.target.result.length > count ? null : event.target.result);
            };
        });
    }

    /** @returns {Promise<{length: number, sizeKB: number}|null>} what is in the pages, if there are any */
    measure() {
        return this._read((store, resolve, pages) => {
            if (pages === null) return resolve(null);
            pages.survey(store, all => resolve({
                length: all.length, sizeKB: all.reduce((sum, { size }) => sum + size, 0) / 1024
            }));
        });
    }

    /**
     * Ids of the non-permanent documents that were not modified for the longest time.
     * @param {number} bytes how much they should take up together
     * @returns {Promise<Array>} 500 at most, unless they are in pages
     */
    oldest(bytes) {
        return this._read((store, resolve, pages) => {
            const ids = [];
            const enough = (id, size) => {
                ids.push(id);
                bytes -= size;
                return bytes <= 0 || (pages === null && ids.length >= 500); // all pages have been read by then
            };
            if (pages !== null) {
                return pages.survey(store, all => {
                    for (const { id, size } of all.filter(doc => !doc.permanent).sort((a, b) => a.modified - b.modified)) {
                        if (enough(id, size)) break;
                    }
                    resolve(ids);
                });
            }
            store.index('modified').openCursor().onsuccess = event => {
                const cursor = event.target.result;
                if (!cursor) return resolve(ids);
                const { _id, _permanent, packedData } = cursor.value;
                if (!_permanent && !_isLegacyIndexRecord(_id) && enough(_id, packedData ? packedData.byteLength : 0)) return resolve(ids);
                cursor.continue();
            };
        });
    }

    /**
     * About `count` records in the order of their ids.
     * @param {object|null} from null: from the start; or `next` of an earlier result
     * @param {function({records: Array<object>, next: object|null})} resolve next: null at the end
     */
    static _next(store, pages, from, count, resolve) {
        if (pages !== null) return pages.next(store, from, count, resolve);
        const range = from === null ? undefined : IDBKeyRange.lowerBound(from.id, true);
        store.getAll(range, count).onsuccess = event => {
            const records = event.target.result;
            resolve({ records, next: records.length < count ? null : { id: records[count - 1]._id } });
        };
    }

    /**
     * All records in key order, a page at a time. The next page is being read while the caller works
     * on one, except for the first few if `first` announces that not all may be needed.
     */
    async *pages(first = DocumentStore.PAGE) {
        const read = (from, count) => this._read((store, resolve, pages) => DocumentStore._next(store, pages, from, count, resolve));
        let count = Math.min(first, DocumentStore.PAGE);
        let page = read(null, count);
        for (;;) {
            const { records, next } = await page;
            const ahead = next !== null && count === DocumentStore.PAGE;
            if (ahead) {
                page = read(next, count);
                page.catch(() => {}); // reported above, unless the caller has had enough
            }
            if (records.length > 0) yield records;
            if (next === null) return;
            if (!ahead) {
                count = Math.min(count * 4, DocumentStore.PAGE);
                page = read(next, count);
            }
        }
    }

    /**
     * All records in key order as they are at one moment, a page at a time. They are read as fast as
     * possible and wait in memory for the caller, who wants them all. If they have to be read again,
     * they may be others by then: null means that those so far are void.
     */
    async *snapshot(count = Infinity) {
        const ready = [];
        let n = 0, again = false, failed = null, complete = false;
        let news, more = new Promise(resolve => { news = resolve; });
        const tell = () => { news(); more = new Promise(resolve => { news = resolve; }); };

        this._read((store, resolve, pages) => {
            ready.length = 0; // of an attempt that failed
            if (n > 0) again = true;
            n = 0;
            let left = count;
            const read = from => DocumentStore._next(store, pages, from, Math.min(left, DocumentStore.PAGE), ({ records, next }) => {
                if (records.length > left) records.length = left;
                left -= records.length;
                if (next !== null && left > 0) read(next); else resolve();
                ready.push(records);
                tell();
            });
            read(null);
        }).then(() => { complete = true; tell(); }, e => { failed = e; tell(); });

        for (;;) {
            if (failed) throw failed;
            if (again) {
                again = false;
                yield null;
            } else if (n < ready.length) {
                const records = ready[n];
                ready[n++] = null;
                yield records;
            } else if (complete) {
                return;
            } else {
                await more;
            }
        }
    }

    // ---- Writes ----

    /**
     * Write in one transaction, possibly together with other writes. Operations:
     *   { kind: 'put', record }     store, replacing what is there
     *   { kind: 'add', record }     store unless the id exists
     *   { kind: 'edit', key, edit } edit(record or undefined) returns the new record, _DELETE, or null
     *                               to leave it alone. Synchronous; called again if the transaction is.
     *   { kind: 'clear' }           delete everything
     * `plan` on an operation is what it changes in the indexes, see IndexManager.plan(). If that is
     * no longer complete when a put or an add has its turn, it is left out and gets `outdated` set. An
     * operation that fails by itself gets `error` set and does not affect the others.
     * @param {Array<object>} ops
     * @param {function()} done called synchronously when the transaction has committed
     * @returns {Promise<void>} rejects if nothing was written
     */
    write(ops, done) {
        return ops.length === 0 ? Promise.resolve() : this._enqueue({ ops, done });
    }

    /**
     * Run `task(db)` when every write that was issued before has been carried out and applied, and no
     * other is under way. Writes go on as soon as it returns, so its transaction must exist by then.
     */
    between(task) {
        return this._enqueue({ ops: null, task });
    }

    /** Resolves when every write that was issued before has been carried out and applied. */
    settled() {
        return this._enqueue({ ops: null, task: null });
    }

    _enqueue(unit) {
        return new Promise((resolve, reject) => {
            unit.resolve = resolve;
            unit.reject = reject;
            this._queue.push(unit);
            if (!this._draining) {
                this._draining = true;
                Promise.resolve().then(() => this._drain());
            }
        });
    }

    async _drain() {
        while (this._queue.length > 0) {
            let n = 1;
            if (DocumentStore._groupable(this._queue[0])) {
                let size = this._queue[0].ops.length;
                while (n < this._queue.length && DocumentStore._groupable(this._queue[n]) &&
                    (size += this._queue[n].ops.length) <= DocumentStore.PAGE) n++;
            }
            const units = this._queue.splice(0, n);
            try {
                await this._perform(units);
            } catch (e) {
                // One of them may be to blame
                for (const unit of units) {
                    if (n === 1 || (e instanceof LacertaDBError && e.code !== 'TRANSACTION_FAILED')) unit.reject(e);
                    else await this._perform([unit]).catch(unit.reject);
                }
            }
        }
        this._draining = false;
    }

    /** An edit issues its write after a read, so nothing that empties the store may follow it directly. */
    static _groupable(unit) {
        return unit.ops !== null && unit.ops[0].kind !== 'clear';
    }

    async _perform(units) {
        const [{ ops, task }] = units;
        if (ops !== null) await this._connected(db => this._transact(db, units));
        else if (task !== null) await this._connected(db => { units[0].resolve(task(db)); });
        for (const unit of units) unit.resolve();
    }

    _transact(db, units) {
        const { indexManager } = this;
        const { name, pages } = this._layout(db);
        const names = ['__meta', name];
        // What an older version has written since goes as well, see adopt()
        if (units[0].ops[0].kind === 'clear' && name !== this._name && db.objectStoreNames.contains(this._name)) names.push(this._name);
        const tx = db.transaction(names, 'readwrite');
        const store = tx.objectStore(name);
        const mark = indexManager.marker(tx);

        if (pages !== null) this._writePages(tx, store, mark, units);
        else this._writeRecords(tx, store, mark, units);

        return _committed(tx).then(() => {
            for (const { done } of units) {
                try {
                    if (done) done();
                } catch (e) {
                    console.error('[LacertaDB] A committed write could not be applied in memory:', e);
                }
            }
        }, e => {
            indexManager.markLost();
            this._pages.reset();
            throw e;
        });
    }

    _writePages(tx, store, mark, units) {
        const { indexManager } = this;
        const ops = [];
        // Whatever cannot be stored has to fail here, and not with the page
        const check = ({ _attachments: files }) => {
            if (files && files.length > 0 && typeof structuredClone === 'function') structuredClone(files);
        };
        const steps = {
            edit: (op, record) => {
                const next = op.edit(record);
                if (next === null) return null;
                if (next !== _DELETE) check(next);
                mark(op.plan);
                return next;
            },
            put: (op, record, adds = false) => {
                op.outdated = !indexManager.covers(op.plan);
                if (op.outdated) return null;
                if (adds && record !== undefined) throw new DOMException('Key already exists in the object store.', 'ConstraintError');
                check(op.record);
                mark(op.plan);
                return op.record;
            },
            add: (op, record) => steps.put(op, record, true)
        };
        for (const op of units.flatMap(unit => unit.ops)) {
            op.error = null;
            if (op.kind === 'clear') { // which is on its own
                mark(null);
                for (const name of tx.objectStoreNames) if (name !== '__meta') tx.objectStore(name).clear();
                this._pages.reset();
                continue;
            }
            const id = op.kind === 'edit' ? op.key : op.record._id;
            const step = record => {
                try {
                    return steps[op.kind](op, record);
                } catch (e) {
                    op.error = e;
                    return null;
                }
            };
            if (_isKey(id)) ops.push({ id, step }); else op.error = new DOMException('The id is not a valid key.', 'DataError');
        }
        const commit = () => { if (tx.commit) tx.commit(); };
        if (ops.length > 0) this._pages.write(store, ops, commit); else commit();
    }

    _writeRecords(tx, store, mark, units) {
        const { indexManager } = this;

        // Committing explicitly saves a round trip. Not with an add in it, which may still fail.
        let open = 1;
        const settle = () => { if (--open === 0 && tx.commit) tx.commit(); };

        for (const { ops } of units) {
            for (const op of ops) {
                op.error = null;
                try {
                    if (op.kind === 'edit') {
                        store.get(op.key).onsuccess = event => {
                            try {
                                const next = op.edit(event.target.result);
                                if (next !== null) {
                                    mark(op.plan);
                                    if (next === _DELETE) store.delete(op.key); else store.put(next);
                                }
                            } catch (e) {
                                op.error = e;
                            }
                            settle();
                        };
                        open++;
                    } else if (op.kind === 'clear') {
                        mark(null);
                        store.clear();
                    } else {
                        op.outdated = !indexManager.covers(op.plan);
                        if (op.outdated) continue;
                        mark(op.plan);
                        if (op.kind === 'put') {
                            store.put(op.record);
                        } else {
                            const request = store.add(op.record);
                            request.onerror = event => {
                                op.error = request.error;
                                event.preventDefault(); // keeps the transaction alive
                                event.stopPropagation();
                            };
                            open = Infinity;
                        }
                    }
                } catch (e) {
                    op.error = e;
                }
            }
        }
        settle();
    }
}

// ========================
// ULID Generator (Lexicographically Sortable IDs)
// ========================

const _ULID_ENCODING = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'; // Crockford's Base32
let _ulid_lastTime = 0;
let _ulid_lastRandom = new Uint8Array(10);

function _generateULID() {
    let now = Date.now();

    // Timestamp component: 10 chars of Crockford Base32 (48 bits = ~8900 years from epoch)
    let ts = '';
    let t = now;
    for (let i = 9; i >= 0; i--) {
        ts = _ULID_ENCODING[t & 31] + ts;
        t = Math.floor(t / 32);
    }

    // Randomness component: 16 chars (80 bits)
    // If same millisecond, increment the random component for monotonicity
    if (now === _ulid_lastTime) {
        // Increment the random bytes (big-endian)
        let carry = 1;
        for (let i = 9; i >= 0 && carry; i--) {
            const sum = _ulid_lastRandom[i] + carry;
            _ulid_lastRandom[i] = sum & 0xFF;
            carry = sum >>> 8;
        }
    } else {
        crypto.getRandomValues(_ulid_lastRandom);
        _ulid_lastTime = now;
    }

    let rand = '';
    // Encode 10 random bytes as 16 Base32 chars
    const r = _ulid_lastRandom;
    rand += _ULID_ENCODING[(r[0] & 248) >>> 3];
    rand += _ULID_ENCODING[((r[0] & 7) << 2) | ((r[1] & 192) >>> 6)];
    rand += _ULID_ENCODING[(r[1] & 62) >>> 1];
    rand += _ULID_ENCODING[((r[1] & 1) << 4) | ((r[2] & 240) >>> 4)];
    rand += _ULID_ENCODING[((r[2] & 15) << 1) | ((r[3] & 128) >>> 7)];
    rand += _ULID_ENCODING[(r[3] & 124) >>> 2];
    rand += _ULID_ENCODING[((r[3] & 3) << 3) | ((r[4] & 224) >>> 5)];
    rand += _ULID_ENCODING[r[4] & 31];
    rand += _ULID_ENCODING[(r[5] & 248) >>> 3];
    rand += _ULID_ENCODING[((r[5] & 7) << 2) | ((r[6] & 192) >>> 6)];
    rand += _ULID_ENCODING[(r[6] & 62) >>> 1];
    rand += _ULID_ENCODING[((r[6] & 1) << 4) | ((r[7] & 240) >>> 4)];
    rand += _ULID_ENCODING[((r[7] & 15) << 1) | ((r[8] & 128) >>> 7)];
    rand += _ULID_ENCODING[(r[8] & 124) >>> 2];
    rand += _ULID_ENCODING[((r[8] & 3) << 3) | ((r[9] & 224) >>> 5)];
    rand += _ULID_ENCODING[r[9] & 31];

    return ts + rand;
}

// ========================
// Document Class
// ========================

class Document {
    constructor(data = {}, options = {}, serializer) {
        this._id = data._id || this._generateId();
        this._created = data._created || Date.now();
        this._modified = data._modified || Date.now();
        this._permanent = data._permanent || options.permanent || false;
        this._encrypted = data._encrypted || options.encrypted || false;
        this._compressed = data._compressed || options.compressed || false;
        this._attachments = data._attachments || [];
        this._data = null;
        this._packedData = data.packedData || null;
        this._compression = _sharedCompression;
        this._serializer = serializer;

        if (data.data) {
            this.data = data.data;
        }
    }

    get data() {
        return this._data || {};
    }

    set data(value) {
        this._data = value;
    }

    _generateId() {
        return _generateULID();
    }

    async pack(encryptionUtil = null) {
        try {
            let packed = this._serializer.serialize(this.data);
            if (this._compressed) {
                packed = await this._compression.compress(packed);
            }
            if (encryptionUtil) {
                packed = await encryptionUtil.encrypt(packed);
                this._encrypted = true;
            }
            this._packedData = packed;
            return packed;
        } catch (error) {
            throw new LacertaDBError('Failed to pack document', 'PACK_FAILED', error);
        }
    }

    async unpack(encryptionUtil = null) {
        try {
            let unpacked = this._packedData;
            if (this._encrypted && encryptionUtil) {
                unpacked = await encryptionUtil.decrypt(unpacked);
            }
            if (this._compressed) {
                unpacked = await this._compression.decompress(unpacked);
            }

            if (!unpacked || unpacked.length === 0) {
                throw new Error('Empty unpacked data');
            }

            this.data = this._serializer.deserialize(unpacked);

            if (typeof this.data !== 'object' || this.data === null) {
                throw new Error('Invalid deserialized data');
            }

            return this.data;
        } catch (error) {
            // Do NOT swallow this. Returning {} here turns an undecryptable or
            // corrupt document into a silently empty one, and callers that merge
            // ({...existingDoc.data, ...updates}) then destroy every field.
            throw new LacertaDBError(
                `Failed to unpack document '${this._id}'`, 'UNPACK_FAILED', error
            );
        }
    }

    packSync() {
        let packed = this._serializer.serialize(this.data);
        if (this._compressed) {
            packed = this._compression.compressSync(packed);
        }
        this._packedData = packed;
        return packed;
    }

    unpackSync() {
        if (this._encrypted) {
            throw new LacertaDBError('Synchronous decryption not supported', 'SYNC_DECRYPT_NOT_SUPPORTED');
        }
        let unpacked = this._packedData;
        if (this._compressed) {
            unpacked = this._compression.decompressSync(unpacked);
        }
        this.data = this._serializer.deserialize(unpacked);
        return this.data;
    }

    objectOutput(includeAttachments = false) {
        const output = {
            _id: this._id,
            _created: this._created,
            _modified: this._modified,
            _permanent: this._permanent,
            ...this.data
        };
        if (includeAttachments && this._attachments.length > 0) {
            output._attachments = this._attachments;
        }
        return output;
    }

    /** The record to be stored: flags only when they are set. */
    databaseOutput() {
        return Collection._record({
            id: this._id,
            created: this._created,
            modified: this._modified,
            permanent: this._permanent,
            compressed: this._compressed,
            attachments: this._attachments
        }, this._encrypted, this._packedData);
    }
}

// ========================
// Metadata Classes
// ========================

/**
 * Shared persistence for the small metadata records kept in the __meta store
 * (with a localStorage fallback when no IDB connection is available).
 *
 * Contract: the dirty flag is cleared only once IDB reports the write
 * complete; a failed write keeps the record dirty and schedules a retry.
 * flush() forces the pending write and rejects if it cannot land.
 */
class _PersistedMeta {
    constructor(serializer, base64, idb, metaKey, lsKey) {
        this._serializer = serializer;
        this._base64 = base64;
        this._idb = idb; // see _withIDB()
        this._metaKey = metaKey;
        this._lsKey = lsKey;
        this._dirty = false;
        this._cancelSave = null;
        this._persisting = null;
        this._lastError = null;
        this._retryDelay = 1000;
        this._legacyLsKey = null; // set when hydrated from localStorage: removed after the first IDB write
        this._destroyed = false;
    }

    /** @param {IDBDatabase|function} idb see _withIDB() */
    setIDB(idb) {
        this._idb = idb;
    }

    /** Write the serialized form. */
    _store(db, bytes) {
        return Database._writeMeta(db, this._metaKey, { bytes });
    }

    /** @abstract Plain object to serialize */
    _toStorable() { return {}; }

    _cancelTimer() {
        if (this._cancelSave) {
            this._cancelSave();
            this._cancelSave = null;
        }
    }

    _scheduleSave(delay) {
        this._dirty = true;
        if (this._cancelSave || this._destroyed) return;
        this._cancelSave = _idle(() => {
            this._cancelSave = null;
            this._persistToStorage();
        }, delay === undefined ? 300 : delay);
    }

    /**
     * Persist now. Returns the write promise (never rejects; failures are
     * recorded and retried).
     * @returns {Promise<void>}
     */
    _persistToStorage() {
        if (this._persisting) return this._persisting;
        if (!this._dirty || !this._serializer || !this._base64 || !this._metaKey || this._destroyed) return Promise.resolve();

        let bytes;
        try {
            bytes = this._serializer.serialize(this._toStorable());
        } catch (e) {
            this._lastError = e;
            console.error(`${this.constructor.name} serialization failed:`, e);
            return Promise.resolve();
        }

        this._dirty = false;
        const legacyKey = this._legacyLsKey;

        this._persisting = (async () => {
            if (this._idb) {
                await _withIDB(this._idb, db => this._store(db, bytes));
                if (legacyKey) {
                    _lsRemove(legacyKey);
                    if (this._legacyLsKey === legacyKey) this._legacyLsKey = null;
                }
            } else if (this._lsKey) {
                // Fallback: localStorage (only if IDB not available)
                if (!_lsSet(this._lsKey, this._base64.encode(bytes))) {
                    throw new LacertaDBError('localStorage write failed', 'META_WRITE_FAILED');
                }
            }
            this._lastError = null;
        })().then(() => {
            this._persisting = null;
            if (this._dirty) this._scheduleSave();
        }, e => {
            this._persisting = null;
            this._lastError = e;
            this._dirty = true;
            if (this._destroyed || e.code === 'DATABASE_CLOSED') return;
            if (_causeOf(e).name === 'QuotaExceededError') {
                console.error(`CRITICAL: ${this.constructor.name} save failed — quota exceeded`);
                _emit('lacertadb:quotaexceeded', { source: this.constructor.name, key: this._metaKey });
            } else {
                console.warn(`${this.constructor.name} save failed; will retry:`, e);
            }
            this._scheduleSave(this._retryDelay);
        });
        return this._persisting;
    }

    /**
     * Force pending changes to storage.
     * @returns {Promise<void>} rejects if the data could not be written
     */
    async flush() {
        this._cancelTimer();
        if (this._persisting) await this._persisting; // may have begun before the last change
        for (let attempt = 0; attempt < 3; attempt++) {
            if (!this._dirty) return;
            await this._persistToStorage();
            if (!this._lastError) return;
            if (_isHopeless(this._lastError)) throw this._lastError;
        }
        throw new LacertaDBError(`${this.constructor.name} flush failed`, 'META_FLUSH_FAILED', this._lastError);
    }

    /** Force immediate save (for critical operations like clearAll) */
    save() {
        this._dirty = true;
        this._cancelTimer();
        return this._persistToStorage();
    }

    /** Stop saving. Does not flush — callers flush() first. */
    destroy() {
        this._destroyed = true;
        this._cancelTimer();
    }

    /** Decode a pre-read __meta record or the legacy localStorage copy. */
    static _hydrate(record, lsKey, serializer, base64) {
        const bytes = _metaBytes(record, base64);
        if (bytes) {
            return { data: serializer.deserialize(bytes), legacyLsKey: null };
        }
        const lsStored = lsKey ? _lsGet(lsKey) : null;
        if (lsStored) {
            return { data: serializer.deserialize(base64.decode(lsStored)), legacyLsKey: lsKey };
        }
        return { data: null, legacyLsKey: null };
    }
}

class CollectionMetadata extends _PersistedMeta {
    constructor(name, data = {}, serializer, base64, dbName, idb = null) {
        super(
            serializer, base64, idb,
            dbName ? `collmeta_${dbName}_${name}` : null,
            dbName ? `lacertadb_${dbName}_${name}_collmeta` : null
        );
        this.name = name;
        this._dbName = dbName;

        // Aggregate stats only. Per-document tracking used to live here as a
        // Map of every document id; it made collection init O(N) and drifted
        // from the store. Ordering by age now uses the IDB 'modified' index.
        this.sizeKB = data.sizeKB || 0;
        this.length = data.length || 0;
        this.createdAt = data.createdAt || Date.now();
        this.modifiedAt = data.modifiedAt || Date.now();
    }

    _toStorable() {
        return {
            sizeKB: this.sizeKB,
            length: this.length,
            createdAt: this.createdAt,
            modifiedAt: this.modifiedAt
        };
    }

    // ---- Mutations (in-memory, schedule async save) ----

    addDocument(docId, sizeKB) {
        this.sizeKB += sizeKB;
        this.length++;
        this.modifiedAt = Date.now();
        this._scheduleSave();
    }

    updateDocument(docId, oldSizeKB, newSizeKB) {
        this.sizeKB = Math.max(0, this.sizeKB - oldSizeKB + newSizeKB);
        this.modifiedAt = Date.now();
        this._scheduleSave();
    }

    removeDocument(docId, sizeKB) {
        this.sizeKB = Math.max(0, this.sizeKB - sizeKB);
        this.length = Math.max(0, this.length - 1);
        this.modifiedAt = Date.now();
        this._scheduleSave();
    }

    reset() {
        this.correct(0, 0);
    }

    correct(length, sizeKB) {
        this.sizeKB = sizeKB;
        this.length = length;
        this.modifiedAt = Date.now();
        this._scheduleSave();
    }

    /** @deprecated use reset() */
    clear() {
        this.reset();
    }

    // ---- Aggregate snapshot (for DatabaseMetadata) ----

    getAggregateSnapshot() {
        return {
            sizeKB: this.sizeKB,
            length: this.length,
            createdAt: this.createdAt,
            modifiedAt: this.modifiedAt
        };
    }

    // ---- Loading ----

    /**
     * Build from a __meta record already read by Collection.init() (null when
     * absent), falling back to the legacy localStorage copy.
     */
    static fromRecord(collName, record, serializer, base64, dbName, idb) {
        const lsKey = `lacertadb_${dbName}_${collName}_collmeta`;
        let hydrated = { data: null, legacyLsKey: null };
        try {
            hydrated = _PersistedMeta._hydrate(record, lsKey, serializer, base64);
        } catch (e) {
            console.warn('CollectionMetadata is unreadable, resetting aggregates:', e);
        }
        const meta = new CollectionMetadata(collName, hydrated.data || {}, serializer, base64, dbName, idb);
        if (hydrated.legacyLsKey) {
            meta._legacyLsKey = hydrated.legacyLsKey;
            meta._scheduleSave(); // migrate to IDB; localStorage key removed after the write lands
        }
        return meta;
    }

    /** Load from IDB with localStorage migration fallback (reads the record itself) */
    static async loadAsync(dbName, collName, serializer, base64, idb) {
        const record = idb ? await Database._readMeta(idb, `collmeta_${dbName}_${collName}`) : null;
        return CollectionMetadata.fromRecord(collName, record, serializer, base64, dbName, idb);
    }
}

class DatabaseMetadata extends _PersistedMeta {
    constructor(name, data = {}, serializer, base64, idb = null) {
        super(serializer, base64, idb, `dbmeta_${name}`, `lacertadb_${name}_metadata`);
        this.name = name;
        if (!data || typeof data !== 'object') data = {};
        this.collections = data.collections || {};
        this.totalSizeKB = data.totalSizeKB || 0;
        this.totalLength = data.totalLength || 0;
        this.modifiedAt = data.modifiedAt || Date.now();
        this._changed = new Map(); // since the last save: name → entry, or null if it was removed
    }

    /** Other tabs keep entries of their own in this record, so only those are written that this tab has changed. */
    async _store(db, bytes) {
        const changed = new Map(this._changed);
        const tx = db.transaction('__meta', 'readwrite');
        const store = tx.objectStore('__meta');
        store.get(this._metaKey).onsuccess = event => {
            const stored = _metaBytes(event.target.result, this._base64);
            if (stored) {
                const merged = new DatabaseMetadata(this.name, this._serializer.deserialize(stored), this._serializer, this._base64);
                for (const [name, entry] of changed) {
                    if (entry === null) delete merged.collections[name]; else merged.collections[name] = entry;
                }
                merged._recalculate();
                bytes = this._serializer.serialize(merged._toStorable());
            }
            store.put({ _id: this._metaKey, bytes });
        };
        await _committed(tx);
        for (const [name, entry] of changed) if (this._changed.get(name) === entry) this._changed.delete(name);
    }

    _toStorable() {
        return {
            collections: this.collections,
            totalSizeKB: this.totalSizeKB,
            totalLength: this.totalLength,
            modifiedAt: this.modifiedAt
        };
    }

    static fromRecord(dbName, record, serializer, base64, idb) {
        let hydrated = { data: null, legacyLsKey: null };
        try {
            hydrated = _PersistedMeta._hydrate(record, `lacertadb_${dbName}_metadata`, serializer, base64);
        } catch (e) {
            // Metadata is the collection catalogue: refuse to start from a blank
            // one when a record exists but can't be read, or the next save would
            // overwrite it.
            throw new LacertaDBError('Database metadata is unreadable', 'METADATA_CORRUPT', e);
        }
        const data = hydrated.data && typeof hydrated.data === 'object' ? hydrated.data : {};
        const meta = new DatabaseMetadata(dbName, data, serializer, base64, idb);
        if (hydrated.legacyLsKey) {
            meta._legacyLsKey = hydrated.legacyLsKey;
            meta._scheduleSave();
        }
        return meta;
    }

    /** Async load: IDB first, localStorage migration fallback */
    static async loadAsync(dbName, serializer, base64, idb) {
        const record = idb ? await Database._readMeta(idb, `dbmeta_${dbName}`) : null;
        return DatabaseMetadata.fromRecord(dbName, record, serializer, base64, idb);
    }

    /**
     * List collections that are missing from this record although they have documents: before 0.17,
     * each tab wrote only those it knew.
     * @param {Array<object>} records of CollectionMetadata
     */
    adopt(records) {
        for (const record of records) {
            const name = record._id.slice(`collmeta_${this.name}_`.length);
            if (Object.prototype.hasOwnProperty.call(this.collections, name)) continue;
            const metadata = CollectionMetadata.fromRecord(name, record, this._serializer, this._base64, this.name, this._idb);
            if (metadata.length > 0) this.setCollection(metadata);
        }
    }

    setCollection(collectionMetadata) {
        const entry = this.collections[collectionMetadata.name] = collectionMetadata.getAggregateSnapshot();
        this._changed.set(collectionMetadata.name, entry);
        this._recalculate();
        this._scheduleSave();
    }

    removeCollection(collectionName) {
        delete this.collections[collectionName];
        this._changed.set(collectionName, null);
        this._recalculate();
        this._scheduleSave();
    }

    _recalculate() {
        this.totalSizeKB = 0;
        this.totalLength = 0;
        for (const collName in this.collections) {
            const coll = this.collections[collName];
            this.totalSizeKB += coll.sizeKB;
            this.totalLength += coll.length;
        }
        this.modifiedAt = Date.now();
    }
}

class Settings extends _PersistedMeta {
    constructor(dbName, data = {}, serializer, base64, idb = null) {
        super(serializer, base64, idb, `settings_${dbName}`, `lacertadb_${dbName}_settings`);
        this.dbName = dbName;
        this.sizeLimitKB = data.sizeLimitKB != null ? data.sizeLimitKB : Infinity;
        const defaultBuffer = this.sizeLimitKB === Infinity ? Infinity : this.sizeLimitKB * 0.8;
        this.bufferLimitKB = data.bufferLimitKB != null ? data.bufferLimitKB : defaultBuffer;
        this.freeSpaceEvery = this.sizeLimitKB === Infinity ? 0 : (data.freeSpaceEvery || 10000);
    }

    _toStorable() {
        return {
            sizeLimitKB: this.sizeLimitKB,
            bufferLimitKB: this.bufferLimitKB,
            freeSpaceEvery: this.freeSpaceEvery
        };
    }

    static fromRecord(dbName, record, serializer, base64, idb) {
        let hydrated = { data: null, legacyLsKey: null };
        try {
            hydrated = _PersistedMeta._hydrate(record, `lacertadb_${dbName}_settings`, serializer, base64);
        } catch (e) {
            console.warn('Settings are unreadable, using defaults:', e);
        }
        const settings = new Settings(dbName, hydrated.data || {}, serializer, base64, idb);
        if (hydrated.legacyLsKey) {
            settings._legacyLsKey = hydrated.legacyLsKey;
            settings._scheduleSave();
        }
        return settings;
    }

    /** Async load: IDB first, localStorage migration fallback */
    static async loadAsync(dbName, serializer, base64, idb) {
        const record = idb ? await Database._readMeta(idb, `settings_${dbName}`) : null;
        return Settings.fromRecord(dbName, record, serializer, base64, idb);
    }

    /**
     * @returns {Promise<void>}
     */
    updateSettings(newSettings) {
        const allowed = ['sizeLimitKB', 'bufferLimitKB', 'freeSpaceEvery'];
        for (const key of allowed) {
            if (newSettings[key] !== undefined) this[key] = newSettings[key];
        }
        if (newSettings.sizeLimitKB !== undefined && newSettings.bufferLimitKB === undefined) {
            this.bufferLimitKB = this.sizeLimitKB === Infinity ? Infinity : this.sizeLimitKB * 0.8;
        }
        if (this.sizeLimitKB === Infinity) {
            this.freeSpaceEvery = 0;
        }
        return this.save();
    }
}

// ========================
// Query Engine
// ========================

class QueryEngine {
    constructor() {
        // Path cache: avoids repeated path.split('.') allocations during scans
        this._pathCache = new Map();

        // Pre-compiled Set cache for $in/$nin (primitive lists only).
        // Avoids rebuilding on every per-document call during a query scan.
        this._setCache = new WeakMap();

        // Compiled RegExp cache for $regex string patterns
        this._regexCache = new Map();

        // Query-token cache for $search
        this._searchTokens = new Map();

        // Compiled predicate per filter object (filters are reused across a scan)
        this._compiled = new WeakMap();
    }

    /**
     * Compile a filter into a predicate `doc => boolean`. All dispatch on
     * operator names, path parsing, type inspection of the arguments, Set and
     * RegExp construction happens here, once; the returned closures only do
     * the comparison. Semantics are exactly those of evaluate().
     * @param {object} query
     * @returns {function(object): boolean}
     */
    compile(query) {
        if (query === null || typeof query !== 'object') return _TRUE;
        const parts = [];
        for (const key in query) {
            const cond = query[key];
            if (key.charCodeAt(0) === 36) {
                parts.push(this._compileLogical(key, cond));
            } else {
                const get = this._compileGetter(key);
                const test = this._compileCondition(cond);
                parts.push(doc => test(get(doc)));
            }
        }
        return QueryEngine._all(parts);
    }

    static _all(parts) {
        switch (parts.length) {
            case 0: return _TRUE;
            case 1: return parts[0];
            case 2: { const [a, b] = parts; return doc => a(doc) && b(doc); }
            case 3: { const [a, b, c] = parts; return doc => a(doc) && b(doc) && c(doc); }
            default: return doc => { for (let i = 0; i < parts.length; i++) if (!parts[i](doc)) return false; return true; };
        }
    }

    _compileLogical(op, cond) {
        const subs = Array.isArray(cond) ? cond.map(c => this.compile(c)) : null;
        switch (op) {
            case '$and': return subs ? QueryEngine._all(subs) : _FALSE;
            case '$or': return subs ? (doc => { for (let i = 0; i < subs.length; i++) if (subs[i](doc)) return true; return false; }) : _FALSE;
            case '$nor': return subs ? (doc => { for (let i = 0; i < subs.length; i++) if (subs[i](doc)) return false; return true; }) : _FALSE;
            case '$not': { const inner = this.compile(cond); return doc => !inner(doc); }
            default: return _FALSE;
        }
    }

    _compileGetter(path) {
        const parts = this._getParsedPath(path);
        if (parts === null) return doc => (doc == null ? undefined : doc[path]);
        if (parts.length === 2) {
            const [a, b] = parts;
            return doc => { const x = doc == null ? undefined : doc[a]; return x == null ? undefined : x[b]; };
        }
        return doc => {
            let current = doc;
            for (let i = 0; i < parts.length; i++) {
                if (current === null || current === undefined) return undefined;
                current = current[parts[i]];
            }
            return current;
        };
    }

    /** Predicate on a field value for a condition (operator object, RegExp, or literal). */
    _compileCondition(cond) {
        if (cond instanceof RegExp) {
            const re = (cond.global || cond.sticky) ? new RegExp(cond.source, cond.flags.replace(/[gy]/g, '')) : cond;
            return v => this._anyString(v, s => re.test(s));
        }
        if (_isPlainObject(cond)) {
            const keys = Object.keys(cond);
            if (keys.length > 0 && keys[0].charCodeAt(0) === 36) {
                const tests = [];
                for (let i = 0; i < keys.length; i++) {
                    if (keys[i].charCodeAt(0) !== 36) continue;
                    tests.push(this._compileOperator(keys[i], cond[keys[i]], cond));
                }
                return QueryEngine._all(tests);
            }
            return this._compileLiteral(cond);
        }
        return this._compileLiteral(cond);
    }

    /** Equality with a literal, specialised by the literal's type. */
    _compileLiteral(literal) {
        if (literal === null) {
            return v => v === null || v === undefined || (Array.isArray(v) && v.some(x => x === null || x === undefined));
        }
        const t = typeof literal;
        if (t === 'string' || t === 'boolean' || t === 'bigint' || (t === 'number' && literal === literal)) {
            // Primitive: identity, or containment for array fields
            return v => v === literal || (Array.isArray(v) && v.indexOf(literal) !== -1);
        }
        return v => this._equalsOrContains(v, literal);
    }

    _compileOperator(op, arg, cond) {
        switch (op) {
            case '$eq': return this._compileLiteral(arg);
            case '$ne': { const eq = this._compileLiteral(arg); return v => !eq(v); }
            case '$gt': return this._compileCompare(arg, (a, b) => a > b);
            case '$gte': return this._compileCompare(arg, (a, b) => a >= b);
            case '$lt': return this._compileCompare(arg, (a, b) => a < b);
            case '$lte': return this._compileCompare(arg, (a, b) => a <= b);
            case '$in': return this._compileIn(arg);
            case '$nin': { const inList = this._compileIn(arg); return v => !inList(v); }
            case '$exists': { const want = !!arg; return v => (v !== undefined) === want; }
            case '$type': return v => this._typeMatch(v, arg);
            case '$all': {
                if (!Array.isArray(arg)) return _FALSE;
                const members = arg.map(x => this._compileLiteral(x));
                return v => Array.isArray(v) && members.every(m => v.some(x => m(x)));
            }
            case '$elemMatch': {
                const test = (_isPlainObject(arg) && Object.keys(arg).some(k => k.charCodeAt(0) !== 36))
                    ? this.compile(arg) : this._compileCondition(arg);
                return v => Array.isArray(v) && v.some(test);
            }
            case '$size': return v => Array.isArray(v) && v.length === arg;
            case '$mod': {
                if (!Array.isArray(arg) || arg.length !== 2 || arg[0] === 0) return _FALSE;
                const [d, r] = arg;
                return v => typeof v === 'number' && v % d === r;
            }
            case '$regex': {
                const re = arg instanceof RegExp
                    ? ((arg.global || arg.sticky) ? new RegExp(arg.source, arg.flags.replace(/[gy]/g, '')) : arg)
                    : this._compileRegex(arg, cond.$options);
                return re ? (v => this._anyString(v, s => re.test(s))) : _FALSE;
            }
            case '$options': return _TRUE;
            case '$not': { const inner = this._compileCondition(arg); return v => !inner(v); }
            case '$text': {
                if (typeof arg !== 'string') return _FALSE;
                const needle = arg.toLowerCase();
                return v => this._anyString(v, s => s.toLowerCase().includes(needle));
            }
            case '$search': {
                if (typeof arg !== 'string') return _FALSE;
                const queryTokens = TextIndex.tokenize(arg);
                if (queryTokens.length === 0) return _FALSE;
                return v => this._anyString(v, s => {
                    const have = TextIndex.tokenize(s);
                    for (let i = 0; i < queryTokens.length; i++) if (have.indexOf(queryTokens[i]) === -1) return false;
                    return true;
                });
            }
            case '$near': {
                if (!arg || !_isGeoPoint(arg.coordinates)) return _FALSE;
                const center = arg.coordinates;
                const max = arg.maxDistance === undefined ? Infinity : arg.maxDistance;
                return v => _isGeoPoint(v) && _haversineMeters(center, v) <= max;
            }
            case '$within': {
                if (!arg) return _FALSE;
                const { minLat, maxLat, minLng, maxLng } = arg;
                return v => _isGeoPoint(v) && v.lat >= minLat && v.lat <= maxLat && v.lng >= minLng && v.lng <= maxLng;
            }
            default: return _FALSE;
        }
    }

    /** Ordering operator specialised by the argument's kind (decided once). */
    _compileCompare(arg, cmp) {
        const kind = this._kind(arg);
        if (kind === null) return _FALSE;
        let one;
        if (kind === 'number') one = v => (typeof v === 'number' || typeof v === 'bigint') && v === v && cmp(v, arg);
        else if (kind === 'string') one = v => typeof v === 'string' && cmp(v, arg);
        else if (kind === 'boolean') one = v => typeof v === 'boolean' && cmp(v, arg);
        else { const t = arg.getTime(); one = v => v instanceof Date && cmp(v.getTime(), t); }
        return v => Array.isArray(v) ? v.some(one) : one(v);
    }

    _compileIn(list) {
        if (!Array.isArray(list)) return _FALSE;
        const primitives = list.every(x => x === null || (typeof x !== 'object' && typeof x !== 'function'));
        let one;
        if (primitives) {
            const set = new Set(list);
            const hasNull = set.has(null);
            one = x => set.has(x) || (x === undefined && hasNull);
        } else {
            const members = list.map(y => y instanceof RegExp ? (x => this._regexTest(x, y)) : this._compileLiteral(y));
            one = x => { for (let i = 0; i < members.length; i++) if (members[i](x)) return true; return false; };
        }
        return v => one(v) || (Array.isArray(v) && v.some(one));
    }

    /**
     * Does `doc` satisfy `query`? Semantics follow MongoDB's query language:
     *   { field: literal }            deep equality; an array field matches if it
     *                                 contains the literal; null matches missing
     *   { field: /re/ }               regular expression
     *   { field: { $op: arg, ... } }  every operator must hold
     *   { $and|$or|$nor: [...] }      logical combinators; { $not: {...} }
     * Comparison operators only compare values of the same type.
     */
    evaluate(doc, query) {
        if (query === null || typeof query !== 'object') return true;
        // The same filter object is evaluated against many documents: compile
        // it once and reuse the predicate (mutating a filter between calls
        // requires a new object, as it always did for the $in Set cache).
        let pred = this._compiled.get(query);
        if (pred === undefined) {
            pred = this.compile(query);
            this._compiled.set(query, pred);
        }
        return pred(doc);
    }

    /** Uncached, interpreted evaluation (reference semantics for compile()). */
    evaluateSlow(doc, query) {
        if (query === null || typeof query !== 'object') return true;
        for (const key in query) {
            const cond = query[key];
            if (key.charCodeAt(0) === 36) { // '$'
                if (!this._logical(key, doc, cond)) return false;
            } else if (!this._matchesCondition(this.getFieldValue(doc, key), cond)) {
                return false;
            }
        }
        return true;
    }

    _logical(op, doc, cond) {
        switch (op) {
            case '$and': return Array.isArray(cond) && cond.every(c => this.evaluate(doc, c));
            case '$or':  return Array.isArray(cond) && cond.some(c => this.evaluate(doc, c));
            case '$nor': return Array.isArray(cond) && !cond.some(c => this.evaluate(doc, c));
            case '$not': return !this.evaluate(doc, cond);
            default:     return false; // unknown top-level operator matches nothing
        }
    }

    /** Field-level condition: operator object, RegExp, or literal. */
    _matchesCondition(value, cond) {
        if (cond instanceof RegExp) return this._regexTest(value, cond);
        if (_isPlainObject(cond)) {
            const keys = Object.keys(cond);
            if (keys.length > 0 && keys[0].charCodeAt(0) === 36) {
                for (let i = 0; i < keys.length; i++) {
                    const op = keys[i];
                    if (op.charCodeAt(0) !== 36) continue;
                    if (!this._applyOperator(op, value, cond[op], cond)) return false;
                }
                return true;
            }
            return this._equalsOrContains(value, cond); // literal sub-document: deep equality
        }
        return this._equalsOrContains(value, cond);
    }

    /** Literal match: deep equality, array-contains, and null-matches-missing. */
    _equalsOrContains(value, literal) {
        if (literal === null) {
            return value === null || value === undefined || (Array.isArray(value) && value.some(v => v === null || v === undefined));
        }
        if (_deepEqual(value, literal)) return true;
        if (Array.isArray(value) && !Array.isArray(literal)) {
            for (let i = 0; i < value.length; i++) if (_deepEqual(value[i], literal)) return true;
        }
        return false;
    }

    _applyOperator(op, value, arg, cond) {
        switch (op) {
            case '$eq':  return this._equalsOrContains(value, arg);
            case '$ne':  return !this._equalsOrContains(value, arg);
            case '$gt':  return this._compareAny(value, arg, (a, b) => a > b);
            case '$gte': return this._compareAny(value, arg, (a, b) => a >= b);
            case '$lt':  return this._compareAny(value, arg, (a, b) => a < b);
            case '$lte': return this._compareAny(value, arg, (a, b) => a <= b);
            case '$in':  return this._inList(value, arg);
            case '$nin': return !this._inList(value, arg);
            case '$exists': return (value !== undefined) === !!arg;
            case '$type': return this._typeMatch(value, arg);
            case '$all':
                return Array.isArray(value) && Array.isArray(arg) &&
                    arg.every(x => value.some(v => _deepEqual(v, x)));
            case '$elemMatch':
                return Array.isArray(value) && value.some(el => this._elemMatch(el, arg));
            case '$size': return Array.isArray(value) && value.length === arg;
            case '$mod':
                return Array.isArray(arg) && arg.length === 2 && typeof value === 'number' &&
                    arg[0] !== 0 && value % arg[0] === arg[1];
            case '$regex': {
                const re = arg instanceof RegExp ? arg : this._compileRegex(arg, cond.$options);
                return re ? this._regexTest(value, re) : false;
            }
            case '$options': return true; // consumed by $regex
            case '$not': return !this._matchesCondition(value, arg);
            case '$text': // case-insensitive substring
                return typeof arg === 'string' && this._anyString(value, s => s.toLowerCase().includes(arg.toLowerCase()));
            case '$search': // same tokenization as the text index: every query token must occur
                return typeof arg === 'string' && this._anyString(value, s => this._searchMatch(s, arg));
            case '$near': {
                if (!arg || !_isGeoPoint(arg.coordinates)) return false;
                const max = arg.maxDistance === undefined ? Infinity : arg.maxDistance;
                return _isGeoPoint(value) && _haversineMeters(arg.coordinates, value) <= max;
            }
            case '$within':
                return !!arg && _isGeoPoint(value) &&
                    value.lat >= arg.minLat && value.lat <= arg.maxLat &&
                    value.lng >= arg.minLng && value.lng <= arg.maxLng;
            default:
                return false; // unknown operator matches nothing
        }
    }

    /** $elemMatch: a document filter for object elements, an operator object for scalars */
    _elemMatch(element, cond) {
        if (_isPlainObject(cond)) {
            const keys = Object.keys(cond);
            const hasField = keys.some(k => k.charCodeAt(0) !== 36);
            if (hasField) return this.evaluate(element, cond);
        }
        return this._matchesCondition(element, cond);
    }

    _anyString(value, test) {
        if (typeof value === 'string') return test(value);
        if (Array.isArray(value)) return value.some(v => typeof v === 'string' && test(v));
        return false;
    }

    _searchMatch(text, query) {
        let queryTokens = this._searchTokens.get(query);
        if (!queryTokens) {
            queryTokens = TextIndex.tokenize(query);
            if (this._searchTokens.size > 500) this._searchTokens.clear();
            this._searchTokens.set(query, queryTokens);
        }
        if (queryTokens.length === 0) return false;
        const have = new Set(TextIndex.tokenize(text));
        return queryTokens.every(t => have.has(t));
    }

    /** Comparable "kind" for ordering operators; null means "never orders". */
    _kind(v) {
        switch (typeof v) {
            case 'number': return v !== v ? null : 'number';
            case 'bigint': return 'number';
            case 'string': return 'string';
            case 'boolean': return 'boolean';
            case 'object': return v instanceof Date ? 'date' : null;
            default: return null;
        }
    }

    _compareOne(v, arg, cmp) {
        const kv = this._kind(v);
        if (kv === null || kv !== this._kind(arg)) return false;
        if (kv === 'date') return cmp(v.getTime(), arg.getTime());
        return cmp(v, arg);
    }

    _compareAny(value, arg, cmp) {
        if (Array.isArray(value)) {
            for (let i = 0; i < value.length; i++) if (this._compareOne(value[i], arg, cmp)) return true;
            return false;
        }
        return this._compareOne(value, arg, cmp);
    }

    _inList(value, list) {
        if (!Array.isArray(list)) return false;
        let set = this._setCache.get(list);
        if (set === undefined) {
            const primitives = list.every(x => x === null || (typeof x !== 'object' && typeof x !== 'function'));
            set = primitives ? new Set(list) : null;
            this._setCache.set(list, set);
        }
        const one = (x) => {
            if (set) {
                if (set.has(x)) return true;                     // SameValueZero: NaN matches NaN
                return x === undefined && set.has(null);         // null matches missing
            }
            for (let i = 0; i < list.length; i++) {
                const y = list[i];
                if (y instanceof RegExp ? this._regexTest(x, y) : this._equalsOrContains(x, y)) return true;
            }
            return false;
        };
        if (one(value)) return true;
        if (Array.isArray(value)) {
            for (let i = 0; i < value.length; i++) if (one(value[i])) return true;
        }
        return false;
    }

    _compileRegex(pattern, flags) {
        if (typeof pattern !== 'string') return null;
        const key = pattern + '\u0000' + (flags || '');
        let re = this._regexCache.get(key);
        if (re === undefined) {
            try {
                re = new RegExp(pattern, (flags || '').replace(/[gy]/g, ''));
            } catch (e) {
                re = null;
            }
            if (this._regexCache.size > 500) this._regexCache.clear();
            this._regexCache.set(key, re);
        }
        return re;
    }

    _regexTest(value, re) {
        if (re.global || re.sticky) re = new RegExp(re.source, re.flags.replace(/[gy]/g, ''));
        return this._anyString(value, s => re.test(s));
    }

    _typeMatch(value, type) {
        if (Array.isArray(type)) return type.some(t => this._typeMatch(value, t));
        switch (type) {
            case 'array': return Array.isArray(value);
            case 'null': return value === null;
            case 'undefined': return value === undefined;
            case 'date': return value instanceof Date;
            case 'regex': case 'regexp': return value instanceof RegExp;
            case 'object': return _isPlainObject(value);
            case 'int': case 'long': return typeof value === 'number' && Number.isInteger(value);
            case 'double': return typeof value === 'number';
            case 'bool': return typeof value === 'boolean';
            default: return typeof value === type;
        }
    }

    /** Pre-parse and cache a dot-path into an array of segments */
    _getParsedPath(path) {
        let parts = this._pathCache.get(path);
        if (parts === undefined) {
            parts = path.indexOf('.') === -1 ? null : path.split('.');
            this._pathCache.set(path, parts);
            // Cap cache size to prevent unbounded growth
            if (this._pathCache.size > 2000) {
                // Delete oldest 500 entries
                const iter = this._pathCache.keys();
                for (let i = 0; i < 500; i++) {
                    this._pathCache.delete(iter.next().value);
                }
            }
        }
        return parts;
    }

    getFieldValue(doc, path) {
        // Fast path: no dot in path (single-level field access)
        const parts = this._getParsedPath(path);
        if (parts === null) {
            return doc == null ? undefined : doc[path];
        }

        let current = doc;
        for (let i = 0; i < parts.length; i++) {
            if (current === null || current === undefined) {
                return undefined;
            }
            current = current[parts[i]];
        }
        return current;
    }
}
const queryEngine = new QueryEngine();

// ========================
// Aggregation Pipeline
// ========================

/** Sort specification { field: 1 | -1, ... } → the key of a document, and the order of two keys. */
function _compileSort(spec) {
    const fields = Object.keys(spec);
    const getters = fields.map(field => queryEngine._compileGetter(field));
    const signs = fields.map(field => (spec[field] < 0 ? -1 : 1));
    if (fields.length === 1) {
        const [sign] = signs;
        return { keyOf: getters[0], compare: (a, b) => sign * _btreeCmp(a, b) };
    }
    return {
        keyOf: doc => getters.map(get => get(doc)),
        compare: (a, b) => {
            for (let i = 0; i < signs.length; i++) {
                const c = _btreeCmp(a[i], b[i]);
                if (c !== 0) return c * signs[i];
            }
            return 0;
        }
    };
}

/** Sort key for "nearest to a point first". */
function _compileNear(field, center) {
    const get = queryEngine._compileGetter(field);
    return {
        keyOf: doc => { const v = get(doc); return _isGeoPoint(v) ? _haversineMeters(center, v) : Infinity; },
        compare: (a, b) => a - b
    };
}

/**
 * An index has the documents in the order of this tab's writes. Returns a function to be called with
 * each portion of them, which tells whether they still are in the given order.
 */
function _orderCheck({ keyOf, compare }) {
    let first = true;
    let last;
    return docs => docs.every(doc => {
        const key = keyOf(doc);
        const ok = first || !(compare(last, key) >= 1); // for $near, a metre: the index rounds
        first = false;
        last = key;
        return ok;
    });
}

/**
 * Collects the documents of a query until it has the first `want` of them in the given order
 * (null: as they come). Holds on to little more than it will return.
 */
class _Collector {
    constructor(order, want) {
        this._order = order;
        this._want = want;
        this._limit = Math.max(want * 2, 1000);
        this._docs = [];    // without an order
        this._rows = [];    // with one: { key, doc }
    }

    /** @returns {boolean} true when no further document can make a difference */
    add(doc) {
        if (this._order === null) return this._docs.push(doc) >= this._want;
        if (this._rows.push({ key: this._order.keyOf(doc), doc }) >= this._limit) this._cut();
        return false;
    }

    _cut() {
        const { compare } = this._order;
        this._rows.sort((a, b) => compare(a.key, b.key)); // stable: equal keys stay in arrival order
        if (this._rows.length > this._want) this._rows.length = this._want;
    }

    docs() {
        if (this._order === null) return this._docs;
        this._cut();
        return this._rows.map(row => row.doc);
    }
}

class AggregationPipeline {
    constructor() {
        this.stages = {
            '$match': (docs, condition) => docs.filter(queryEngine.compile(condition)),

            '$project': (docs, projection) => {
                const excluded = Object.keys(projection).filter(key => projection[key] === 0 || projection[key] === false);
                if (excluded.length > 0) {
                    return docs.map(doc => {
                        const rest = { ...doc };
                        for (const key of excluded) delete rest[key];
                        return rest;
                    });
                }
                const fields = [];
                for (const key in projection) {
                    const value = projection[key];
                    if (value === 1 || value === true) fields.push([key, queryEngine._compileGetter(key)]);
                    else if (typeof value === 'string' && value.startsWith('$')) fields.push([key, queryEngine._compileGetter(value.substring(1))]);
                }
                return docs.map(doc => {
                    const projected = {};
                    for (const [key, get] of fields) projected[key] = get(doc);
                    return projected;
                });
            },

            // Total order (same comparator as the B-tree): mixed types and
            // missing values compare consistently, so results are stable.
            '$sort': (docs, sortSpec) => {
                const collector = new _Collector(_compileSort(sortSpec), Infinity);
                for (const doc of docs) collector.add(doc);
                return collector.docs();
            },

            '$limit': (docs, limit) => docs.slice(0, limit),

            '$skip': (docs, skip) => docs.slice(skip),

            '$group': (docs, groupSpec) => {
                const idOf = this._compileExpr(groupSpec._id === undefined ? null : groupSpec._id);
                const fields = [];
                for (const field in groupSpec) {
                    if (field === '_id' || !_isPlainObject(groupSpec[field])) continue;
                    const op = Object.keys(groupSpec[field])[0];
                    fields.push({ field, valueOf: this._compileExpr(groupSpec[field][op]), ...this._accumulator(op) });
                }

                const composite = val => {
                    if (val === null || val === undefined) return '\x00null';
                    const t = typeof val;
                    if (t === 'string') return '\x01' + JSON.stringify(val);
                    if (t === 'number' || t === 'boolean' || t === 'bigint') return '\x02' + val;
                    if (val instanceof Date) return '\x05' + val.getTime();
                    if (Array.isArray(val)) return '\x03[' + val.map(composite).join(',') + ']';
                    return '\x04{' + Object.keys(val).sort().map(k => JSON.stringify(k) + ':' + composite(val[k])).join(',') + '}';
                };

                const byPrimitive = new Map(); // the common case: no key to build
                const byComposite = new Map();
                const groups = [];
                for (const doc of docs) {
                    const id = idOf(doc);
                    const simple = typeof id === 'string' || typeof id === 'number' || typeof id === 'boolean';
                    const key = simple ? id : composite(id);
                    const known = simple ? byPrimitive : byComposite;
                    let group = known.get(key);
                    if (group === undefined) {
                        group = { _id: id, states: fields.map(f => f.start()) };
                        known.set(key, group);
                        groups.push(group);
                    }
                    const { states } = group;
                    for (let i = 0; i < fields.length; i++) {
                        states[i] = fields[i].step(states[i], fields[i].valueOf(doc));
                    }
                }
                return groups.map(group => {
                    const result = { _id: group._id };
                    fields.forEach((f, i) => { result[f.field] = f.end(group.states[i]); });
                    return result;
                });
            },

            '$lookup': async (docs, lookupSpec, db) => {
                // Collect the local values (array fields contribute each element)
                const localValues = [];
                const seen = new Set();
                const addLocal = v => {
                    if (v === undefined || v === null) return;
                    const key = typeof v === 'object' ? null : v;
                    if (key !== null) {
                        if (seen.has(key)) return;
                        seen.add(key);
                    }
                    localValues.push(v);
                };
                for (const doc of docs) {
                    const val = queryEngine.getFieldValue(doc, lookupSpec.localField);
                    if (Array.isArray(val)) val.forEach(addLocal); else addLocal(val);
                }

                const foreignCollection = await db.getCollection(lookupSpec.from);
                const foreignMap = new Map(); // primitive foreign value → docs
                const foreignObjects = [];    // [value, docs] for non-primitive foreign values

                if (localValues.length > 0) {
                    // query() picks a usable index on the foreign field itself
                    const foreignDocs = await foreignCollection.query({
                        [lookupSpec.foreignField]: { $in: localValues }
                    });
                    const register = (key, doc) => {
                        if (key === undefined || key === null) return;
                        if (typeof key === 'object') {
                            let entry = foreignObjects.find(e => _deepEqual(e[0], key));
                            if (!entry) { entry = [key, []]; foreignObjects.push(entry); }
                            entry[1].push(doc);
                        } else {
                            if (!foreignMap.has(key)) foreignMap.set(key, []);
                            foreignMap.get(key).push(doc);
                        }
                    };
                    for (const doc of foreignDocs) {
                        const key = queryEngine.getFieldValue(doc, lookupSpec.foreignField);
                        if (Array.isArray(key)) key.forEach(k => register(k, doc)); else register(key, doc);
                    }
                }

                const lookupOne = v => {
                    if (v === undefined || v === null) return [];
                    if (typeof v === 'object') {
                        const entry = foreignObjects.find(e => _deepEqual(e[0], v));
                        return entry ? entry[1] : [];
                    }
                    return foreignMap.get(v) || [];
                };

                return docs.map(doc => {
                    const localValue = queryEngine.getFieldValue(doc, lookupSpec.localField);
                    let matches;
                    if (Array.isArray(localValue)) {
                        matches = [];
                        const ids = new Set();
                        for (const v of localValue) {
                            for (const m of lookupOne(v)) {
                                if (!ids.has(m._id)) { ids.add(m._id); matches.push(m); }
                            }
                        }
                    } else {
                        matches = lookupOne(localValue).slice();
                    }
                    return { ...doc, [lookupSpec.as]: matches };
                });
            }
        };
    }


    /**
     * Compile a (small) aggregation expression into a function of a document:
     *   '$field.path'  → field value
     *   literal        → itself (numbers, strings, booleans, null)
     *   { k: expr }    → object with each value evaluated (for compound _id)
     *   [expr, ...]    → array of evaluated members
     */
    _compileExpr(expr) {
        if (typeof expr === 'string' && expr.charCodeAt(0) === 36) return queryEngine._compileGetter(expr.substring(1));
        if (Array.isArray(expr)) {
            const members = expr.map(e => this._compileExpr(e));
            return doc => members.map(member => member(doc));
        }
        if (_isPlainObject(expr)) {
            const members = Object.keys(expr).map(k => [k, this._compileExpr(expr[k])]);
            return doc => {
                const out = {};
                for (const [k, member] of members) out[k] = member(doc);
                return out;
            };
        }
        return () => expr;
    }

    /** An accumulator folds the values of a group: start() → state, step(state, value) → state, end(state) → result. */
    _accumulator(op) {
        const isNumber = v => typeof v === 'number' && v === v; // others are ignored, like MongoDB
        const same = state => state;
        const best = sign => ({
            start: () => null,
            step: (s, v) => (v === undefined || v === null || (s !== null && sign * _btreeCmp(v, s) <= 0) ? s : v),
            end: same
        });
        switch (op) {
            case '$sum': return { start: () => 0, step: (s, v) => (isNumber(v) ? s + v : s), end: same };
            case '$avg': return {
                start: () => ({ sum: 0, n: 0 }),
                step: (s, v) => { if (isNumber(v)) { s.sum += v; s.n++; } return s; },
                end: s => (s.n === 0 ? null : s.sum / s.n)
            };
            case '$count': return { start: () => 0, step: s => s + 1, end: same };
            case '$max': return best(1);
            case '$min': return best(-1);
            case '$first': return { start: () => null, step: (s, v) => s || { v }, end: s => s.v };
            case '$last': return { start: () => null, step: (s, v) => v, end: same };
            case '$push': return { start: () => [], step: (s, v) => { s.push(v); return s; }, end: same };
            case '$addToSet': return {
                start: () => ({ seen: new Set(), objects: [], values: [] }),
                step: (s, v) => {
                    if (v !== null && typeof v === 'object') {
                        if (s.objects.some(x => _deepEqual(x, v))) return s;
                        s.objects.push(v);
                    } else {
                        if (s.seen.has(v)) return s;
                        s.seen.add(v);
                    }
                    s.values.push(v);
                    return s;
                },
                end: s => s.values
            };
            default:
                throw new LacertaDBError(`Unknown accumulator: ${op}`, 'UNKNOWN_ACCUMULATOR');
        }
    }

    async execute(docs, pipeline, db) {
        let result = docs;
        for (const stage of pipeline) {
            const stageName = Object.keys(stage)[0];
            const stageFunction = this.stages[stageName];
            if (!stageFunction) {
                throw new LacertaDBError(`Unknown aggregation stage: ${stageName}`, 'UNKNOWN_STAGE');
            }
            result = await stageFunction(result, stage[stageName], db);
        }
        return result;
    }
}
const aggregationPipeline = new AggregationPipeline();

// ========================
// Migration Manager
// ========================

class MigrationManager {
    constructor(database) {
        this.database = database;
        this.migrations = [];
        this.currentVersion = this._loadVersion();
    }

    _loadVersion() {
        return _lsGet(`lacertadb_${this.database.name}_version`) || '1.0.0';
    }

    _saveVersion(version) {
        _lsSet(`lacertadb_${this.database.name}_version`, version);
        this.currentVersion = version;
    }

    addMigration(migration) {
        this.migrations.push(migration);
    }

    _compareVersions(a, b) {
        const partsA = a.split('.').map(Number);
        const partsB = b.split('.').map(Number);
        const len = Math.max(partsA.length, partsB.length);

        for (let i = 0; i < len; i++) {
            const partA = partsA[i] || 0;
            const partB = partsB[i] || 0;
            if (partA > partB) return 1;
            if (partA < partB) return -1;
        }
        return 0;
    }

    async runMigrations(targetVersion) {
        const applicableMigrations = this.migrations
            .filter(m => this._compareVersions(m.version, this.currentVersion) > 0 &&
                this._compareVersions(m.version, targetVersion) <= 0)
            .sort((a, b) => this._compareVersions(a.version, b.version));

        for (const migration of applicableMigrations) {
            await this._applyMigration(migration, 'up');
            this._saveVersion(migration.version);
        }
    }

    async rollback(targetVersion) {
        const applicableMigrations = this.migrations
            .filter(m => m.down &&
                this._compareVersions(m.version, targetVersion) > 0 &&
                this._compareVersions(m.version, this.currentVersion) <= 0)
            .sort((a, b) => this._compareVersions(b.version, a.version));

        for (const migration of applicableMigrations) {
            await this._applyMigration(migration, 'down');
        }
        this._saveVersion(targetVersion);
    }

    async _applyMigration(migration, direction) {
        console.log(`${direction === 'up' ? 'Running' : 'Rolling back'} migration: ${migration.name} (v${migration.version})`);
        const collections = await this.database.listCollections();
        for (const collectionName of collections) {
            const coll = await this.database.getCollection(collectionName);
            const docs = await coll.getAll();

            // Collect all updates, then apply in a single batch transaction
            const updates = [];
            for (const doc of docs) {
                const updated = await migration[direction](doc);
                if (updated) {
                    updates.push({ id: doc._id, data: updated });
                }
            }
            if (updates.length > 0) {
                const failed = (await coll.batchUpdate(updates)).filter(r => !r.success);
                if (failed.length > 0) {
                    // The version stays, so that the migration can be run again
                    throw new LacertaDBError(
                        `Migration '${migration.name}' could not update ${failed.length} documents of '${collectionName}', such as '${failed[0].id}': ${failed[0].error}`,
                        'MIGRATION_FAILED'
                    );
                }
            }
        }
    }
}

// ========================
// Performance Monitor
// ========================

class PerformanceMonitor {
    constructor() {
        // Fixed-size ring buffers — O(1) insert, no shift() overhead
        this._ops = new Array(100);
        this._opsIdx = 0;
        this._opsLen = 0;
        this._lats = new Float64Array(100);
        this._latsIdx = 0;
        this._latsLen = 0;
        this._mem = new Array(60);
        this._memIdx = 0;
        this._memLen = 0;
        this._cacheHits = 0;
        this._cacheMisses = 0;
        this._monitoring = false;
        this._monitoringInterval = null;
    }

    startMonitoring() {
        if (this._monitoring) return;
        this._monitoring = true;
        this._monitoringInterval = setInterval(() => this._collectMetrics(), 1000);
    }

    stopMonitoring() {
        if (!this._monitoring) return;
        this._monitoring = false;
        clearInterval(this._monitoringInterval);
        this._monitoringInterval = null;
    }

    recordOperation(type, duration) {
        if (!this._monitoring) return;
        this._ops[this._opsIdx] = { type, duration, timestamp: Date.now() };
        this._opsIdx = (this._opsIdx + 1) % 100;
        if (this._opsLen < 100) this._opsLen++;
        this._lats[this._latsIdx] = duration;
        this._latsIdx = (this._latsIdx + 1) % 100;
        if (this._latsLen < 100) this._latsLen++;
    }

    recordCacheHit() { this._cacheHits++; }
    recordCacheMiss() { this._cacheMisses++; }

    _collectMetrics() {
        if (performance && performance.memory) {
            this._mem[this._memIdx] = {
                used: performance.memory.usedJSHeapSize,
                total: performance.memory.totalJSHeapSize,
                limit: performance.memory.jsHeapSizeLimit,
                timestamp: Date.now()
            };
            this._memIdx = (this._memIdx + 1) % 60;
            if (this._memLen < 60) this._memLen++;
        }
    }

    /** Helper: iterate the ring buffer entries (newest to oldest) */
    _iterRing(buf, idx, len) {
        const results = [];
        for (let i = 0; i < len; i++) {
            const pos = (idx - 1 - i + buf.length) % buf.length;
            if (buf[pos] !== undefined) results.push(buf[pos]);
        }
        return results;
    }

    getStats() {
        const now = Date.now();
        const ops = this._iterRing(this._ops, this._opsIdx, this._opsLen);
        const opsPerSec = ops.filter(op => now - op.timestamp < 1000).length;

        let totalLatency = 0;
        for (let i = 0; i < this._latsLen; i++) {
            totalLatency += this._lats[i];
        }
        const avgLatency = this._latsLen > 0 ? totalLatency / this._latsLen : 0;

        const totalCacheOps = this._cacheHits + this._cacheMisses;
        const cacheHitRate = totalCacheOps > 0 ? (this._cacheHits / totalCacheOps) * 100 : 0;

        const memEntries = this._iterRing(this._mem, this._memIdx, this._memLen);
        const latestMemory = memEntries.length > 0 ? memEntries[0] : null;
        const memoryUsageMB = latestMemory ? latestMemory.used / (1024 * 1024) : 0;

        return {
            opsPerSec,
            avgLatency: avgLatency.toFixed(2),
            cacheHitRate: cacheHitRate.toFixed(1),
            memoryUsageMB: memoryUsageMB.toFixed(2)
        };
    }

    getOptimizationTips() {
        const tips = [];
        const stats = this.getStats();

        if (stats.avgLatency > 100) {
            tips.push('High average latency detected. Consider enabling compression and indexing frequently queried fields.');
        }
        if (stats.cacheHitRate < 50 && (this._cacheHits + this._cacheMisses) > 20) {
            tips.push('Low cache hit rate. Consider increasing cache size or optimizing query patterns.');
        }
        if (this._memLen > 10) {
            const memEntries = this._iterRing(this._mem, this._memIdx, Math.min(this._memLen, 10));
            const oldest = memEntries[memEntries.length - 1];
            const newest = memEntries[0];
            if (oldest && newest) {
                const trend = newest.used - oldest.used;
                if (trend > 10 * 1024 * 1024) {
                    tips.push('Memory usage is increasing rapidly. Check for memory leaks or consider batch processing.');
                }
            }
        }
        return tips.length > 0 ? tips : ['Performance is optimal. No issues detected.'];
    }
}

// ========================
// Stable Cache Key Utility
// ========================

/**
 * Deterministic cache key for a query. Two queries share a key only if they return the same: the
 * key spells out types and values rather than hashing them. The order of the fields matters in the
 * options (sort) but not in the filter.
 * @param {object} filter
 * @param {object} options
 * @returns {string}
 */
function _stableCacheKey(filter, options) {
    return `${_spell(filter, true)}${_spell(options, false)}`;
}

function _spell(v, sorted) {
    switch (typeof v) {
        case 'string': return JSON.stringify(v);
        case 'number': return String(v);
        case 'boolean': return v ? 'T' : 'F';
        case 'undefined': return 'U';
        case 'bigint': return `${v}n`;
        case 'object': break;
        default: return `<${typeof v} ${JSON.stringify(String(v))}>`;
    }
    if (v === null) return 'N';
    if (Array.isArray(v)) return `[${v.map(x => _spell(x, sorted)).join(',')}]`;
    if (v instanceof Date) return `<date ${v.getTime()}>`;
    if (v instanceof RegExp) return `<regexp ${JSON.stringify(v.source)} ${v.flags}>`;
    if (v instanceof Map) return `<map ${_spell(Array.from(v), sorted)}>`;
    if (v instanceof Set) return `<set ${_spell(Array.from(v), sorted)}>`;
    if (ArrayBuffer.isView(v)) return `<${v.constructor.name} ${new Uint8Array(v.buffer, v.byteOffset, v.byteLength).join()}>`;
    const keys = Object.keys(v);
    if (sorted) keys.sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${_spell(v[k], sorted)}`).join(',')}}`;
}

// ========================
// Collection Class (Optimized)
// ========================

/** Document held by the cache as it was serialized for storage, decoded when it is first read. */
class _PackedDocument {
    constructor(meta, bytes) {
        this.meta = meta;
        this.bytes = bytes;
    }
}

/** Number of recently used documents a collection keeps in memory. */
const _DOC_CACHE_SIZE = 200;

class Collection {
    constructor(name, database) {
        this.name = name;
        this.database = database;
        this._serializer = database._serializer;
        this._base64 = database._base64;
        this._storeName = name;    // Object store name within the consolidated database
        this._metadata = null;
        this._settings = database.settings;
        this._locks = new _DocumentLocks();
        this._opfs = new OPFSUtility();
        this._performanceMonitor = database.performanceMonitor;
        this._events = new Map();

        // Definitions of indexes registered before init(), which applies them
        this._pendingIndexes = [];
        this._indexDrops = new Set(); // names of indexes that dropIndex() is about to drop

        this._active = 0;          // operations under way
        this._whenIdle = null;     // to be called when there are none any more
        this._leaving = null;      // promise of _leave()
        this._declared = false;    // asked for by name since it was last dropped

        // Bumped when a write takes effect. What was read from storage before that must not enter a
        // cache after it.
        this._epoch = 0;
        this._cacheConfig = { type: 'lru', maxSize: 100, ttl: 60000, enabled: true };
        this._reset();
    }

    /** What init() starts from, for the first time or after destroy(). */
    _reset() {
        this._store = new DocumentStore(this.database, this.name);
        this._indexManager = new IndexManager(this);
        this._store.indexManager = this._indexManager;
        this._cacheStrategy = new CacheStrategy(this._cacheConfig);

        // Document-level cache: avoids IDB reads + deserialization for repeated get() calls.
        // Holds decoded documents and, after a write, _PackedDocuments: see _cached().
        this._docCache = new LRUCache(_DOC_CACHE_SIZE);
        this._epoch++;

        this._cleanupInterval = null;
        this._freeing = null;
        this._initialized = false;
        this._initPromise = null;
    }

    /**
     * Live reference to parent Database's consolidated IDB connection.
     * Always reads from the parent to avoid stale references after
     * _ensureStore version bumps close/reopen the connection.
     */
    get _db() { return this.database._db; }

    get settings() {
        return this._settings;
    }

    get metadata() {
        return this._metadata;
    }

    get initialized() {
        return this._initialized;
    }

    /** Whether many documents share a record in IndexedDB, or will do so once the collection is open. */
    get packed() {
        return this.database._isPacked(this.name);
    }

    /**
     * Initialize once. Concurrent callers share the same in-flight promise, so
     * five components asking for the collection at mount time cost one init.
     * @returns {Promise<Collection>}
     */
    async init() {
        while (this._leaving !== null) await this._leaving.catch(() => {});
        if (this.database._closing) throw this.database._closedError();
        if (!this._initialized) await this._start();
        return this;
    }

    _start() {
        if (!this._initPromise) {
            this._initPromise = this._init().catch(e => {
                this._initPromise = null;
                throw e;
            });
        }
        return this._initPromise;
    }

    async _init() {
        // It may have been dropped, or destroyed, since the caller got hold of it
        this.database._adoptCollection(this, true);

        // Use the parent Database's consolidated IDB connection
        await this.database._ensureStore(this._storeName);
        const adopted = await this._store.adopt().catch(e => {
            if (e.code === 'DATABASE_CLOSED') throw e;
            // There may be no space for it. The next start tries again, and until then the others can be used
            console.warn(`[LacertaDB] Taking over what an older version has added to '${this.name}' failed:`, e);
            return true;
        });

        // One __meta transaction: collection metadata + index definitions + every
        // persisted index blob of this collection.
        const dbName = this.database.name;
        let packed = false;
        const [collRecord, definitions, blobs, saved, marks, former] = await this.database._withConnection(db => {
            packed = this._store.isPacked(db);
            return Database._metaRead(db, [
                { key: `collmeta_${dbName}_${this.name}` },
                { key: `idxmeta_${dbName}_${this.name}` },
                { range: IndexManager.blobRange(dbName, this.name) },
                { key: IndexManager.savedKey(dbName, this.name) },
                { range: IndexManager.markRange(dbName, this.name) },
                { count: IndexManager.formerBlobRange(dbName, this.name) }
            ]);
        });

        this._metadata = CollectionMetadata.fromRecord(
            this.name, collRecord, this._serializer, this._base64, dbName, this.database._connect
        );
        if (adopted || (this.packed && this._metadata.length === 0)) {
            // Versions before 0.17 also set the counts to 0 when they clear or drop the collection, whose
            // documents they do not see
            const found = await this._store.measure();
            if (found !== null && found.length > 0) {
                this._metadata.correct(found.length, found.sizeKB);
                this.database.metadata.setCollection(this._metadata);
            }
        }

        // Index definitions load now; their data restores (or rebuilds) in the
        // background. Queries scan until an index is ready.
        await this._indexManager.loadIndexMetadata({ definitions, blobs, saved, marks, former, packed });

        // Apply any indexes that were registered before init(), or since it began
        while (this._pendingIndexes.length > 0) {
            const pending = this._pendingIndexes;
            this._pendingIndexes = [];
            await Promise.all(pending
                .filter(({ fieldPath, options }) => !this._indexManager.indexes.has(options.name || fieldPath))
                .map(({ fieldPath, options }) => this._indexManager.defineIndex(fieldPath, options).catch(() => {})));
        }

        this._startCleanup();
        this._initialized = true;
    }

    /** Whether an operation can start at once. */
    get _open() {
        return this._initialized && this._leaving === null && this.database._db !== null;
    }

    /** Wait until the collection is open, without taking part in it: see _operate() */
    async _ready() {
        while (!this._open) {
            await this.init();
            if (!this.database._db) await this.database._ensureOpen();
        }
    }

    /**
     * Run an operation. close(), destroy() and drop wait for those that were called before, and what
     * is called later waits for them. So an operation must not call another one.
     */
    async _operate(task) {
        const refused = this.database._closing !== null;
        // Only for the last shutdown before this call: a later one waits for this operation
        if (this._leaving !== null) await this._leaving.catch(() => {});
        if (refused) throw this.database._closedError();
        this._active++;
        try {
            if (!this._open) await this._prepare();
            return await task();
        } finally {
            this._ended();
        }
    }

    /** Like _operate(), but nobody waits for what was begun */
    async _begin(task) {
        const [begun] = await this._operate(async () => [task()]);
        return begun;
    }

    async _prepare() {
        if (!this._initialized) await this._start();
        if (!this.database._db) await this.database._ensureOpen();
    }

    _ended() {
        if (--this._active === 0 && this._whenIdle !== null) this._whenIdle();
    }

    /**
     * Shut down when the operations under way are done. The next operation starts the collection again.
     * @param {boolean} flush save what is pending
     * @param {function(): Promise} [task] what to do before that, while nobody uses the collection
     * @returns {Promise<void>} rejects if saving or the task failed; everything is shut down all the same
     */
    _leave(flush, task = null) {
        const listeners = new Set([...this._events.values()].flat());
        const leaving = Promise.resolve(this._leaving).catch(() => {}).then(async () => {
            while (this._active > 0) await new Promise(resolve => { this._whenIdle = resolve; });
            this._whenIdle = null;
            if (this._initPromise) await this._initPromise.catch(() => {});
            try {
                await this._shutDown(flush);
                for (const event of [...this._events.keys()]) this._keepListeners(event, l => !listeners.has(l));
                if (task !== null) await task();
            } finally {
                this._reset();
                if (this._leaving === leaving) this._leaving = null;
            }
        });
        this._leaving = leaving;
        return leaving;
    }

    /** What is passed before the collection is open gets read later: until then the caller may change it. */
    _early(input) {
        if (this._open) return input;
        try { return _cloneTree(input); } catch (e) { return input; }
    }

    /**
     * Resolves once every index of this collection has finished restoring or
     * rebuilding. Not required before querying — queries fall back to a scan.
     */
    indexesReady() {
        return this._indexManager.ready();
    }

    /**
     * What a read returns to the caller. Results are also held in the
     * document/query caches; handing out the cached object itself means a
     * caller's mutation silently corrupts every later read. Copying is the
     * default; opt out with `new LacertaDB({ cloneResults: false })` or per
     * database.
     */
    _out(value) {
        if (!this.database._cloneResults || value === null || typeof value !== 'object') return value;
        // Shared references and cycles only exist if TurboSerial was told to keep them
        if (this._serializer.options.deduplication !== true) {
            try { return _cloneTree(value); } catch (e) { /* fall through */ }
        }
        if (typeof structuredClone === 'function') {
            try { return structuredClone(value); } catch (e) { /* fall through */ }
        }
        return this._serializer.deserialize(this._serializer.serialize(value));
    }

    /**
     * Split user input into the id/meta the library manages and the data it
     * stores. `_id` in the input names the document (like MongoDB); the other
     * reserved keys are honoured only when `preserveMeta` is set (import/restore).
     */
    static _splitInput(input, preserveMeta = false) {
        if (input === null || typeof input !== 'object' || Array.isArray(input)) {
            throw new LacertaDBError('Document data must be an object', 'INVALID_DOCUMENT');
        }
        let meta = null;
        let data = input;
        for (let i = 0; i < _RESERVED_DOC_KEYS.length; i++) {
            if (Object.prototype.hasOwnProperty.call(input, _RESERVED_DOC_KEYS[i])) {
                if (data === input) data = { ...input };
                meta = meta || {};
                meta[_RESERVED_DOC_KEYS[i]] = input[_RESERVED_DOC_KEYS[i]];
                delete data[_RESERVED_DOC_KEYS[i]];
            }
        }
        const out = { data, id: undefined, created: undefined, modified: undefined, permanent: undefined, attachments: undefined };
        if (meta) {
            if (typeof meta._id === 'string' && meta._id.length > 0) out.id = meta._id;
            if (preserveMeta) {
                if (typeof meta._created === 'number') out.created = meta._created;
                if (typeof meta._modified === 'number') out.modified = meta._modified;
                if (typeof meta._permanent === 'boolean') out.permanent = meta._permanent;
                if (Array.isArray(meta._attachments)) out.attachments = meta._attachments;
            }
        }
        return out;
    }

    // ---- Indexes ----

    async createIndex(fieldPath, options = {}) {
        IndexManager.checkOptions(options);
        if (!this._initialized && this._leaving !== null) await this._leaving.catch(() => {});
        // If not yet initialized, queue the definition — will be applied during init(), which is
        // too early if one of that name is still to be dropped
        const name = options.name || fieldPath;
        if (!this._initialized && !this._indexDrops.has(name)) {
            if (this.database._closing) throw this.database._closedError();
            this._pendingIndexes.push({ fieldPath, options });
            return name;
        }
        // Not an _operate(): who closes the database need not wait for this
        return this._begin(() => this._indexManager.createIndex(fieldPath, options));
    }

    async dropIndex(indexName) {
        this._indexDrops.add(indexName);
        try {
            await this._operate(() => {
                this._indexDrops.delete(indexName);
                return this._indexManager.dropIndex(indexName);
            });
        } finally {
            this._indexDrops.delete(indexName);
        }
    }

    async getIndexes() {
        return this._indexManager.getIndexStats();
    }

    async verifyIndexes() {
        return this._begin(() => this._indexManager.verifyIndexes());
    }

    configureCacheStrategy(config) {
        this._cacheConfig = { ...this._cacheConfig, ...config };
        this._cacheStrategy.updateStrategy(config);
    }

    // ---- Stored form ----

    /** What a read returns for a document. */
    _output({ id, created, modified, permanent }, data) {
        return { _id: id, _created: created, _modified: modified, _permanent: permanent, ...data };
    }

    static _metaOf(record) {
        return {
            id: record._id,
            created: record._created,
            modified: record._modified,
            permanent: record._permanent || false
        };
    }

    /** Flags are only stored when they are set. */
    static _record({ id, created, modified, permanent, compressed, attachments }, encrypted, packedData) {
        const record = { _id: id, _created: created, _modified: modified };
        if (permanent) record._permanent = true;
        if (encrypted) record._encrypted = true;
        if (compressed) record._compressed = true;
        if (attachments && attachments.length > 0) record._attachments = attachments;
        record.packedData = packedData;
        return record;
    }

    /** Whether reading a record takes asynchronous browser APIs. */
    _isSealed(record) {
        if (!record.packedData) return false;
        if (record._encrypted && this.database.encryption) return true;
        return !!record._compressed && BrowserCompressionUtility._isDeflated(record.packedData);
    }

    /** The data in a record that is not _isSealed(). */
    _unpack(record) {
        if (!record.packedData) return {};
        try {
            const bytes = record._compressed ? _sharedCompression.decompressSync(record.packedData) : record.packedData;
            return this._deserialize(bytes);
        } catch (e) {
            // Must not be swallowed: an unreadable document would turn into an empty one, and the
            // next update would store it like that.
            throw new LacertaDBError(`Failed to unpack document '${record._id}'`, 'UNPACK_FAILED', e);
        }
    }

    async _unseal(record) {
        try {
            let bytes = record.packedData;
            if (record._encrypted && this.database.encryption) bytes = await this.database.encryption.decrypt(bytes);
            if (record._compressed) bytes = await _sharedCompression.decompress(bytes);
            return this._deserialize(bytes);
        } catch (e) {
            if (this.database.closed) throw this.database._closedError(); // the keys are gone
            throw new LacertaDBError(`Failed to unpack document '${record._id}'`, 'UNPACK_FAILED', e);
        }
    }

    async _decode(record) {
        return this._isSealed(record) ? this._unseal(record) : this._unpack(record);
    }

    _deserialize(bytes) {
        const data = this._serializer.deserialize(bytes);
        if (data === null || typeof data !== 'object') throw new Error('Invalid deserialized data');
        return data;
    }

    _serialize(data) {
        try {
            return this._serializer.serialize(data);
        } catch (e) {
            throw new LacertaDBError('Failed to pack document', 'PACK_FAILED', e);
        }
    }

    /**
     * Decode records into what reads return; null for those that are unreadable or not documents.
     * @returns {Array<object|null>|Promise<Array<object|null>>} an array if that is possible at once
     */
    _decodeAll(records) {
        const failed = (record, e) => {
            if (e.code === 'DATABASE_CLOSED') throw e;
            console.error(`Failed to unpack document ${record._id}:`, e);
            return null;
        };
        const docs = new Array(records.length);
        const sealed = [];
        for (let i = 0; i < records.length; i++) {
            const record = records[i];
            docs[i] = null;
            if (record === undefined || _isLegacyIndexRecord(record._id)) continue;
            try {
                if (this._isSealed(record)) sealed.push(i);
                else docs[i] = this._output(Collection._metaOf(record), this._unpack(record));
            } catch (e) {
                failed(record, e);
            }
        }
        if (sealed.length === 0) return docs;
        return _mapLimited(sealed, 4, async i => {
            const record = records[i];
            docs[i] = await this._unseal(record).then(data => this._output(Collection._metaOf(record), data), e => failed(record, e));
        }).then(() => docs);
    }

    // ---- Caches ----

    /** A document from the cache, or null. Not to be handed out: see _out(). */
    _cached(docId) {
        const cached = this._docCache.get(docId);
        if (!(cached instanceof _PackedDocument)) return cached;
        const doc = this._output(cached.meta, this._deserialize(cached.bytes));
        this._docCache.set(docId, doc);
        return doc;
    }

    /** Offer documents read since `epoch` to the cache. */
    _remember(docs, epoch) {
        if (epoch !== this._epoch) return;
        for (let i = Math.max(0, docs.length - _DOC_CACHE_SIZE); i < docs.length; i++) this._docCache.set(docs[i]._id, docs[i]);
    }

    /** A write has taken effect: query results from before are void. */
    _outdate() {
        this._epoch++;
        this._cacheStrategy.clear();
    }

    // ---- Writes ----

    /**
     * Prepare the storage of a document. The input is copied: changing it later has no effect.
     * @param {object} meta { id, created, modified, permanent, compressed, attachments }
     * @param {object} data
     * @param {object|null} old what it replaces, as returned by reads
     */
    _draft(meta, data, old) {
        const bytes = this._serialize(data);
        const plan = this._indexManager.plan(meta.id, old, this._indexManager.size > 0 ? this._output(meta, data) : null);
        return { meta, data, bytes, plan, record: null, error: null };
    }

    /** Whether documents can only be written with asynchronous browser APIs. */
    get _writesSealed() {
        return !!this.database.encryption || this._indexManager.hashed;
    }

    _reserve(plan) {
        const violation = this._indexManager.reserve(plan);
        if (violation) throw new LacertaDBError(violation, 'UNIQUE_CONSTRAINT_VIOLATION');
    }

    _seal(draft) {
        this._reserve(draft.plan);
        draft.record = Collection._record(draft.meta, false, draft.bytes);
    }

    async _sealAsync(draft) {
        await this._indexManager.hashPlan(draft.plan);
        this._reserve(draft.plan);
        const { encryption } = this.database;
        let packed = draft.bytes;
        try {
            if (draft.meta.compressed) packed = await _sharedCompression.compress(packed);
            if (encryption) packed = await encryption.encrypt(packed);
        } catch (e) {
            throw new LacertaDBError('Failed to pack document', 'PACK_FAILED', e);
        }
        draft.record = Collection._record(draft.meta, !!encryption, packed);
    }

    /**
     * Store new documents in one transaction. `error` is set on the drafts that were refused.
     * @param {Array<object>} drafts from _draft(), with `named` set if the caller chose the id
     */
    async _insert(drafts) {
        const { _indexManager: indexManager, _store: store, _metadata: metadata } = this;

        const insert = async list => {
            const waiting = indexManager.uniqueReady();
            if (waiting) await waiting;
            const ops = [];
            for (const draft of list) {
                try {
                    if (draft.meta.compressed || this._writesSealed) await this._sealAsync(draft); else this._seal(draft);
                    // A generated id is unique: nothing to check
                    ops.push({ kind: draft.named ? 'add' : 'put', record: draft.record, plan: draft.plan, draft });
                } catch (e) {
                    draft.error = e;
                }
            }
            await store.write(ops, () => {
                this._outdate();
                ops.forEach(({ draft, outdated, error }, i) => {
                    if (outdated) return;
                    draft.error = error && _asTransactionError(error);
                    if (error) return;
                    indexManager.apply(draft.plan);
                    metadata.addDocument(draft.meta.id, draft.record.packedData.byteLength / 1024);
                    if (i >= ops.length - _DOC_CACHE_SIZE) this._docCache.set(draft.meta.id, new _PackedDocument(draft.meta, draft.bytes));
                });
                this.database.metadata.setCollection(metadata);
            });
            return ops.filter(op => op.outdated).map(op => op.draft);
        };

        try {
            let left = await insert(drafts);
            while (left.length > 0) {
                // The indexes were redefined, or a unique one is being built, since these were planned.
                // The data they were made from belongs to the caller, who may have changed it.
                for (const draft of left) {
                    indexManager.release(draft.plan);
                    draft.plan = indexManager.plan(draft.meta.id, null, this._output(draft.meta, this._deserialize(draft.bytes)));
                }
                left = await insert(left);
            }
        } finally {
            for (const { plan } of drafts) indexManager.release(plan);
        }
    }

    /**
     * Read, change and write documents, in one transaction where their stored form allows it. The
     * caller holds their locks. Each job is
     *   { id, change(data, record) }  returns { data, permanent, compressed, attachments }; may throw
     *   { id, deletes: true, check(record) }  may throw
     * and gets `record` (what was found), `draft` (what was written) and `error` (nothing was).
     */
    async _modify(jobs) {
        const { _indexManager: indexManager, _store: store } = this;

        const found = (job, record) => {
            if (record === undefined) {
                this._docCache.delete(job.id); // another tab has deleted it
                throw new LacertaDBError(`Document with id '${job.id}' not found.`, 'DOCUMENT_NOT_FOUND');
            }
            if (job.deletes) job.check(record);
            job.record = record;
        };
        // A deletion only needs to know what the document holds to clean up the indexes
        const needsData = job => !job.deletes || indexManager.size > 0;
        const unreadable = (job, e) => {
            if (!job.deletes) throw e;
            console.warn(`Unpack failed for '${job.id}' during delete; deleting anyway.`, e.message);
            return _UNKNOWN;
        };
        const prepare = (job, data) => {
            const { record } = job;
            const meta = Collection._metaOf(record);
            const old = indexManager.size === 0 ? null : data === _UNKNOWN ? data : this._output(meta, data);
            if (job.deletes) {
                job.draft = { meta, record: _DELETE, plan: indexManager.plan(job.id, old, null) };
                return;
            }
            const next = job.change(data, record);
            meta.modified = Date.now();
            meta.permanent = !!next.permanent;
            meta.compressed = !!next.compressed;
            meta.attachments = next.attachments;
            job.draft = this._draft(meta, next.data, old);
        };
        const discard = job => {
            if (job.draft) indexManager.release(job.draft.plan);
            job.draft = null;
        };
        const write = (list, edit) => {
            for (const job of list) {
                job.edit = record => {
                    job.later = false;
                    const next = edit(job, record);
                    job.plan = next !== null ? job.draft.plan : null;
                    return next;
                };
            }
            return store.write(list, () => {
                this._outdate();
                const batch = { ids: () => list.map(job => job.id), held: new Map() };
                for (const job of list) if (!job.error && !job.later) this._applied(job, batch);
                this.database.metadata.setCollection(this._metadata);
            });
        };

        for (const job of jobs) Object.assign(job, { kind: 'edit', key: job.id, record: null, draft: null, error: null, later: false });
        for (const job of jobs) if (!_isKey(job.id)) try { found(job, undefined); } catch (e) { job.error = e; }
        const all = jobs;
        jobs = jobs.filter(job => !job.error);
        try {
            let sealed;
            if (this._writesSealed || indexManager.uniqueReady() !== null) {
                const records = await store.getMany(jobs.map(job => job.id));
                jobs.forEach((job, i) => {
                    try { found(job, records[i]); } catch (e) { job.error = e; }
                });
                sealed = jobs.filter(job => !job.error);
            } else {
                await write(jobs, (job, record) => {
                    discard(job); // of an attempt that was aborted
                    found(job, record);
                    let data = null;
                    if (needsData(job)) {
                        if (this._isSealed(record)) { job.later = true; return null; }
                        try { data = this._unpack(record); } catch (e) { data = unreadable(job, e); }
                    }
                    prepare(job, data);
                    const { meta, plan } = job.draft;
                    if (meta.compressed && !job.deletes || !indexManager.covers(plan) || plan.changes.some(c => c.index.hashed)) {
                        job.later = true;
                        return null;
                    }
                    if (!job.deletes) this._seal(job.draft);
                    return job.draft.record;
                });
                sealed = jobs.filter(job => !job.error && job.later);
            }

            // These take more than one transaction. Someone else may write in between, another tab for
            // instance: a document is only replaced if it is still the one the change was made to.
            while (sealed.length > 0) {
                const waiting = indexManager.uniqueReady();
                if (waiting) await waiting;
                for (const job of sealed) {
                    discard(job);
                    job.basis = job.record;
                    try {
                        prepare(job, needsData(job) ? await this._decode(job.record).catch(e => unreadable(job, e)) : null);
                        if (!job.deletes) await this._sealAsync(job.draft);
                        else await indexManager.hashPlan(job.draft.plan);
                    } catch (e) {
                        job.error = e;
                    }
                }
                sealed = sealed.filter(job => !job.error);
                await write(sealed, (job, record) => {
                    found(job, record);
                    if (!indexManager.covers(job.draft.plan) || !_deepEqual(job.basis, record)) { job.later = true; return null; }
                    return job.draft.record;
                });
                sealed = sealed.filter(job => !job.error && job.later);
            }
        } finally {
            for (const job of jobs) if (job.draft) indexManager.release(job.draft.plan);
        }
        for (const job of all) if (job.error) job.error = _asTransactionError(job.error);
    }

    /** Follow up on a job of _modify() that has been committed. */
    _applied({ id, record, draft }, batch) {
        const sizeOf = ({ packedData }) => (packedData ? packedData.byteLength / 1024 : 0);
        this._indexManager.apply(draft.plan, batch);
        if (draft.record === _DELETE) {
            this._metadata.removeDocument(id, sizeOf(record));
            this._docCache.delete(id);
        } else {
            this._metadata.updateDocument(id, sizeOf(record), sizeOf(draft.record));
            this._docCache.set(id, new _PackedDocument(draft.meta, draft.bytes));
        }
    }

    /** What listeners get to see of a document. */
    _document({ id, created, modified, permanent, compressed, attachments }, data) {
        const doc = new Document({
            _id: id, _created: created, _modified: modified, _permanent: permanent, _attachments: attachments, data
        }, { compressed, encrypted: this.database.isEncrypted }, this._serializer);
        return doc;
    }

    async _saveAttachments(docId, attachments) {
        const prepared = await Promise.all(attachments.map(att => ((att instanceof File || att instanceof Blob)
            ? OPFSUtility.prepareAttachment(att, att.name)
            : att)));
        return this._opfs.saveAttachments(this.database.name, this.name, docId, prepared, `${_generateULID()}_`);
    }

    /**
     * Run `write(files)` with attachments saved. Files are not part of the transaction: they come
     * beside those a document may have, and go again if it is not written.
     * @param {string} docId
     * @param {Array} [attachments] as the caller passed them
     * @param {function(Array<object>|null)} write returns the files that are no longer needed
     */
    async _withAttachments(docId, attachments, write) {
        const files = attachments && attachments.length > 0 ? await this._saveAttachments(docId, attachments) : null;
        let unused = files;
        try {
            unused = await write(files);
        } finally {
            if (unused && unused.length > 0) await this._opfs.deleteFiles(unused);
        }
    }

    // ---- CRUD ----

    add(documentData, options = {}) {
        documentData = this._early(documentData);
        return this._operate(() => this._add(documentData, options));
    }

    async _add(documentData, options) {

        if (options.encrypted && !this.database.isEncrypted) {
            throw new LacertaDBError(
                'Document-level encryption requires database-level encryption. Use getSecureDatabase() to create an encrypted database.',
                'ENCRYPTION_NOT_INITIALIZED'
            );
        }

        if (this._events.has('beforeAdd')) await this._trigger('beforeAdd', documentData);

        const input = Collection._splitInput(documentData);
        const named = options.id || input.id;
        const id = named || _generateULID();
        const now = Date.now();
        const draft = this._draft({
            id, created: now, modified: now,
            permanent: !!options.permanent, compressed: !!options.compressed, attachments: null
        }, input.data, null);
        draft.named = !!named;

        const insert = () => this._withAttachments(id, options.attachments, async files => {
            draft.meta.attachments = files;
            await this._insert([draft]);
            if (draft.error) throw draft.error;
            return null;
        });
        await (named ? this._locks.run([id], insert) : insert());

        if (this._overLimit) await this._freeSpace().catch(e => console.warn('[LacertaDB] Freeing space failed:', e));
        if (this._events.has('afterAdd')) await this._trigger('afterAdd', this._document(draft.meta, input.data));
        return id;
    }

    async get(docId, options = {}) {
        // Document-level cache: return immediately if cached (skips IDB + deserialize)
        const withFiles = !!options.includeAttachments;
        if (this._open && !withFiles) {
            const cached = this._cached(docId);
            if (cached) return this._out(cached);
        }
        return this._operate(() => this._get(docId, withFiles));
    }

    async _get(docId, withFiles) {
        const epoch = this._epoch;
        const record = await this._store.get(docId);
        if (record === undefined) {
            throw new LacertaDBError(`Document with id '${docId}' not found.`, 'DOCUMENT_NOT_FOUND');
        }

        const data = await this._decode(record);
        if (withFiles && record._attachments && record._attachments.length > 0) {
            data._attachments = await this._opfs.getAttachments(record._attachments);
        }
        const output = await this._afterGet(record, data);
        if (withFiles) return output; // transient, not for the cache
        this._remember([output], epoch);
        return this._out(output);
    }

    /** What a read returns for a record, after its listeners have had a look. */
    async _afterGet(record, data) {
        const meta = Collection._metaOf(record);
        if (!this._events.has('afterGet')) return this._output(meta, data);
        const doc = this._document({ ...meta, attachments: record._attachments, compressed: record._compressed }, data);
        await this._trigger('afterGet', doc);
        return doc.objectOutput();
    }

    /**
     * Fetch many documents by id in ONE read transaction (cache hits are not
     * re-read). Missing or unreadable ids are omitted. The documents are those
     * of the cache: see _out().
     * @param {Array<string>} docIds
     * @param {boolean} [fresh] read them all
     * @returns {Promise<Array<object>>}
     */
    async _getMany(docIds, fresh = false) {
        const out = fresh ? new Array(docIds.length).fill(null) : docIds.map(id => this._cached(id));
        const missing = [];
        for (let i = 0; i < out.length; i++) if (!out[i]) missing.push(i);

        if (missing.length > 0) {
            const epoch = this._epoch;
            const records = await this._store.getMany(missing.map(i => docIds[i]));
            let docs = this._decodeAll(records);
            if (docs instanceof Promise) docs = await docs;
            for (let k = 0; k < docs.length; k++) {
                if (docs[k] === null) {
                    if (records[k] === undefined) this._docCache.delete(docIds[missing[k]]); // deleted in another tab
                    continue;
                }
                if (this._events.has('afterGet')) {
                    const { _id, _created, _modified, _permanent, ...data } = docs[k];
                    docs[k] = await this._afterGet(records[k], data);
                }
                out[missing[k]] = docs[k];
            }
            this._remember(docs.filter(Boolean), epoch);
        }
        return missing.length > 0 ? out.filter(Boolean) : out;
    }

    getAll(options = {}) {
        return this._operate(() => this._getAll(options));
    }

    async _getAll(options) {
        const limit = _limitOf(options.limit);

        const out = [];
        for await (const records of this._store.snapshot(limit)) {
            if (records === null) { out.length = 0; continue; }
            let docs = this._decodeAll(records);
            if (docs instanceof Promise) docs = await docs;
            for (const doc of docs) if (doc !== null) out.push(doc);
        }
        return out;
    }

    update(docId, updates, options = {}) {
        updates = this._early(updates);
        return this._operate(() => this._update(docId, updates, options));
    }

    async _update(docId, updates, options) {
        if (this._events.has('beforeUpdate')) await this._trigger('beforeUpdate', {docId, updates});

        const patch = this._snapshot(updates);
        const job = {
            id: docId,
            change: (data, record) => ({
                data: { ...data, ...patch },
                permanent: options.permanent !== undefined ? options.permanent : record._permanent,
                compressed: options.compressed !== undefined ? options.compressed : record._compressed,
                attachments: attachments || record._attachments
            })
        };
        let attachments = null;
        await this._locks.run([docId], () => this._withAttachments(docId, options.attachments, async files => {
            attachments = files;
            await this._modify([job]);
            if (job.error) throw job.error;
            return files && this._ownFiles(docId, job.record._attachments);
        }));

        if (this._events.has('afterUpdate')) await this._trigger('afterUpdate', this._document(job.draft.meta, job.draft.data));
        return docId;
    }

    /** The fields to be updated, as they will be stored: changing the input later has no effect. */
    _snapshot(updates) {
        return this._deserialize(this._serialize(Collection._splitInput(updates).data));
    }

    /**
     * Insert or update a document.
     * If a document with the given id exists, merges updates; otherwise creates it.
     * @param {string} docId
     * @param {object} data
     * @param {object} [options]
     * @returns {Promise<string>} Document ID
     */
    async upsert(docId, data, options = {}) {
        const copy = this._snapshotOf(data); // which is read when it is known whether the document exists
        return this._operate(() => this._upsert(docId, copy, options));
    }

    _snapshotOf(data) {
        return data === null || typeof data !== 'object' ? data : this._deserialize(this._serialize(data));
    }

    async _upsert(docId, data, options) {
        // Whatever is found can change before it is acted on: then the other way has to work
        for (let attempt = 0; ; attempt++) {
            const exists = (attempt === 0 && this._docCache.has(docId)) || await this._store.get(docId) !== undefined;
            try {
                return await (exists ? this._update(docId, data, options) : this._add(data, { ...options, id: docId }));
            } catch (e) {
                const outrun = exists ? e.code === 'DOCUMENT_NOT_FOUND' : _causeOf(e).name === 'ConstraintError';
                if (!outrun || attempt === 5) throw e;
            }
        }
    }

    delete(docId, options = {}) {
        return this._operate(() => this._remove(docId, options));
    }

    async _remove(docId, options) {
        if (this._events.has('beforeDelete')) await this._trigger('beforeDelete', docId);

        const job = this._deletion(docId, options.force);
        await this._locks.run([docId], () => this._delete([job]));
        if (job.error) throw job.error;

        if (this._events.has('afterDelete')) await this._trigger('afterDelete', docId);
    }

    _deletion(id, force) {
        return {
            id,
            deletes: true,
            check(record) {
                if (!record._permanent) return;
                if (!force) {
                    throw new LacertaDBError(
                        'Cannot delete a permanent document. Use options.force = true to force deletion.',
                        'PERMANENT_DOCUMENT_PROTECTION'
                    );
                }
                console.warn(`Force deleting permanent document: ${id}`);
            }
        };
    }

    async _delete(jobs) {
        await this._modify(jobs);
        const documents = jobs.filter(({ record, error }) => !error && record._attachments && record._attachments.length > 0)
            .map(({ id, record }) => ({ id, files: this._ownFiles(id, record._attachments) }))
            .filter(({ files }) => files.length > 0);
        if (documents.length > 0) await this._opfs.deleteFilesOf(this.database.name, this.name, documents);
    }

    /** The files that belong to a document: the entries of an imported one can name those of another. */
    _ownFiles(docId, attachments) {
        const own = `/${this.database.name}/${this.name}/${docId}/`;
        return (attachments || []).filter(({ path }) => path.startsWith(own));
    }

    // ---- Batches ----

    /**
     * Insert many documents in one transaction.
     * @param {Array<object>} documents  `_id` inside a document names it
     * @param {object} [options]
     * @param {boolean} [options.compressed]
     * @param {boolean} [options.permanent]
     * @param {boolean} [options.preserveMeta] honour `_created`/`_modified`/`_permanent`
     *        found in the documents (used by import/restore)
     * @returns {Promise<Array<{success: boolean, id: string, error?: string}>>}
     *          one entry per input document, in order
     */
    batchAdd(documents, options = {}) {
        documents = this._early(documents);
        return this._operate(() => this._batchAdd(documents, options));
    }

    async _batchAdd(documents, options) {
        const startTime = performance.now();
        const now = Date.now();

        const drafts = [];
        const named = [];
        const outcome = documents.map(documentData => {
            let id;
            try {
                const input = Collection._splitInput(documentData, !!options.preserveMeta);
                id = input.id;
                const draft = this._draft({
                    id: id || _generateULID(),
                    created: input.created || now,
                    modified: input.modified || now,
                    permanent: !!(options.permanent !== undefined ? options.permanent : input.permanent),
                    compressed: !!options.compressed,
                    attachments: input.attachments
                }, input.data, null);
                draft.named = id !== undefined;
                if (draft.named) named.push(id);
                drafts.push(draft);
                return draft;
            } catch (e) {
                return { meta: { id }, error: e };
            }
        });
        await this._locks.run(named, () => this._insert(drafts));

        this._record('batchAdd', startTime);
        return outcome.map(({ meta: { id }, error }) => (error
            ? { success: false, id, error: error.message }
            : { success: true, result: id, id }));
    }

    /**
     * Merge changes into many documents in one transaction.
     * @param {Array<{id: string, data: object}>} updates
     * @returns {Promise<Array<{success: boolean, id: string, error?: string}>>}
     *          first the documents that were updated, then those that were not
     */
    batchUpdate(updates, options = {}) {
        updates = this._early(updates);
        return this._operate(() => this._batchUpdate(updates, options));
    }

    async _batchUpdate(updates, options) {
        const startTime = performance.now();

        const jobs = new Map();
        const outcome = updates.map(update => {
            let patch;
            try {
                patch = this._snapshot(update.data || {});
            } catch (e) {
                return { id: update.id, error: e };
            }
            let job = jobs.get(update.id);
            if (job === undefined) {
                const patches = [];
                job = {
                    id: update.id,
                    patches,
                    change: (data, record) => ({
                        data: Object.assign({}, data, ...patches),
                        permanent: options.permanent !== undefined ? options.permanent : record._permanent,
                        compressed: options.compressed !== undefined ? options.compressed : record._compressed,
                        attachments: record._attachments
                    })
                };
                jobs.set(update.id, job);
            }
            job.patches.push(patch);
            return job;
        });
        await this._locks.run([...jobs.keys()], () => this._modify([...jobs.values()]));

        this._record('batchUpdate', startTime);
        return Collection._report(outcome);
    }

    /**
     * Delete many documents in one transaction.
     * @param {Array<string|{id: string, options?: {force: boolean}}>} items
     * @returns {Promise<Array<{success: boolean, id: string, error?: string}>>}
     *          first the documents that were deleted, then those that were not
     */
    batchDelete(items) {
        return this._operate(() => this._batchDelete(items));
    }

    async _batchDelete(items) {
        const startTime = performance.now();

        const jobs = new Map();
        const outcome = items.map(item => {
            const { id, options = {} } = _isPlainObject(item) ? item : { id: item };
            if (!jobs.has(id)) jobs.set(id, this._deletion(id, options.force));
            return jobs.get(id);
        });
        await this._locks.run([...jobs.keys()], () => this._delete([...jobs.values()]));

        this._record('batchDelete', startTime);
        return Collection._report(outcome);
    }

    static _report(outcome) {
        return [
            ...outcome.filter(o => !o.error).map(({ id }) => ({ success: true, result: id, id })),
            ...outcome.filter(o => o.error).map(({ id, error }) => ({ success: false, id, error: error.message }))
        ];
    }

    _record(operation, startTime) {
        if (this._performanceMonitor) this._performanceMonitor.recordOperation(operation, performance.now() - startTime);
    }

    // ---- Queries ----

    query(filter = {}, options = {}) {
        if (!this._open) [filter, options] = [_copyPlain(filter), _copyPlain(options)];
        return this._operate(async () => this._out(await this._query(filter || {}, options || {})));
    }

    /** query() by way of the cache. The result belongs to the cache: see _out(). */
    async _query(filter, options) {
        const startTime = performance.now();

        const cacheKey = _stableCacheKey(filter, options);
        const cached = this._cacheStrategy.get(cacheKey);
        if (cached) {
            if (this._performanceMonitor) this._performanceMonitor.recordCacheHit();
            return cached;
        }
        if (this._performanceMonitor) this._performanceMonitor.recordCacheMiss();

        const epoch = this._epoch;
        const projection = _copyPlain(options.projection);
        let { docs, indexed } = await this._find(_copyPlain(filter), options);
        if (projection) docs = aggregationPipeline.stages.$project(docs, projection);

        this._record(indexed ? 'indexed-query' : 'full-scan-query', startTime);
        if (epoch === this._epoch) this._cacheStrategy.set(cacheKey, docs);
        return docs;
    }

    /**
     * The documents that match a filter, in the order and number the options ask for.
     *
     * Indexes are only asked for candidates. What they find for the conditions of the filter is
     * intersected in memory, then the documents are fetched and checked against the filter, so an
     * index that finds too much never changes the result.
     * @param {object} filter which nobody else changes
     * @param {object} options skip, limit, sort: read before this returns for the first time
     * @returns {Promise<{docs: Array<object>, indexed: boolean}>}
     */
    async _find(filter, options) {
        const skip = options.skip > 0 ? Math.floor(options.skip) : 0;
        const limit = _limitOf(options.limit);
        if (limit === 0) return { docs: [], indexed: false };
        const want = skip + limit;
        const sort = options.sort && Object.keys(options.sort).length > 0 ? options.sort : null;
        const epoch = this._epoch;
        const matches = queryEngine.compile(filter);
        const finish = (docs, indexed) => {
            if (want < docs.length) docs.length = want;
            this._remember(docs, epoch);
            return { docs: skip > 0 ? docs.slice(skip) : docs, indexed };
        };

        const conditions = Collection._conditions(filter);
        // Without a sort order, the first $near of the filter puts the nearest first
        const near = sort !== null ? null
            : conditions.find(({ cond }) => _isPlainObject(cond) && cond.$near && _isGeoPoint(cond.$near.coordinates)) || null;
        const order = sort !== null ? _compileSort(sort) : near !== null ? _compileNear(near.field, near.cond.$near.coordinates) : null;

        const walk = sort !== null && want !== Infinity ? this._sortedIndex(sort, conditions) : null;
        let { ids, ordered, byId, settled } = await this._candidates(conditions, near, walk);
        const total = this._metadata.length;

        // In the order of an index, until there are enough
        if (walk !== null && (ids === null || ids.length > Math.max(100, want * 2))) {
            const docs = await this._walk(walk, ids && new Set(ids), matches, order, want, epoch);
            if (docs !== null) return finish(docs, true);
            if (walk.cond !== undefined) {
                // Another tab may have written. The range on its own, and what is new since the
                // indexes last knew of everything, are still less than the collection.
                ({ ids, ordered, byId, settled } = await this._candidates(conditions, near, null));
                const news = ids === null ? [] : await this._store.idsSince(this._indexManager.heardAt - 5000, 2000);
                if (news === null) {
                    ids = null;
                } else if (news.length > 0) {
                    for (const id of news) this._docCache.delete(id);
                    ids = Array.from(new Set(ids.concat(news))).sort(_btreeCmp);
                    settled = [];
                }
            }
        }

        // One by one, unless that is most of the collection: then reading everything is faster
        if (ids !== null && (ids.length <= 200 || ordered || ids.length < total / 2)) {
            const collector = new _Collector(ordered ? null : order, want);
            const inOrder = ordered ? _orderCheck(order) : _TRUE;
            const rest = Collection._without(filter, settled);
            let step = order === null || ordered ? Math.min(1000, Math.max(50, want * 2)) : 1000;
            let i = 0;
            for (; i < ids.length; i += step, step = Math.min(1000, step * 2)) {
                const docs = await this._getMany(ids.slice(i, i + step), byId);
                if (!inOrder(docs)) break;
                // To look for words in long texts again is slow, but another tab may have changed them
                const check = rest !== null && docs.length > 10 && await this._indexManager.upToDate().catch(() => false) &&
                    this._epoch === epoch ? rest : matches;
                for (const doc of docs) if (check(doc) && collector.add(doc)) return finish(collector.docs(), true);
            }
            if (i >= ids.length) return finish(collector.docs(), true);
        }

        const collector = new _Collector(order, want);
        const first = order === null && want < DocumentStore.PAGE ? (matches === _TRUE ? want : Math.max(100, want * 2)) : undefined;
        for await (const records of this._store.pages(first)) {
            // Pages of a packed collection can hold far more than is needed
            for (let i = 0, step = first || records.length; i < records.length; i += step, step *= 2) {
                let docs = this._decodeAll(records.slice(i, i + step));
                if (docs instanceof Promise) docs = await docs;
                for (const doc of docs) if (doc !== null && matches(doc) && collector.add(doc)) return finish(collector.docs(), false);
            }
        }
        return finish(collector.docs(), false);
    }

    /** What is left to check of a filter when some of its conditions are settled, or null: all of it. */
    static _without(filter, settled) {
        const rest = { ...filter };
        for (const { field, cond } of settled) if (filter[field] === cond) delete rest[field];
        return Object.keys(rest).length < Object.keys(filter).length ? queryEngine.compile(rest) : null;
    }

    /** The conditions on fields that every match has to meet: { field, cond }. */
    static _conditions(filter, out = []) {
        for (const field in filter) {
            const cond = filter[field];
            if (field.charCodeAt(0) !== 36) out.push({ field, cond });
            else if (field === '$and' && Array.isArray(cond)) for (const sub of cond) if (_isPlainObject(sub)) Collection._conditions(sub, out);
        }
        return out;
    }

    /**
     * Ids of the documents that can match, according to the indexes.
     * @param {Array<object>} conditions
     * @param {object|null} near the condition that asks for the nearest first
     * @param {object|null} walk an index that takes care of the range on its field later
     * @returns {Promise<{ids: Array<string>|null, ordered: boolean, byId: boolean, settled: Array<object>}>}
     *          ids: null if no index helps; ordered: they come nearest first; byId: they are from the
     *          filter itself; settled: conditions that all of them meet, unless another tab has written
     */
    async _candidates(conditions, near, walk) {
        const indexManager = this._indexManager;
        const usable = [];
        for (const condition of conditions) {
            const { field, cond } = condition;
            if (field === '_id') {
                const keys = typeof cond === 'string' ? [cond]
                    : _isPlainObject(cond) && typeof cond.$eq === 'string' ? [cond.$eq]
                    : _isPlainObject(cond) && Array.isArray(cond.$in) && cond.$in.every(v => typeof v === 'string') ? Array.from(new Set(cond.$in))
                    : null;
                if (keys !== null) usable.push({ ids: keys, rank: 0 });
                continue;
            }
            for (const [name, index] of indexManager.indexes) {
                if (index.fieldPath !== field || (walk !== null && walk.name === name && walk.cond === cond)) continue;
                if (indexManager.state(name) === 'restoring') await indexManager.whenReady(name); // a decode
                if (!indexManager.isReady(name)) continue; // a scan is cheaper than waiting for one
                const predicate = indexManager.usablePredicate(name, cond);
                if (predicate === null) continue;
                const { $eq, $in, $search } = predicate;
                const ordered = condition === near && index.type === 'geo';
                usable.push({ name, predicate, ordered, condition, rank: ordered ? 1 : $eq !== undefined || $in || $search ? 0 : 2 });
                break;
            }
        }

        // Exact lookups first; ranges, which can cover a large part of an index, only if still worth it
        usable.sort((a, b) => a.rank - b.rank);
        let ids = null;
        let sequence = null;
        let byId = true;
        const settled = [];
        for (const u of usable) {
            if (ids !== null && ids.length <= 20 && u.rank === 2) break;
            const found = u.ids || await indexManager.query(u.name, u.predicate).catch(() => null);
            if (found === null) continue;
            if (!u.ids) byId = false;
            if (u.ordered) sequence = found;
            if (u.predicate && u.predicate.$search && Object.keys(u.condition.cond).length === 1 && !indexManager.mayArray(u.name)) settled.push(u.condition);
            if (ids === null) {
                ids = found;
            } else {
                const [few, many] = ids.length < found.length ? [ids, found] : [found, ids];
                const set = new Set(few);
                ids = many.filter(id => set.has(id));
            }
        }
        if (ids !== null) {
            if (sequence !== null) {
                if (sequence !== ids) { const set = new Set(ids); ids = sequence.filter(id => set.has(id)); }
            } else if (ids.length > 1) {
                // In the order of a scan, which is also the fastest to read them in; and each once
                ids = typeof ids[0] === 'string' ? ids.slice().sort() : ids.slice().sort(_btreeCmp);
                let n = 1;
                for (let i = 1; i < ids.length; i++) if (ids[i] !== ids[n - 1]) ids[n++] = ids[i];
                ids.length = n;
            }
        }
        return { ids, ordered: sequence !== null, byId, settled };
    }

    /** An index that has the documents in the requested order, and the condition it can apply on the way. */
    _sortedIndex(sort, conditions) {
        const fields = Object.keys(sort);
        if (fields.length !== 1) return null;
        const [field] = fields;
        for (const [name, index] of this._indexManager.indexes) {
            if (index.fieldPath !== field || index.type !== 'btree' || index.hashed || !this._indexManager.isReady(name)) continue;
            const data = this._indexManager._indexData.get(name);
            if (data.mayArray) return null;

            let bounds = null;
            let cond;
            for (const c of conditions) {
                if (c.field !== field) continue;
                const usable = this._indexManager.usablePredicate(name, c.cond);
                if (usable && usable.$eq === undefined && !usable.$in) { bounds = usable; cond = c.cond; break; }
            }
            const reverse = sort[field] < 0;
            // Documents without a value are not in the index. They sort first, and never match a range.
            const missing = data.mayMiss && bounds === null;
            if (missing && !reverse) return null;
            return { name, cond, data, reverse, bounds: bounds || {}, missing };
        }
        return null;
    }

    /**
     * Collect matches in the order of an index.
     * @param {object} walk from _sortedIndex()
     * @param {Set<string>|null} among the only documents that can match, if known
     * @returns {Promise<Array<object>|null>} null if this is not the way to go after all
     */
    async _walk({ data, reverse, bounds, missing }, among, matches, order, want, epoch) {
        const budget = among !== null ? Infinity : Math.max(500, this._metadata.length / 5);
        const cursor = data.walk(reverse, bounds);
        const inOrder = _orderCheck(order);
        const seen = new Set();
        const docs = [];
        // The first few are not the first few if another tab has added one that the index does not know
        const upToDate = this._indexManager.upToDate().catch(() => false);
        let fetched = 0;
        let step = Math.min(500, want + 10);
        for (;;) {
            let ids = [];
            while (ids.length < step) {
                let some = data.next(cursor, among !== null ? 1000 : step - ids.length);
                if (some.length === 0) break;
                if (among !== null) some = some.filter(id => among.has(id));
                ids = ids.length > 0 ? ids.concat(some) : some;
            }
            if (ids.length === 0) return missing || !await upToDate ? null : docs;

            for (let i = 0; i < ids.length; i += step, step = Math.min(500, step * 2)) {
                const chunk = ids.slice(i, i + step);
                const found = await this._getMany(chunk);
                if (this._epoch !== epoch) return null; // the index has moved on
                fetched += chunk.length;
                for (const id of chunk) seen.add(id);
                if (seen.size < fetched || !inOrder(found)) return null; // another tab has changed some of them
                for (const doc of found) if (matches(doc) && docs.push(doc) >= want) return await upToDate ? docs : null;
                if (fetched > budget) return null;
            }
        }
    }

    async aggregate(pipeline) {
        const startTime = performance.now();
        pipeline = _copyPlain(pipeline);

        // What the pipeline begins with is a query: an index can help, and less has to be kept
        const nameOf = stage => (stage ? Object.keys(stage)[0] : undefined);
        const filters = [];
        const options = {};
        let i = 0;
        while (nameOf(pipeline[i]) === '$match') filters.push(pipeline[i++].$match);
        if (nameOf(pipeline[i]) === '$sort') options.sort = pipeline[i++].$sort;
        if (nameOf(pipeline[i]) === '$skip' && pipeline[i].$skip > 0) options.skip = pipeline[i++].$skip;
        if (nameOf(pipeline[i]) === '$limit' && pipeline[i].$limit >= 1) options.limit = pipeline[i++].$limit;
        const rest = pipeline.slice(i);

        const filter = filters.length === 1 ? filters[0] : filters.length > 1 ? { $and: filters } : {};
        // The rest is not part of the operation: a $lookup is one of another collection, or of this one
        let docs = await this._operate(async () => (filters.length > 0 ? this._query(filter, options) : (await this._find(filter, options)).docs));

        // The documents belong to the cache. Those of a $lookup do not and can be many times over in
        // the result, so then it is the input that is copied.
        const joins = rest.some(stage => nameOf(stage) === '$lookup');
        if (joins) docs = this._out(docs);
        const result = await aggregationPipeline.execute(docs, rest, this.database);
        this._record('aggregate', startTime);
        return joins ? result : this._out(result);
    }

    // ---- Space ----

    get _overLimit() {
        return this._settings.sizeLimitKB !== Infinity && this._metadata.sizeKB > this._settings.bufferLimitKB;
    }

    /**
     * Evict the oldest non-permanent documents until the collection is under
     * 80% of the buffer limit. Candidates come straight from the IDB 'modified'
     * index, so a stale in-memory catalogue can no longer make this spin.
     * Concurrent calls (interval + write path) share one run.
     */
    _freeSpace() {
        if (this._freeing) return this._freeing;
        this._freeing = (async () => {
            for (;;) {
                const excess = this._metadata.sizeKB - this._settings.bufferLimitKB * 0.8;
                if (!(excess > 0)) break;
                const oldest = await this._store.oldest(excess * 1024);
                if (oldest.length === 0) break;
                const outcome = await this._batchDelete(oldest);
                if (!outcome.some(r => r.success)) break; // nothing deletable — stop rather than loop
            }
        })().finally(() => { this._freeing = null; });
        return this._freeing;
    }

    // ---- Events ----

    on(event, callback) {
        if (!this._events.has(event)) this._events.set(event, []);
        this._events.get(event).push({ callback }); // an object for each: see _leave()
    }

    off(event, callback) {
        if (!this._events.has(event)) return;
        this._keepListeners(event, l => l.callback !== callback);
    }

    _keepListeners(event, test) {
        const listeners = this._events.get(event).filter(test);
        if (listeners.length > 0) this._events.set(event, listeners); else this._events.delete(event);
    }

    async _trigger(event, data) {
        const listeners = this._events.get(event);
        if (!listeners || listeners.length === 0) return;
        const afterCommit = event.startsWith('after');
        // A listener can wait for close() or the like, which would wait for this operation
        this._ended();
        try {
            for (const { callback } of listeners) {
                if (afterCommit) {
                    // The write is already committed: a failing observer must not
                    // make the caller believe it wasn't.
                    try {
                        await callback(data);
                    } catch (e) {
                        console.warn(`[LacertaDB] '${event}' listener failed:`, e);
                    }
                } else {
                    await callback(data); // before* hooks may veto by throwing
                }
            }
        } finally {
            if (this._leaving !== null) await this._leaving.catch(() => {});
            this._active++;
        }
        if (afterCommit || this._open) return;
        if (this.database._closing) throw this.database._closedError();
        await this._prepare();
    }

    // ---- Lifecycle ----

    clearCache() {
        this._cacheStrategy.clear();
        this._docCache.clear();
    }

    clear(options = {}) {
        return this._operate(() => this._clear(options));
    }

    async _clear(options) {

        if (options.force) {
            await this._store.write([{ kind: 'clear' }], () => {
                this._outdate();
                this._docCache.clear();
                this._metadata.reset();
                this._indexManager.reset();
            });
            this.database.metadata.setCollection(this._metadata);
        } else {
            const ids = [];
            for await (const records of this._store.pages()) {
                for (const { _id, _permanent } of records) if (!_permanent && !_isLegacyIndexRecord(_id)) ids.push(_id);
            }
            await this._batchDelete(ids);
        }
        this._startCleanup();
    }

    /** Evict documents from time to time, if there is a limit. */
    _startCleanup() {
        clearInterval(this._cleanupInterval);
        this._cleanupInterval = null;
        if (!(this._settings.freeSpaceEvery > 0) || this._settings.sizeLimitKB === Infinity) return;
        this._cleanupInterval = setInterval(() => {
            if (this._open) this._operate(() => this._freeSpace()).catch(() => {});
        }, this._settings.freeSpaceEvery);
    }

    /**
     * Force every pending write (documents, metadata, index data) to storage.
     * @returns {Promise<void>}
     */
    async flush() {
        if (this._leaving !== null) return this._leaving.catch(() => {});
        if (!this._initialized) return undefined;
        return this._operate(async () => {
            await this._store.settled(); // writes under way still change the other two
            await Promise.all([this._metadata.flush(), this._indexManager.flushPersistence()]);
        });
    }

    /**
     * Tear down timers and caches, flushing what is still pending. Never
     * deletes data. The next operation starts the collection again.
     * @param {boolean} [flush=true]
     * @returns {Promise<void>}
     */
    async destroy(flush = true) {
        await this._leave(flush).catch(() => {});
    }

    /** @private For _leave() */
    async _shutDown(flush) {
        const { _metadata: metadata, _indexManager: indexManager } = this;
        clearInterval(this._cleanupInterval);
        this._cleanupInterval = null;
        try {
            if (metadata && flush) await metadata.flush();
        } finally {
            if (metadata) {
                metadata.destroy();
                if (metadata._persisting) await metadata._persisting;
            }
            await indexManager.destroy(flush);
            this._cacheStrategy.destroy();
            this._docCache.clear();
        }
    }
}

/** By database: how many requests to open or delete it another tab blocks, which does not give up its connection. */
const _blocked = new Map();

/**
 * Give up a request to open or delete a database if another tab blocks it, or one of this tab before
 * it: then it hears nothing. If it has to wait for something else, such as the moving of documents,
 * that is fine. A request can't be withdrawn, so it is still carried out one day.
 * @param {IDBOpenDBRequest} request
 * @param {string} dbName
 * @param {function()} giveUp
 * @returns {function()} to be called when the request has its turn
 */
function _limitWaiting(request, dbName, giveUp) {
    let blocked = false;
    const mark = now => {
        if (now === blocked) return;
        blocked = now;
        _blocked.set(dbName, (_blocked.get(dbName) || 0) + (now ? 1 : -1));
    };
    const timer = setInterval(() => {
        if (!(_blocked.get(dbName) > 0)) return;
        clearInterval(timer);
        giveUp();
    }, Database.BLOCKED_MS);
    request.onblocked = () => mark(true);
    return () => {
        clearInterval(timer);
        mark(false);
    };
}

class Database {
    /**
     * @param {string} name
     * @param {PerformanceMonitor} performanceMonitor
     * @param {TurboSerial} serializer
     * @param {TurboBase64} base64
     * @param {object} [options]
     * @param {Array<string|{name: string, packed?: boolean}>} [options.collections] collections to
     *        declare up front so their object stores are created by the first open instead of one
     *        version bump each
     */
    constructor(name, performanceMonitor, serializer, base64, options = {}) {
        this.name = name;
        this._collections = new Map();
        this._handles = new Map(); // every collection there has been, by name: see _adoptCollection()
        this._metadata = null;
        this._settings = null;
        this._quickStore = null;
        this._performanceMonitor = performanceMonitor;
        this._serializer = serializer;
        this._base64 = base64;

        // Consolidated IDB connection (one per Database, not per Collection)
        this._db = null;
        this._idbVersion = 0;
        this._knownStores = new Set();
        this._toPack = new Set(); // names of collections that are to have their documents in _Pages
        this._declaredCollections = [];
        this._declare(options.collections);
        this._cloneResults = options.cloneResults !== false;
        this._ensureStorePromise = null;
        this._openPromise = null;
        this._connect = task => this._withConnection(task); // for those who write now and then
        this._idbVersionKey = `lacertadb_${name}_idb_version`;
        this._idbStoresKey = `lacertadb_${name}_idb_stores`;

        // Lifecycle
        this._initialized = false;
        this._initPromise = null;
        this._predecessor = options.predecessor || null; // promise: what init() has to wait for
        this._closing = null;      // promise of close()
        this._clearing = null;     // promise of clearAll()
        this._closed = false;
        this._deleted = false;     // by another tab
        this._identity = null;     // tells the database from a later one with the same name

        // Database-level encryption
        this._encryption = null;
    }

    static _checkName(name) {
        if (_Pages.collectionOf(name) === name) return;
        throw new LacertaDBError(`'${name}' can't be the name of a collection`, 'INVALID_NAME');
    }

    /** How long to wait for other tabs to give up their connections. Those of 0.15 and later take milliseconds. */
    static get BLOCKED_MS() { return 5000; }

    /** @private Take note of what the `collections` option says. */
    _declare(collections) {
        for (const entry of Array.isArray(collections) ? collections : []) {
            const { name, packed } = typeof entry === 'object' && entry !== null ? entry : { name: entry };
            if (!this._declaredCollections.includes(name)) this._declaredCollections.push(name);
            this._knownStores.add(name);
            if (packed) this._toPack.add(name);
        }
    }

    get collections() {
        return this._collections;
    }

    get metadata() {
        return this._metadata;
    }

    get settings() {
        return this._settings;
    }

    get quickStore() {
        return this._quickStore;
    }

    get performanceMonitor() {
        return this._performanceMonitor;
    }

    get encryption() {
        return this._encryption;
    }

    get isEncrypted() {
        return !!this._encryption;
    }

    get initialized() {
        return this._initialized;
    }

    get closed() {
        return this._closed;
    }

    /**
     * Open or reuse the consolidated IDB connection.
     * All collections share this single connection.
     * @returns {Promise<IDBDatabase>}
     */
    async _getConnection() {
        if (this._db) return this._db;

        // Load known version and stores from localStorage (a hint only — the
        // open below adopts whatever version IDB actually has).
        try {
            this._idbVersion = parseInt(_lsGet(this._idbVersionKey), 10) || 1;
            const storedStores = _lsGet(this._idbStoresKey);
            if (storedStores) {
                const decoded = this._base64.decode(storedStores);
                const list = this._serializer.deserialize(decoded);
                // They may be those of a database that has been deleted. What is packed, only the database itself tells
                for (const name of list) if (_Pages.collectionOf(name) === name) this._knownStores.add(name);
            }
        } catch (_) {
            this._idbVersion = this._idbVersion || 1;
        }

        this._db = await this._openIDB(this._idbVersion);
        return this._db;
    }

    /** The open connection, reopened if it was given up. Throws once the database is closed for good. */
    _ensureOpen() {
        if (this._db) return Promise.resolve(this._db);
        // Being replaced by one with more object stores
        if (this._ensureStorePromise) return this._ensureStorePromise.catch(() => {}).then(() => this._ensureOpen());
        if (this._closed) return Promise.reject(this._closedError());
        if (!this._openPromise) {
            this._openPromise = this._openIDB(this._idbVersion).then(db => {
                this._db = db;
                this._openPromise = null;
                return db;
            }, e => {
                this._openPromise = null;
                throw e;
            });
        }
        return this._openPromise;
    }

    /**
     * Run `task(connection)`, again if the connection or the moment turns out to be the problem.
     * Whoever begins a transaction has to do it here: a connection can be given up at any time.
     */
    async _withConnection(task) {
        for (let left = 2; ; left--) {
            if (this._closed) throw this._closedError();
            const db = this._db || await this._ensureOpen();
            try {
                return await task(db);
            } catch (e) {
                if (_causeOf(e).name === 'InvalidStateError' && this._db === db) {
                    this._db = null; // the next operation opens another
                    db.close();
                }
                if (left === 0 || !_isTransient(e)) throw e;
                await _sleep((2 - left) * 100);
            }
        }
    }

    _closedError() {
        return new LacertaDBError(
            `Database '${this.name}' ${this._deleted ? 'was deleted in another tab' : 'is closed'}`, 'DATABASE_CLOSED'
        );
    }

    /**
     * Another tab has deleted the database. What is held here of it is void, and none of it must
     * bring the database back: getDatabase() starts over with a new one.
     */
    _onDeleted() {
        if (this._closed) return;
        this._deleted = true;
        this._closed = true; // a close() under way must not write to the new one either
        if (this._db) this._db.close();
        this._db = null;
        this.close({ flush: false }).catch(() => {});
    }

    /**
     * @private Open IDB at a specific version (or at its current version when
     * `version` is undefined). Creates __meta and every known store on upgrade.
     */
    _openIDB(version) {
        const dbName = `lacertadb_${this.name}`;
        let deleted = false;
        let moving = []; // the collections whose documents are being moved into pages

        const attempt = (v) => new Promise((resolve, reject) => {
            const request = v === undefined ? indexedDB.open(dbName) : indexedDB.open(dbName, v);
            let settled = false;
            const proceed = _limitWaiting(request, dbName, () => {
                settled = true;
                reject(new LacertaDBError(
                    'Database open blocked: another tab holds an older version of this database',
                    'DATABASE_OPEN_BLOCKED'
                ));
            });
            const settle = () => {
                proceed();
                if (settled) return false; // we already gave up
                settled = true;
                return true;
            };

            request.onerror = () => { if (settle()) reject(request.error || new Error('Failed to open database')); };
            request.onsuccess = () => { if (settle()) resolve(request.result); else request.result.close(); };
            request.onupgradeneeded = event => {
                proceed();
                const { result: db, transaction: tx } = request;
                const abandon = () => {
                    deleted = true;
                    tx.abort(); // leaves nothing behind
                };
                if (event.oldVersion === 0 && (this._identity !== null || this._closed)) return abandon();
                // Always ensure __meta store exists for metadata persistence
                if (!db.objectStoreNames.contains('__meta')) {
                    db.createObjectStore('__meta', { keyPath: '_id' }).put(this._newIdentity());
                }
                const create = () => {
                    moving = [];
                    for (const storeName of this._missingStores(db)) {
                        const store = db.createObjectStore(storeName, { keyPath: '_id' });
                        store.createIndex('modified', '_modified', { unique: false });
                        const former = _Pages.collectionOf(storeName);
                        if (former !== storeName && db.objectStoreNames.contains(former)) {
                            moving.push(former);
                            _Pages.move(tx.objectStore(former), store, () => db.deleteObjectStore(former));
                        }
                    }
                };
                if (this._identity === null) return create();
                // The version may be from one that has been deleted since, and nothing must be moved in the new one
                tx.objectStore('__meta').get(this._identityKey).onsuccess = event => {
                    if (this._isOurs(event.target.result)) create(); else abandon();
                };
            };
        });

        return attempt(version).catch(err => {
            if (err && err.name === 'VersionError') {
                // Our recorded version is stale (localStorage lost, or another tab
                // upgraded). Open at whatever version IDB has and adopt it.
                return attempt(undefined);
            }
            throw err;
        }).then(async db => {
            if (!this._closed && await this._adoptConnection(db)) return this._openIDB(undefined);
            if (this._closed) {
                db.close();
                throw this._closedError();
            }
            return db;
        }, err => {
            if (deleted) {
                this._onDeleted();
                throw this._closedError();
            }
            if (moving.length > 0) {
                // There may be no space for it. They work as they are, too.
                console.warn(`[LacertaDB] Packing ${moving.join(', ')} failed:`, err);
                for (const name of moving) this._toPack.delete(name);
                return this._openIDB(version);
            }
            throw err instanceof LacertaDBError ? err : new LacertaDBError(
                'Failed to open database', 'DATABASE_OPEN_FAILED', err
            );
        });
    }

    get _identityKey() { return `identity_${this.name}`; }

    /** Whether a database is still the one we have opened: another tab may have deleted that, and created a new one. */
    _isOurs(record) { return !!record && record.identity === this._identity; }

    _newIdentity() { return { _id: this._identityKey, identity: _generateULID() }; }

    /** @private Give a database from before 0.17 an identity, unless another tab has just done so. */
    async _identify() {
        let record = this._newIdentity();
        await this._withConnection(db => {
            const tx = db.transaction('__meta', 'readwrite');
            const store = tx.objectStore('__meta');
            store.get(record._id).onsuccess = event => {
                if (event.target.result) record = event.target.result; else store.put(record);
            };
            return _committed(tx);
        });
        return record;
    }

    /**
     * @private Record the real schema state and install close/versionchange handlers
     * @returns {Promise<boolean>} whether the connection had to be given up right away
     */
    async _adoptConnection(db) {
        let lost = false;
        db.onversionchange = event => {
            // Another tab needs a version bump/delete. Release the connection so
            // it isn't blocked; after a version bump the next operation reopens.
            lost = true;
            db.close();
            if (this._db === db) this._db = null;
            if (event.newVersion === null) this._onDeleted();
            _emit('lacertadb:versionchange', { db: this.name });
        };
        db.onclose = () => {
            lost = true;
            if (this._db === db) this._db = null;
        };

        if (this._identity !== null) {
            const record = await Database._readMeta(db, this._identityKey).catch(e => { if (!lost) throw e; });
            if (!lost && !this._closed && !this._isOurs(record)) this._onDeleted();
            if (this._closed) return lost;
        }

        this._idbVersion = db.version;
        const has = name => db.objectStoreNames.contains(name);
        for (const name of db.objectStoreNames) if (name !== '__meta') this._knownStores.add(name);
        for (const name of this._knownStores) { // what was known of a former database may be wrong
            if (!has(name) && _Pages.collectionOf(name) !== name) this._knownStores.delete(name);
        }
        this._persistSchemaHint();
        return lost;
    }

    /** @private localStorage copy of version + store list (a fast-path hint for the next open) */
    _persistSchemaHint() {
        _lsSet(this._idbVersionKey, String(this._idbVersion));
        try {
            // Older versions would create those of _Pages, too, if the database had been deleted
            const names = Array.from(this._knownStores).filter(name => _Pages.collectionOf(name) === name);
            const serialized = this._serializer.serializeView(names);
            _lsSet(this._idbStoresKey, this._base64.encode(serialized));
        } catch (_) { /* best effort */ }
    }

    /** @private */
    _isPacked(collectionName) {
        return this._toPack.has(collectionName) || this._knownStores.has(_Pages.storeName(collectionName));
    }

    /**
     * Names of the object stores to be created. A collection has either one with its name or, once its
     * documents are in _Pages, one for those. It only gets the latter besides the former if somebody asks.
     * @private
     */
    _missingStores(db) {
        const has = name => db.objectStoreNames.contains(name);
        const missing = new Set();
        for (const name of new Set([...Array.from(this._knownStores, _Pages.collectionOf), ...this._toPack])) {
            const packed = _Pages.storeName(name);
            if (name === '__meta' ? has(name) : has(packed) || (has(name) && !this._toPack.has(name))) continue;
            missing.add(name !== '__meta' && this._isPacked(name) ? packed : name);
        }
        return Array.from(missing);
    }

    /**
     * Ensure the object store of a collection exists, in the layout that was asked for. Stores asked
     * for at the same time are created by a single IDB version bump.
     * @param {string} name
     * @returns {Promise<void>}
     */
    async _ensureStore(name) {
        this._knownStores.add(name);
        for (;;) {
            const missing = this._missingStores(await this._ensureOpen());
            if (!missing.some(storeName => _Pages.collectionOf(storeName) === name)) return;
            if (!this._ensureStorePromise) {
                this._ensureStorePromise = this._createStores().finally(() => { this._ensureStorePromise = null; });
            }
            await this._ensureStorePromise;
        }
    }

    /** @private Reopen the connection with a new version, which creates every known store that is missing. */
    async _createStores() {
        // If another tab bumped the version meanwhile, the open adopts its
        // version and we bump again from there. Several tabs may be at it.
        for (let attempt = 0; attempt < 20; attempt++) {
            const nextVersion = this._idbVersion + 1;
            if (this._db) {
                this._db.close(); // once the transactions under way are done
                this._db = null;
            }
            const db = await this._openIDB(nextVersion);
            this._db = db;
            if (this._missingStores(db).length === 0) return;
        }
        throw new LacertaDBError('Could not create object stores', 'STORE_CREATE_FAILED');
    }

    /**
     * Initialize once. Concurrent callers share the in-flight promise.
     * @param {object} [options]
     * @param {string} [options.pin] enable database-level encryption
     * @param {Array<string|{name: string, packed?: boolean}>} [options.collections] collections to declare
     * @returns {Promise<Database>}
     */
    init(options = {}) {
        if (this._initialized) return Promise.resolve(this);
        if (this._closed) return Promise.reject(this._closedError());
        if (!this._initPromise) {
            this._initPromise = this._init(options).then(() => {
                this._initialized = true;
                return this;
            }, e => {
                this._initPromise = null;
                throw e;
            });
        }
        return this._initPromise;
    }

    async _init(options) {
        if (this._predecessor) await this._predecessor;
        if (this._closed) throw this._closedError();
        this._declare(options.collections);
        this._declaredCollections.forEach(Database._checkName);

        let encryptionPromise = null;
        try {
            // Open the consolidated IDB connection first (needed for metadata IDB persistence)
            await this._getConnection();

            // Ensure __meta store exists
            if (!this._db.objectStoreNames.contains('__meta')) {
                await this._ensureStore('__meta');
            }

            // One transaction for every database-level record
            const read = () => this._withConnection(db => Database._metaRead(db, [
                { key: `dbmeta_${this.name}` },
                { key: `settings_${this.name}` },
                { key: `quickstore_${this.name}` },
                { key: `encmeta_${this.name}` },
                { key: this._identityKey },
                { range: [`collmeta_${this.name}_`, `collmeta_${this.name}_\uffff`] }
            ]));
            let records = await read();
            if (records[4] === null) {
                this._identity = (await this._identify()).identity;
                records = await read(); // another tab may have deleted it in between, and this is a new one
            }
            const [dbmetaRecord, settingsRecord, quickRecord, encRecord, { identity }, collRecords] = records;
            this._identity = identity;

            // Key derivation (PBKDF2, hundreds of ms) only needs the salt: start it
            // now so it overlaps the rest of init instead of following it.
            if (options.pin) {
                encryptionPromise = this._initializeEncryption(options.pin, options.salt, options.encryptionConfig, encRecord);
                encryptionPromise.catch(() => {}); // observed below; avoid an unhandled rejection meanwhile
            }

            this._metadata = DatabaseMetadata.fromRecord(this.name, dbmetaRecord, this._serializer, this._base64, this._connect);
            this._metadata.adopt(collRecords);
            this._settings = Settings.fromRecord(this.name, settingsRecord, this._serializer, this._base64, this._connect);
            this._quickStore = new QuickStore(this.name, this._serializer, this._base64, this._connect);
            this._quickStore.hydrate(quickRecord);

            // Migrate old per-collection databases if they exist
            await this._migrateOldDatabases();

            // Declared collections: registered now (lazy init). A fresh database
            // created their stores in the first open; an existing one gets a
            // single batched version bump for whatever is missing.
            for (const name of this._declaredCollections) {
                if (!this._collections.has(name)) this._registerCollection(name);
            }
            for (const name of this._declaredCollections) await this._ensureStore(name);

            if (encryptionPromise) {
                await encryptionPromise;
            }
        } catch (e) {
            if (encryptionPromise) await encryptionPromise.catch(() => {});
            throw e;
        }
    }

    // ---- __meta store access ----

    /**
     * Read several __meta records in ONE readonly transaction.
     * @param {IDBDatabase} db
     * @param {Array<{key?: string, range?: [string, string], count?: [string, string]}>} requests
     * @returns {Promise<Array<object|Array<object>|number|null>>} one entry per request: the record
     *          (or null) for `key`, the array of records for `range`, their number for `count`
     */
    static _metaRead(db, requests) {
        return new Promise((resolve, reject) => {
            const results = requests.map(r => (r.range ? [] : r.count ? 0 : null));
            if (!db || !db.objectStoreNames.contains('__meta')) return resolve(results);
            let tx;
            try {
                tx = db.transaction('__meta', 'readonly');
            } catch (e) {
                return reject(new LacertaDBError('Metadata read failed', 'META_READ_FAILED', e));
            }
            const store = tx.objectStore('__meta');
            requests.forEach((r, i) => {
                const req = r.range ? store.getAll(IDBKeyRange.bound(...r.range))
                    : r.count ? store.count(IDBKeyRange.bound(...r.count))
                    : store.get(r.key);
                req.onsuccess = () => { if (req.result !== undefined) results[i] = req.result; };
            });
            tx.oncomplete = () => resolve(results);
            tx.onerror = () => reject(new LacertaDBError('Metadata read failed', 'META_READ_FAILED', tx.error));
            tx.onabort = () => reject(new LacertaDBError('Metadata read aborted', 'META_READ_ABORTED', tx.error));
        });
    }

    /**
     * Read a metadata entry from the __meta IDB store.
     * Resolves null when absent; REJECTS on failure (a failed read is not "empty").
     * @param {IDBDatabase} db
     * @param {string} key
     * @returns {Promise<*>}
     */
    static async _readMeta(db, key) {
        const [record] = await Database._metaRead(db, [{ key }]);
        return record;
    }

    /**
     * Write several records to the __meta store in ONE transaction. Each record
     * must carry its own `_id`. Resolves on transaction complete; rejects on
     * any failure.
     * @param {IDBDatabase} db
     * @param {Array<object>} records
     * @returns {Promise<void>}
     */
    static _writeMetaMany(db, records) {
        return new Promise((resolve, reject) => {
            if (!db || !db.objectStoreNames.contains('__meta')) {
                return reject(new LacertaDBError('Metadata store unavailable', 'META_STORE_MISSING'));
            }
            let tx;
            try {
                tx = db.transaction('__meta', 'readwrite');
                const store = tx.objectStore('__meta');
                for (const record of records) store.put(record);
                if (tx.commit) tx.commit();
            } catch (e) {
                return reject(new LacertaDBError('Metadata write failed', 'META_WRITE_FAILED', e));
            }
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(new LacertaDBError('Metadata write failed', 'META_WRITE_FAILED', tx.error));
            tx.onabort = () => reject(new LacertaDBError('Metadata write aborted', 'META_WRITE_ABORTED', tx.error));
        });
    }

    /**
     * Write a metadata entry to the __meta IDB store.
     * @param {IDBDatabase} db
     * @param {string} key
     * @param {*} data - body; `_id` is set to key
     * @returns {Promise<void>} resolves once the transaction has committed; rejects on failure
     */
    static _writeMeta(db, key, data) {
        return Database._writeMetaMany(db, [{ ...data, _id: key }]);
    }

    // ---- Encryption ----

    /**
     * The salt and wrapped master key live in the __meta store of the same IDB
     * database as the data they protect (record `encmeta_<db>`), with a
     * localStorage copy as a secondary. Before 0.15 localStorage was the only
     * copy: clearing it made every encrypted document unrecoverable.
     * @private
     */
    async _initializeEncryption(pin, salt = null, config = {}, encRecord = null) {
        const encMetaKey = `lacertadb_${this.name}_encryption`;
        let existingMetadata = null;
        let source = null;

        const bytes = _metaBytes(encRecord, this._base64);
        if (bytes) {
            existingMetadata = this._serializer.deserialize(bytes);
            source = 'idb';
        } else {
            const stored = _lsGet(encMetaKey);
            if (stored) {
                existingMetadata = this._serializer.deserialize(this._base64.decode(stored));
                source = 'localStorage';
            }
        }

        const encryption = new SecureDatabaseEncryption(config, this._serializer, this._base64);
        const newMeta = await encryption.initialize(pin, existingMetadata);
        this._encryption = encryption;

        if (!existingMetadata) {
            await this._persistEncryptionMeta(newMeta);
        } else if (source === 'localStorage') {
            await this._persistEncryptionMeta(existingMetadata); // migrate the copy into IDB
        }
    }

    /** @private IDB copy is required; the localStorage copy is best effort. */
    async _persistEncryptionMeta(meta) {
        const serialized = this._serializer.serialize(meta);
        await this._withConnection(db => Database._writeMeta(db, `encmeta_${this.name}`, { bytes: serialized }));
        _lsSet(`lacertadb_${this.name}_encryption`, this._base64.encode(serialized));
    }

    async changePin(oldPin, newPin) {
        if (!this._encryption) {
            throw new LacertaDBError('Database is not encrypted', 'DATABASE_NOT_ENCRYPTED');
        }

        const newMeta = await this._encryption.changePin(oldPin, newPin);
        await this._persistEncryptionMeta(newMeta);
        return true;
    }

    async storePrivateKey(keyName, privateKey, additionalAuth = '') {
        if (!this._encryption) {
            throw new LacertaDBError('Database must be encrypted to store private keys', 'DATABASE_NOT_ENCRYPTED');
        }

        const encryptedKey = await this._encryption.encryptPrivateKey(
            privateKey,
            additionalAuth
        );

        let keyStore = await this.getCollection('__private_keys__').catch(() => null);
        if (!keyStore) {
            keyStore = await this.createCollection('__private_keys__');
        }

        // upsert: re-storing a key replaces it instead of failing on the duplicate id
        await keyStore.upsert(keyName, {
            name: keyName,
            key: encryptedKey,
            createdAt: Date.now()
        }, {
            permanent: true
        });

        return true;
    }

    async getPrivateKey(keyName, additionalAuth = '') {
        if (!this._encryption) {
            throw new LacertaDBError('Database must be encrypted to retrieve private keys', 'DATABASE_NOT_ENCRYPTED');
        }

        const keyStore = await this.getCollection('__private_keys__');
        const doc = await keyStore.get(keyName);

        if (!doc) {
            throw new LacertaDBError(`Private key '${keyName}' not found`, 'PRIVATE_KEY_NOT_FOUND');
        }

        return await this._encryption.decryptPrivateKey(doc.key, additionalAuth);
    }

    // ---- Collections ----

    /** @private Create the in-memory handle and catalogue entry (no init, no IDB) */
    _registerCollection(name, options) {
        if (!this._metadata.collections[name]) Database._checkName(name);
        if (options && options.packed) this._toPack.add(name);
        const collection = this._handles.get(name) || new Collection(name, this);
        this._adoptCollection(collection);
        collection._declared = true;
        if (!this._metadata.collections[name]) this._listCollection(name);
        return collection;
    }

    /**
     * There is one Collection for a name, whose indexes know of every write in this tab. Someone may
     * still hold on to it after it was dropped: it becomes part of the database again when it is used.
     * @private
     */
    _adoptCollection(collection, admitted = false) {
        if (admitted ? this._closed : this._closing) throw this._closedError();
        const { name } = collection;
        this._handles.set(name, collection);
        this._collections.set(name, collection);
        return collection;
    }

    /** @private An entry without documents in the catalogue. The first write makes one, too. */
    _listCollection(name) {
        this._metadata.setCollection(new CollectionMetadata(
            name, {}, this._serializer, this._base64, this.name, this._connect
        ));
    }

    /**
     * @param {string} name
     * @param {object} [options]
     * @param {boolean} [options.packed] keep many documents in each record of IndexedDB. Scans, and batches
     *        of documents with neighbouring ids, get faster; what concerns a single document, or some that
     *        are scattered over the collection, slower. Existing documents are moved, which takes twice
     *        their space for a while. If that fails, they stay where they are. Otherwise there is no way
     *        back: the collection stays like that, with or without this option, even when it is dropped.
     * @returns {Promise<Collection>}
     */
    async createCollection(name, options) {
        const existing = this._collections.get(name);
        if (existing && existing._declared) {
            throw new LacertaDBError(`Collection '${name}' already exists.`, 'COLLECTION_EXISTS');
        }

        // Register first so a concurrent getCollection() shares this handle
        const collection = this._registerCollection(name, options);

        // Ensure the object store exists in the consolidated IDB
        await this._ensureStore(name);
        return collection;
    }

    /**
     * Get an initialized collection. Concurrent callers share one handle and
     * one init.
     * @param {string} name
     * @returns {Promise<Collection>}
     */
    async getCollection(name) {
        let collection = this._collections.get(name);
        if (!collection || !collection._declared) {
            if (this._closing) throw this._closedError();
            if (!this._metadata.collections[name] || (collection && collection._leaving !== null)) {
                throw new LacertaDBError(`Collection '${name}' not found.`, 'COLLECTION_NOT_FOUND');
            }
            collection = this._registerCollection(name);
        }
        return collection.init();
    }

    /**
     * Ensure a collection handle exists in memory without triggering init().
     * The object store is created by the next _ensureStore or IDB open.
     * The collection will lazy-init on first actual operation.
     * @param {string} name
     * @param {object} [options]
     * @param {boolean} [options.packed] see createCollection()
     * @returns {Collection}
     */
    ensureCollection(name, options) {
        let collection = this._collections.get(name);
        if (!collection || !collection._declared) {
            collection = this._registerCollection(name);
            // Mark store as known — persisted so a warm start creates all stores in one shot
            if (!this._knownStores.has(name)) {
                this._knownStores.add(name);
                this._persistSchemaHint();
            }
        }
        if (options && options.packed) {
            this._toPack.add(name);
            if (collection._initialized || collection._initPromise) { // or that will do it
                this._ensureStore(name).catch(e => console.warn(`[LacertaDB] Packing ${name} failed:`, e));
            }
        }
        return collection;
    }

    async dropCollection(name) {
        if (this._closing) throw this._closedError();
        return this._dropCollection(name);
    }

    async _dropCollection(name) {
        // By way of the Collection, even if there was none so far: its users have to wait for this
        const collection = this._handles.get(name) || new Collection(name, this);
        this._handles.set(name, collection);
        collection._pendingIndexes = [];
        collection._declared = false;
        this._toPack.delete(name);
        await collection._leave(false, () => this._eraseCollection(name));

        const legacy = await this._openLegacy(name).catch(() => null);
        if (legacy) await this._deleteLegacy(legacy);
    }

    /**
     * Delete the documents of a collection, and what is stored about it: that would bring back wrong
     * counts and old indexes with the next collection of that name. The object store stays, as
     * deleting it takes a version bump, and an empty one costs nothing.
     * @private
     */
    async _eraseCollection(name) {
        await this._withConnection(db => {
            // A later version may have further ones for a collection
            const stores = Array.from(db.objectStoreNames).filter(store => store === name || store.startsWith(`${name}\0`));
            const tx = db.transaction(['__meta', ...stores], 'readwrite');
            const meta = tx.objectStore('__meta');
            meta.delete(`collmeta_${this.name}_${name}`);
            this._handles.get(name)._indexManager.erase(meta);
            for (const store of stores) tx.objectStore(store).clear();
            return _committed(tx);
        }).catch(e => { throw _asTransactionError(e); });

        // Where these were before
        _lsRemove(`lacertadb_${this.name}_${name}_collmeta`);
        _lsRemove(`lacertadb_${this.name}_${name}_indexes`);

        if (this._handles.get(name)._declared) { // since this was called
            this._listCollection(name);
            return;
        }
        this._metadata.removeCollection(name);
        this._collections.delete(name);
    }

    // ---- Migration of databases from when every collection had one to itself ----

    /**
     * @private Open the former database of a collection. Others may have such a name as well: they are
     * told apart by their contents, and left alone.
     * @returns {Promise<IDBDatabase|null>}
     */
    async _openLegacy(collName) {
        const legacyName = `${this.name}_${collName}`;
        if (legacyName.startsWith('lacertadb_')) return null; // a consolidated one
        const db = await new Promise((resolve, reject) => {
            const request = indexedDB.open(legacyName, 1);
            request.onupgradeneeded = () => request.transaction.abort(); // there is none, and will be none
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => {
                if (['AbortError', 'VersionError'].includes(request.error.name)) resolve(null); else reject(request.error);
            };
        });
        if (db === null) return null;
        if (db.objectStoreNames.length === 1 && db.objectStoreNames.contains('documents')) {
            const { keyPath, indexNames } = db.transaction('documents', 'readonly').objectStore('documents');
            if (keyPath === '_id' && indexNames.contains('modified')) return db;
        }
        db.close();
        return null;
    }

    /** @private */
    _deleteLegacy(db) {
        db.close();
        return new Promise(resolve => {
            const request = indexedDB.deleteDatabase(db.name);
            request.onsuccess = request.onerror = request.onblocked = () => resolve();
        });
    }

    /** @private Move the documents of former databases here. What fails is tried again the next time. */
    async _migrateOldDatabases() {
        const migrationKey = `lacertadb_${this.name}_consolidated`;
        if (_lsGet(migrationKey)) return; // already migrated

        let collectionNames = Object.keys(this._metadata.collections);
        if (collectionNames.length > 0 && typeof indexedDB.databases === 'function') {
            // Opening one that does not exist takes longer
            try {
                const existing = new Set((await indexedDB.databases()).map(d => d.name));
                collectionNames = collectionNames.filter(name => existing.has(`${this.name}_${name}`));
            } catch (_) { /* try them all */ }
        }

        let migrated = 0;
        let failed = 0;
        for (const collName of collectionNames) {
            let oldDb = null;
            try {
                oldDb = await this._openLegacy(collName);
                if (!oldDb) continue;
                const oldDocs = await new Promise((resolve, reject) => {
                    const request = oldDb.transaction('documents', 'readonly').objectStore('documents').getAll();
                    request.onsuccess = () => resolve(request.result);
                    request.onerror = () => reject(request.error);
                });

                if (oldDocs.length > 0) {
                    await this._ensureStore(collName);

                    // An earlier attempt may have got this far, and what is there has been worked with since
                    await new DocumentStore(this, collName).bring(oldDocs, () => true);
                }
                await this._deleteLegacy(oldDb);
                migrated++;
            } catch (e) {
                if (oldDb) oldDb.close();
                failed++;
                console.warn(`[LacertaDB] Migration of '${collName}' failed, will be tried again:`, e.message);
            }
        }

        if (migrated > 0) console.log(`[LacertaDB] Migrated ${migrated} collections to consolidated database`);
        if (failed === 0) _lsSet(migrationKey, '1');
    }

    listCollections() {
        return Object.keys(this._metadata.collections);
    }

    getStats() {
        return {
            name: this.name,
            totalSizeKB: this._metadata.totalSizeKB,
            totalDocuments: this._metadata.totalLength,
            collections: Object.entries(this._metadata.collections).map(([name, data]) => ({
                name,
                sizeKB: data.sizeKB,
                documents: data.length,
                createdAt: new Date(data.createdAt).toISOString(),
                modifiedAt: new Date(data.modifiedAt).toISOString()
            }))
        };
    }

    /** @returns {Promise<void>} */
    async updateSettings(newSettings) {
        if (this._closing) throw this._closedError();
        await this._settings.updateSettings(newSettings);
        if (this._deleted) throw this._closedError();
    }

    /** @private Everything an export or a backup holds of this database. */
    async _exportData() {
        const data = {
            version: VERSION,
            database: this.name,
            timestamp: Date.now(),
            collections: {}
        };
        for (const collName of this.listCollections()) {
            data.collections[collName] = await (await this.getCollection(collName)).getAll();
        }
        return data;
    }

    async export(format = 'json', password = null) {
        if (format === 'json') {
            return this._base64.encode(this._serializer.serializeView(await this._exportData()));
        }
        if (format === 'encrypted' && password) {
            const serialized = this._serializer.serialize(await this._exportData());
            return this._base64.encode(await new BrowserEncryptionUtility().encrypt(serialized, password));
        }
        throw new LacertaDBError(`Unsupported export format: ${format}`, 'INVALID_FORMAT');
    }

    async import(data, format = 'json', password = null) {
        let parsed;
        try {
            const decoded = this._base64.decode(data);
            if (format === 'encrypted' && password) {
                const encryption = new BrowserEncryptionUtility();
                const decrypted = await encryption.decrypt(decoded, password);
                parsed = this._serializer.deserialize(decrypted);
            } else {
                parsed = this._serializer.deserialize(decoded);
            }
        } catch (e) {
            throw new LacertaDBError('Failed to parse import data', 'IMPORT_PARSE_FAILED', e);
        }
        return this._importData(parsed);
    }

    /** @private Add what _exportData() returned to this database. */
    async _importData(parsed) {
        let imported = 0;
        let skipped = 0;
        for (const collName in parsed.collections) {
            const docs = parsed.collections[collName];
            let collection;
            try {
                collection = await this.createCollection(collName);
            } catch (e) {
                if (e.code === 'COLLECTION_EXISTS') {
                    collection = await this.getCollection(collName);
                } else {
                    throw e;
                }
            }
            const outcome = await collection.batchAdd(docs, { preserveMeta: true });
            imported += outcome.filter(r => r.success).length;
            skipped += outcome.filter(r => !r.success).length;
        }

        return {
            collections: Object.keys(parsed.collections).length,
            documents: imported,
            skipped
        };
    }

    /** What is called later does not get cleared, and close() waits for this. */
    async clearAll() {
        if (this._closing) throw this._closedError();
        const clearing = this._clearAll(this._clearing);
        this._clearing = clearing;
        try {
            await clearing;
        } finally {
            if (this._clearing === clearing) this._clearing = null;
        }
    }

    async _clearAll(previous) {
        const dropped = new Set([...Array.from(this._knownStores, _Pages.collectionOf), ...this.listCollections(), ...this._collections.keys()]);
        const drops = Array.from(dropped, name => this._dropCollection(name));
        const quick = this._quickStore.clear();
        quick.catch(() => {});
        const others = (async () => {
            // Another tab may have created some
            for (const name of new Set(Array.from((await this._ensureOpen()).objectStoreNames, _Pages.collectionOf))) {
                if (name !== '__meta' && !dropped.has(name) && !this._handles.has(name)) await this._dropCollection(name);
            }
        })();
        const outcomes = await Promise.allSettled([...drops, others, previous]);
        const failed = outcomes.slice(0, -1).find(o => o.status === 'rejected');
        if (failed) throw failed.reason;
        await Promise.all([this._metadata.flush(), quick]);
    }

    /**
     * Force every pending write to storage: collection metadata, index data,
     * database metadata and the QuickStore.
     * @returns {Promise<void>}
     */
    async flush() {
        if (!this._initialized || this._closed) return;
        await this._save(Array.from(this._collections.values(), c => c.flush()));
    }

    /** @private Save what is kept about the collections, once they are saved themselves. */
    async _save(collections) {
        const outcomes = await Promise.allSettled(collections);
        const blocked = outcomes.find(o => o.status === 'rejected' && o.reason.code === 'DATABASE_OPEN_BLOCKED');
        if (!blocked) outcomes.push(...await Promise.allSettled([this._metadata, this._settings, this._quickStore].map(part => part.flush())));
        const failed = blocked || outcomes.find(o => o.status === 'rejected');
        if (failed && !this._deleted) throw failed.reason; // or there is nothing to save any more
    }

    /**
     * Flush pending writes, stop timers and close the IDB connection. What is
     * under way is completed, anything further is refused. The data
     * is untouched; reopen with LacertaDB.getDatabase(). To delete a database
     * use LacertaDB.dropDatabase().
     * @param {object} [options]
     * @param {boolean} [options.flush=true] false: give up what is under way, too
     * @returns {Promise<void>}
     */
    close(options = {}) {
        if (!this._closing) this._closing = this._close(options.flush !== false && this._initialized);
        return this._closing;
    }

    async _close(flush) {
        if (!flush) {
            this._closed = true;
            if (this._db) this._db.close(); // once the transactions under way are done
            this._db = null;
        }
        if (this._quickStore) this._quickStore.seal();
        const leaving = Array.from(this._handles.values(), collection => collection._leave(flush));
        try {
            if (flush) await this._save([...leaving, this._clearing]);
        } finally {
            this._closed = true;
            await Promise.allSettled(leaving);
            // An init() under way gives up now. It may still wait for another instance to save its state,
            // and so does whoever waits for this one.
            await Promise.allSettled([this._initPromise, this._predecessor]);
            for (const part of [this._quickStore, this._metadata, this._settings]) if (part) part.destroy();
            this._collections.clear();
            if (this._encryption) this._encryption.destroy();

            if (this._db) this._db.close();
            this._db = null;
            this._initialized = false;
            this._initPromise = null;
        }
    }

    /**
     * Alias of close(). Since 0.15 this never deletes data — the previous
     * behaviour (clearing every collection on teardown) was a footgun.
     * @returns {Promise<void>}
     */
    destroy() {
        return this.close();
    }
}

// ========================
// Main LacertaDB Class
// ========================

class LacertaDB {
    constructor(config = {}) {
        this._databases = new Map();
        this._drops = new Map(); // promises of dropDatabase(), by name
        this._performanceMonitor = new PerformanceMonitor();

        // Instantiate serializer with user-overridable config merged over defaults
        const serialConfig = { ...TURBO_SERIAL_DEFAULTS, ...(config.turboSerial || {}) };
        this._serializer = new TurboSerial(serialConfig);
        this._base64 = new TurboBase64();

        // Reads return copies of cached documents unless disabled (see Collection._out)
        this._cloneResults = config.cloneResults !== false;
        this._onHide = null;
    }

    get performanceMonitor() {
        return this._performanceMonitor;
    }

    get serializer() {
        return this._serializer;
    }

    get base64() {
        return this._base64;
    }

    /**
     * Open (or reuse) a database. Concurrent calls for the same name share one
     * instance and one init; a failed init discards the instance so the call
     * can be retried.
     * @param {string} name
     * @param {object} [options]
     * @param {string} [options.pin] enable database-level encryption
     * @param {Array<string|{name: string, packed?: boolean}>} [options.collections] declare collections so
     *        their stores are created by the first open. For `packed` see Database.createCollection()
     * @returns {Promise<Database>}
     */
    getDatabase(name, options = {}) {
        const existing = this._databases.get(name);
        if (existing && !existing._closing) {
            return existing.init(options);
        }

        const dbOptions = { cloneResults: this._cloneResults, ...options };
        if (existing || this._drops.has(name)) { // may still be saving, or deleting
            dbOptions.predecessor = Promise.allSettled([existing && existing._closing, this._drops.get(name)]);
        }
        const db = new Database(name, this._performanceMonitor, this._serializer, this._base64, dbOptions);
        this._databases.set(name, db);
        this._watchPage();
        return db.init(dbOptions).catch(async e => {
            if (this._databases.get(name) === db) this._databases.delete(name);
            await db.close({ flush: false }).catch(() => {});
            throw e;
        });
    }

    /**
     * Index data, counts and the QuickStore are written a moment after the
     * change. A page that goes to the background may never get that moment.
     * @private
     */
    _watchPage() {
        if (this._onHide || typeof document === 'undefined' || typeof window === 'undefined') return;
        this._onHide = event => {
            if (event.type !== 'pagehide' && document.visibilityState !== 'hidden') return;
            for (const db of this._databases.values()) db.flush().catch(() => {});
        };
        document.addEventListener('visibilitychange', this._onHide);
        window.addEventListener('pagehide', this._onHide);
    }

    async getSecureDatabase(name, pin, salt = null, encryptionConfig = {}, options = {}) {
        return this.getDatabase(name, { ...options, pin, salt, encryptionConfig });
    }

    /**
     * Delete a database and everything it holds (IDB database, localStorage keys).
     * @param {string} name
     */
    dropDatabase(name) {
        const dropping = this._dropDatabase(name, this._drops.get(name)).finally(() => {
            if (this._drops.get(name) === dropping) this._drops.delete(name);
        });
        this._drops.set(name, dropping);
        return dropping;
    }

    async _dropDatabase(name, previous) {
        const db = this._databases.get(name);
        if (db) await this._closeDatabase(name, db, { flush: false }).catch(() => {});
        if (previous) await previous.catch(() => {});

        // Their localStorage keys begin with the same characters
        const others = (await this.listDatabases()).filter(other => other.startsWith(`${name}_`)).map(other => `lacertadb_${other}_`);

        ['metadata', 'settings', 'version', 'encryption', 'idb_version', 'idb_stores', 'consolidated', 'quickstore_index'].forEach(suffix => {
            _lsRemove(`lacertadb_${name}_${suffix}`);
        });

        // Clean up all collection-level localStorage keys
        if (typeof localStorage !== 'undefined') {
            const keysToRemove = [];
            for (let i = 0; i < localStorage.length; i++) {
                const key = localStorage.key(i);
                if (key && key.startsWith(`lacertadb_${name}_`) && !others.some(prefix => key.startsWith(prefix))) {
                    keysToRemove.push(key);
                }
            }
            keysToRemove.forEach(_lsRemove);
        }

        // Delete the consolidated IDB database. Open connections in other tabs
        // receive versionchange and close themselves; a still-blocked delete
        // completes as soon as they do.
        await new Promise((resolve) => {
            const dbName = `lacertadb_${name}`;
            const deleteReq = indexedDB.deleteDatabase(dbName);
            const proceed = _limitWaiting(deleteReq, dbName, resolve);
            deleteReq.onsuccess = deleteReq.onerror = () => { proceed(); resolve(); };
            deleteReq.addEventListener('blocked', resolve);
        });

        // A tab that was just reconnecting may have written these again, and the database would still be listed
        for (const suffix of ['idb_version', 'idb_stores']) _lsRemove(`lacertadb_${name}_${suffix}`);
    }

    /** Until it is closed, getDatabase() has to know about it. */
    async _closeDatabase(name, db, options) {
        try {
            await db.close(options);
        } finally {
            if (this._databases.get(name) === db) this._databases.delete(name);
        }
    }

    /**
     * Names of the LacertaDB databases on this origin.
     * Uses indexedDB.databases() where available; localStorage keys are only a
     * fallback for browsers without it (and for legacy, unmigrated data).
     * @returns {Promise<Array<string>>}
     */
    async listDatabases() {
        const dbNames = new Set();

        if (typeof indexedDB.databases === 'function') {
            try {
                for (const info of await indexedDB.databases()) {
                    if (info.name && info.name.startsWith('lacertadb_')) {
                        dbNames.add(info.name.slice('lacertadb_'.length));
                    }
                }
            } catch (_) { /* fall through to localStorage */ }
        }

        if (typeof localStorage !== 'undefined') {
            // 'idb_version' before 'version', or there would be a database '<name>_idb'
            const suffixes = ['idb_version', 'idb_stores', 'metadata', 'settings', 'version', 'encryption', 'quickstore', 'consolidated'];
            for (let i = 0; i < localStorage.length; i++) {
                const key = localStorage.key(i);
                if (!key || !key.startsWith('lacertadb_')) continue;
                for (const suffix of suffixes) {
                    if (key.endsWith(`_${suffix}`)) {
                        const name = key.slice('lacertadb_'.length, key.length - suffix.length - 1);
                        if (name) dbNames.add(name);
                        break;
                    }
                }
            }
        }

        for (const [name, db] of this._databases) if (!db._deleted) dbNames.add(name);
        return [...dbNames];
    }

    async createBackup(password = null) {
        const backup = {
            version: VERSION,
            timestamp: Date.now(),
            databases: {}
        };

        for (const dbName of await this.listDatabases()) {
            const db = await this.getDatabase(dbName);
            backup.databases[dbName] = await db._exportData();
        }

        if (password) {
            const encryption = new BrowserEncryptionUtility();
            const encrypted = await encryption.encrypt(this._serializer.serialize(backup), password);
            return this._base64.encode(encrypted);
        }
        return this._base64.encode(this._serializer.serializeView(backup));
    }

    async restoreBackup(backupData, password = null) {
        let backup;
        try {
            let decodedData = this._base64.decode(backupData);
            if (password) {
                const encryption = new BrowserEncryptionUtility();
                const decrypted = await encryption.decrypt(decodedData, password);
                backup = this._serializer.deserialize(decrypted);
            } else {
                backup = this._serializer.deserialize(decodedData);
            }
        } catch (e) {
            throw new LacertaDBError('Failed to parse backup data', 'BACKUP_PARSE_FAILED', e);
        }

        const results = { databases: 0, collections: 0, documents: 0 };
        for (const [dbName, dbData] of Object.entries(backup.databases)) {
            const db = await this.getDatabase(dbName);
            const importResult = await db._importData(dbData);

            results.databases++;
            results.collections += importResult.collections;
            results.documents += importResult.documents;
        }
        return results;
    }

    /**
     * Flush and close every open database. Data is untouched.
     * @returns {Promise<void>}
     */
    async close() {
        if (this._onHide) {
            document.removeEventListener('visibilitychange', this._onHide);
            window.removeEventListener('pagehide', this._onHide);
            this._onHide = null;
        }
        const outcomes = await Promise.allSettled(Array.from(this._databases, ([name, db]) => this._closeDatabase(name, db)));
        const failed = outcomes.find(o => o.status === 'rejected');
        if (failed) throw failed.reason; // every database was still closed; report the first flush failure
    }

    /**
     * Alias of close(). Never deletes data (see Database.destroy()).
     * @returns {Promise<void>}
     */
    destroy() {
        return this.close();
    }
}

// ========================
// Export all components
// ========================

export {
    queryEngine,
    _stableCacheKey,
    _deepEqual,
    _btreeCmp,
    LacertaDB,
    Database,
    Collection,
    Document,
    MigrationManager,
    PerformanceMonitor,
    LacertaDBError,
    OPFSUtility,
    IndexManager,
    CacheStrategy,
    LRUCache,
    LFUCache,
    TTLCache,
    BTreeIndex,
    TextIndex,
    GeoIndex,
    HashIndex,
    SecureDatabaseEncryption,
    QuickStore,
    AsyncMutex,
    IndexedDBConnectionPool,
    BrowserCompressionUtility,
    BrowserEncryptionUtility
};
