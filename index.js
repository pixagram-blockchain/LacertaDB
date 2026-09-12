/**
 * LacertaDB V0.15.0 - Production Library
 * @module LacertaDB
 * @version 0.15.0
 * @license MIT
 * @author Pixagram SA
 */

'use strict';

// ========================
// Polyfills
// ========================

if (typeof window !== 'undefined' && !window.requestIdleCallback) {
    // The fallback must hand the callback a deadline object — TTLCache and
    // other idle workers call deadline.timeRemaining() on it.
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

// Default TurboSerial configuration (overridable via LacertaDB constructor)
//
// IMPORTANT: compression, preservePropertyDescriptors, and shareArrayBuffers
// affect the BINARY WIRE FORMAT of serialized data. Changing them breaks
// deserialization of all existing documents. Only change these if you also
// migrate all stored data.
//
// Safe to change without migration:
//   detectCircular  — only affects serialization behavior (throws vs infinite loop)
//   memoryPoolSize  — only affects memory allocation
const TURBO_SERIAL_DEFAULTS = {
    compression: false,
    preservePropertyDescriptors: false,
    deduplication: false,
    simdOptimization: true,
    detectCircular: false,
    shareArrayBuffers: false,
    allowFunction: false,
    serializeFunctions: false,
    memoryPoolSize: 65536 * 4
};

// ========================
// Internal helpers
// ========================

/**
 * Return a Uint8Array that owns exactly its bytes. A view onto a larger
 * (pooled) ArrayBuffer would drag the whole buffer through IDB's structured
 * clone on every write.
 * @param {Uint8Array} u8
 * @returns {Uint8Array}
 */
function _ownBytes(u8) {
    if (u8.byteOffset === 0 && u8.byteLength === u8.buffer.byteLength) return u8;
    return u8.slice();
}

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
        this._idb = idb; // IDB connection for async persistence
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
    }

    destroy() {
        this._cancelTimer();
    }

    /**
     * Re-point at a new IDB connection. _ensureStore closes and reopens the
     * connection to create object stores; without this the snapshot taken at
     * construction goes stale and every persist silently no-ops.
     * @param {IDBDatabase} idb
     */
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
        const record = this._idb ? await Database._readMeta(this._idb, this._metaKey) : null;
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

    _cancelTimer() {
        if (this._cancelSave) {
            this._cancelSave();
            this._cancelSave = null;
        }
    }

    /** Schedule debounced persistence */
    _scheduleSave(delay) {
        if (this._cancelSave) return;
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
        if (!this._dirty) return Promise.resolve();
        if (!this._idb || !this._idb.objectStoreNames.contains('__meta')) return Promise.resolve();

        let bytes;
        try {
            bytes = _ownBytes(this._serializer.serialize(Array.from(this._docs.entries())));
        } catch (e) {
            this._lastError = e;
            console.error('QuickStore serialization failed:', e);
            return Promise.resolve();
        }

        const idb = this._idb;
        const legacyKeys = this._legacyKeys;
        this._dirty = false;

        this._persisting = (async () => {
            if (this._corruptRecord) {
                const quarantine = { ...this._corruptRecord, _id: `${this._metaKey}_corrupt_${Date.now()}` };
                await Database._writeMeta(idb, quarantine._id, quarantine);
                this._corruptRecord = null;
            }
            await Database._writeMeta(idb, this._metaKey, { bytes });
            if (legacyKeys) {
                legacyKeys.forEach(_lsRemove);
                if (this._legacyKeys === legacyKeys) this._legacyKeys = null;
            }
            this._lastError = null;
        })().then(() => {
            this._persisting = null;
            if (this._dirty) this._scheduleSave();
        }, e => {
            this._persisting = null;
            this._lastError = e;
            this._dirty = true;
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
        for (let attempt = 0; attempt < 3; attempt++) {
            if (this._persisting) await this._persisting;
            if (!this._dirty) return;
            await this._persistDirty();
        }
        if (this._dirty) {
            throw new LacertaDBError('QuickStore flush failed', 'QUICKSTORE_FLUSH_FAILED', this._lastError);
        }
    }

    add(docId, data) {
        this._ensureHydrated();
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
        this._ensureHydrated();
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
        const allDocs = this.getAll();
        return allDocs.filter(doc => queryEngine.evaluate(doc, filter));
    }

    /**
     * Drop every document, in memory and in IDB.
     * @returns {Promise<void>}
     */
    clear() {
        this._docs.clear();
        this._dirty = false;
        this._corruptRecord = null;
        this._cancelTimer();

        // Clean up any legacy localStorage keys
        const keyPrefix = `lacertadb_${this._dbName}_quickstore_`;
        _lsRemove(`${keyPrefix}index`);
        if (this._legacyKeys) {
            this._legacyKeys.forEach(_lsRemove);
            this._legacyKeys = null;
        }

        if (this._idb && this._idb.objectStoreNames.contains('__meta')) {
            return Database._deleteMeta(this._idb, this._metaKey).catch(e => {
                console.warn('QuickStore clear: IDB delete failed', e);
            });
        }
        return Promise.resolve();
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

const connectionPool = new IndexedDBConnectionPool();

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
        this._cache = new Map();       // key → { value, ts }
        this._sweepTimer = null;

        // Use requestIdleCallback for background sweeps (non-blocking)
        this._scheduleSweep();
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
        this._cache.set(key, { value, ts: Date.now() });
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

    /** Chunked sweep on idle time: process entries until the idle deadline expires */
    _scheduleSweep() {
        const schedule = (fn) => {
            if (typeof requestIdleCallback === 'function') {
                this._sweepTimer = requestIdleCallback(fn, { timeout: this._ttl });
                this._sweepIsIdle = true;
            } else {
                this._sweepTimer = setTimeout(() => fn(null), this._ttl);
                this._sweepIsIdle = false;
            }
        };

        const sweepChunk = (deadline) => {
            this._sweepTimer = null;
            if (this._cache.size === 0) {
                schedule(sweepChunk);
                return;
            }

            // A missing or non-standard deadline (setTimeout fallback) sweeps a bounded chunk.
            let budget = 500;
            const hasTime = deadline && typeof deadline.timeRemaining === 'function'
                ? () => deadline.timeRemaining() > 0
                : () => budget-- > 0;

            const now = Date.now();
            const iter = this._cache.entries();
            let item = iter.next();

            while (!item.done && hasTime()) {
                const [key, entry] = item.value;
                if (now - entry.ts > this._ttl) {
                    this._cache.delete(key);
                }
                item = iter.next();
            }

            schedule(sweepChunk);
        };

        schedule(sweepChunk);
    }

    destroy() {
        if (this._sweepTimer) {
            if (this._sweepIsIdle && typeof cancelIdleCallback === 'function') {
                cancelIdleCallback(this._sweepTimer);
            } else {
                clearTimeout(this._sweepTimer);
            }
            this._sweepTimer = null;
        }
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

    async compress(input, minSize = BrowserCompressionUtility.MIN_COMPRESS_BYTES) {
        if (!(input instanceof Uint8Array)) {
            throw new TypeError('Input must be Uint8Array');
        }
        if (input.byteLength < minSize) {
            return this.compressSync(input); // raw marker, same wire format
        }
        try {
            const stream = new Response(input).body.pipeThrough(new CompressionStream('deflate'));
            const compressed = await new Response(stream).arrayBuffer();
            if (compressed.byteLength >= input.byteLength) {
                return this.compressSync(input); // deflate didn't help — store raw
            }
            const result = new Uint8Array(compressed.byteLength + 1);
            result[0] = 0x01; // Compressed marker
            result.set(new Uint8Array(compressed), 1);
            return result;
        } catch (error) {
            // Fallback to raw if compression not supported
            return this.compressSync(input);
        }
    }

    async decompress(input) {
        if (!(input instanceof Uint8Array)) {
            throw new TypeError('Input must be Uint8Array');
        }
        if (input.length === 0) return input;

        const marker = input[0];
        const data = input.slice(1);

        if (marker === 0x00) {
            return data; // Raw data
        } else if (marker === 0x01) {
            try {
                const stream = new Response(data).body.pipeThrough(new DecompressionStream('deflate'));
                const buf = await new Response(stream).arrayBuffer();
                return new Uint8Array(buf);
            } catch (e) {
                throw new LacertaDBError('Decompression failed', 'DECOMPRESS_FAILED', e);
            }
        } else {
            // Legacy support (no marker)
            return input;
        }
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

    decompressSync(input) {
        if (!(input instanceof Uint8Array)) {
            throw new TypeError('Input must be Uint8Array');
        }
        if (input.length === 0) return input;

        const marker = input[0];
        if (marker === 0x01) {
            // Deflate-compressed data — can't decompress synchronously
            throw new LacertaDBError(
                'Cannot synchronously decompress deflate data. Use async unpack() instead.',
                'SYNC_DECOMPRESS_NOT_SUPPORTED'
            );
        }
        // 0x00 (raw) or legacy (no marker): strip marker if present
        return marker === 0x00 ? input.slice(1) : input;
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
        const encryptedData = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            this._masterKey,
            dataBytes
        );

        const hmacData = new Uint8Array(iv.length + encryptedData.byteLength);
        hmacData.set(iv, 0);
        hmacData.set(new Uint8Array(encryptedData), iv.length);

        const hmac = await crypto.subtle.sign(
            'HMAC',
            this._hmacKey,
            hmacData
        );

        const result = new Uint8Array(
            iv.length + encryptedData.byteLength + 32
        );
        result.set(iv, 0);
        result.set(new Uint8Array(encryptedData), iv.length);
        result.set(new Uint8Array(hmac), iv.length + encryptedData.byteLength);

        return result;
    }

    async decrypt(encryptedPackage) {
        if (!this._initialized) {
            throw new LacertaDBError('Database encryption not initialized', 'ENCRYPTION_NOT_INITIALIZED');
        }

        if (!(encryptedPackage instanceof Uint8Array)) {
            throw new TypeError('Encrypted data must be Uint8Array');
        }

        const iv = encryptedPackage.slice(0, 12);
        const hmac = encryptedPackage.slice(-32);
        const encryptedData = encryptedPackage.slice(12, -32);

        const hmacData = new Uint8Array(iv.length + encryptedData.length);
        hmacData.set(iv, 0);
        hmacData.set(encryptedData, iv.length);

        const isValid = await crypto.subtle.verify(
            'HMAC',
            this._hmacKey,
            hmac,
            hmacData
        );

        if (!isValid) {
            throw new LacertaDBError('HMAC verification failed - data may be tampered', 'HMAC_VERIFICATION_FAILED');
        }

        const decryptedData = await crypto.subtle.decrypt(
            { name: 'AES-GCM', iv },
            this._masterKey,
            encryptedData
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
// QuadTree (O(log N) Geo Index)
// ========================

class QuadTree {
    constructor(boundary, capacity = 4) {
        this.boundary = boundary; // {x, y, w, h}
        this.capacity = capacity;
        this.points = [];
        this.divided = false;
    }

    insert(point) { // {x, y, data}
        if (!this._contains(this.boundary, point)) return false;

        if (this.points.length < this.capacity) {
            this.points.push(point);
            return true;
        }

        if (!this.divided) this._subdivide();

        return (this.northeast.insert(point) || this.northwest.insert(point) ||
            this.southeast.insert(point) || this.southwest.insert(point));
    }

    query(range, found = []) { // range: {x, y, w, h}
        if (!this._intersects(this.boundary, range)) return found;

        for (let p of this.points) {
            if (this._contains(range, p)) found.push(p);
        }

        if (this.divided) {
            this.northwest.query(range, found);
            this.northeast.query(range, found);
            this.southwest.query(range, found);
            this.southeast.query(range, found);
        }
        return found;
    }

    remove(id) {
        const before = this.points.length;
        this.points = this.points.filter(p => p.data !== id);
        let removed = this.points.length !== before;
        if (this.divided) {
            removed = this.northwest.remove(id) || removed;
            removed = this.northeast.remove(id) || removed;
            removed = this.southwest.remove(id) || removed;
            removed = this.southeast.remove(id) || removed;
        }
        return removed;
    }

    /**
     * Targeted removal: navigate to the quad containing (x, y) and remove
     * the point with matching data. O(log n) instead of O(n) full scan.
     * @param {number} x - Longitude
     * @param {number} y - Latitude
     * @param {*} id - Document ID
     * @returns {boolean} true if removed
     */
    removeAt(x, y, id) {
        if (!this._contains(this.boundary, { x, y })) return false;

        // Try to remove from this node's points
        for (let i = 0; i < this.points.length; i++) {
            if (this.points[i].data === id) {
                this.points.splice(i, 1);
                return true;
            }
        }

        // Navigate into the correct child quad
        if (this.divided) {
            return this.northeast.removeAt(x, y, id) ||
                this.northwest.removeAt(x, y, id) ||
                this.southeast.removeAt(x, y, id) ||
                this.southwest.removeAt(x, y, id);
        }

        return false;
    }

    _subdivide() {
        const {x, y, w, h} = this.boundary;
        const mw = w/2;
        const mh = h/2;
        this.northeast = new QuadTree({x: x + mw, y: y - mh, w: mw, h: mh}, this.capacity);
        this.northwest = new QuadTree({x: x - mw, y: y - mh, w: mw, h: mh}, this.capacity);
        this.southeast = new QuadTree({x: x + mw, y: y + mh, w: mw, h: mh}, this.capacity);
        this.southwest = new QuadTree({x: x - mw, y: y + mh, w: mw, h: mh}, this.capacity);
        this.divided = true;
    }

    _contains(b, p) {
        return (p.x >= b.x - b.w && p.x <= b.x + b.w &&
            p.y >= b.y - b.h && p.y <= b.y + b.h);
    }

    _intersects(a, b) {
        return !(b.x - b.w > a.x + a.w || b.x + b.w < a.x - a.w ||
            b.y - b.h > a.y + a.h || b.y + b.h < a.y - a.h);
    }
}

// ========================
// B-Tree Index Implementation (Hardened)
// ========================

/**
 * Safe total-order comparison for B-Tree keys.
 * JavaScript's >, <, === do NOT provide a total order when
 * types are mixed or special values (undefined, null, NaN) appear.
 * This function guarantees a consistent -1/0/+1 for ANY input.
 *
 * Ordering: numbers < strings (within same type, natural order)
 * @param {*} a
 * @param {*} b
 * @returns {number} -1 if a<b, 0 if a===b, 1 if a>b
 */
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

function _btreeCmp(a, b) {
    // Small enough to be inlined into every node search; the two same-type
    // cases that dominate real indexes never leave it.
    if (a === b) return 0;
    if (typeof a === 'number' && typeof b === 'number' && a === a && b === b) return a < b ? -1 : 1;
    if (typeof a === 'string' && typeof b === 'string') return a < b ? -1 : 1;
    return _btreeCmpSlow(a, b);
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
            const sa = String(a), sb = String(b);
            return sa < sb ? -1 : (sa > sb ? 1 : 0);
        }
    }
}

class BTreeNode {
    constructor(order, leaf) {
        this.keys = new Array(2 * order - 1);
        this.values = new Array(2 * order - 1);
        this.children = new Array(2 * order);
        this.n = 0;
        this.leaf = leaf;
        this.order = order;
    }

    search(key) {
        let i = 0;
        while (i < this.n && _btreeCmp(key, this.keys[i]) > 0) {
            i++;
        }

        if (i < this.n && _btreeCmp(key, this.keys[i]) === 0) {
            return this.values[i];
        }

        if (this.leaf) {
            return null;
        }

        return this.children[i] ? this.children[i].search(key) : null;
    }

    rangeSearch(min, max, results, excludeMin = false, excludeMax = false) {
        let i = 0;
        if (min !== null) {
            while (i < this.n && _btreeCmp(this.keys[i], min) < 0) {
                i++;
            }
        }

        for (; i < this.n; i++) {
            if (max !== null) {
                const cmpMax = _btreeCmp(this.keys[i], max);
                const pastMax = excludeMax ? cmpMax >= 0 : cmpMax > 0;
                if (pastMax) {
                    if (!this.leaf && this.children[i]) {
                        this.children[i].rangeSearch(min, max, results, excludeMin, excludeMax);
                    }
                    return;
                }
            }

            if (!this.leaf && this.children[i]) {
                this.children[i].rangeSearch(min, max, results, excludeMin, excludeMax);
            }

            const cmpMin = min === null ? 1 : _btreeCmp(this.keys[i], min);
            const cmpMaxCheck = max === null ? -1 : _btreeCmp(this.keys[i], max);
            const meetsMin = min === null || (excludeMin ? cmpMin > 0 : cmpMin >= 0);
            const meetsMax = max === null || (excludeMax ? cmpMaxCheck < 0 : cmpMaxCheck <= 0);

            if (meetsMin && meetsMax && this.values[i]) {
                this.values[i].forEach(v => results.push(v));
            }
        }

        if (!this.leaf && this.children[i]) {
            this.children[i].rangeSearch(min, max, results, excludeMin, excludeMax);
        }
    }

    insertNonFull(key, value) {
        let i = this.n - 1;

        if (this.leaf) {
            // Search first, shift only if the key is truly new.
            // The old code shifted while scanning, which corrupted the array
            // when the key already existed at a lower index: entries between
            // the key's position and n-1 were duplicated rightward, leaving
            // stale copies inside the valid range.
            while (i >= 0 && _btreeCmp(this.keys[i], key) > 0) {
                i--;
            }

            if (i >= 0 && _btreeCmp(this.keys[i], key) === 0) {
                // Key exists — merge value into existing Set (no shift needed)
                if (!this.values[i]) {
                    this.values[i] = new Set();
                }
                this.values[i].add(value);
            } else {
                // Key is new — shift entries right to open a slot at i+1
                for (let j = this.n - 1; j > i; j--) {
                    this.keys[j + 1] = this.keys[j];
                    this.values[j + 1] = this.values[j];
                }
                this.keys[i + 1] = key;
                this.values[i + 1] = new Set([value]);
                this.n++;
            }
        } else {
            while (i >= 0 && _btreeCmp(this.keys[i], key) > 0) {
                i--;
            }

            if (i >= 0 && _btreeCmp(this.keys[i], key) === 0) {
                if (!this.values[i]) {
                    this.values[i] = new Set();
                }
                this.values[i].add(value);
                return;
            }

            i++;
            if (this.children[i] && this.children[i].n === 2 * this.order - 1) {
                this.splitChild(i, this.children[i]);

                const cmp = _btreeCmp(this.keys[i], key);
                if (cmp === 0) {
                    if (!this.values[i]) this.values[i] = new Set();
                    this.values[i].add(value);
                    return;
                }
                if (cmp < 0) {
                    i++;
                }
            }
            if (this.children[i]) {
                this.children[i].insertNonFull(key, value);
            }
        }
    }

    splitChild(i, y) {
        const z = new BTreeNode(this.order, y.leaf);
        z.n = this.order - 1;

        for (let j = 0; j < this.order - 1; j++) {
            z.keys[j] = y.keys[j + this.order];
            z.values[j] = y.values[j + this.order];
        }

        if (!y.leaf) {
            for (let j = 0; j < this.order; j++) {
                z.children[j] = y.children[j + this.order];
            }
        }

        // CRITICAL: Save the median BEFORE cleaning stale slots.
        // The clean loop covers index (order-1) which IS the median position.
        const medianKey = y.keys[this.order - 1];
        const medianValue = y.values[this.order - 1];

        y.n = this.order - 1;

        // Clean all stale slots in y (median + right half)
        for (let j = this.order - 1; j < 2 * this.order - 1; j++) {
            y.keys[j] = undefined;
            y.values[j] = undefined;
        }
        if (!y.leaf) {
            for (let j = this.order; j < 2 * this.order; j++) {
                y.children[j] = undefined;
            }
        }

        // Shift parent's children right to make room
        for (let j = this.n; j >= i + 1; j--) {
            this.children[j + 1] = this.children[j];
        }
        this.children[i + 1] = z;

        // Shift parent's keys/values right to make room
        for (let j = this.n - 1; j >= i; j--) {
            this.keys[j + 1] = this.keys[j];
            this.values[j + 1] = this.values[j];
        }

        // Promote the saved median
        this.keys[i] = medianKey;
        this.values[i] = medianValue;
        this.n++;
    }

    // ---- Deletion helpers ----

    _getPredecessor(idx) {
        let node = this.children[idx];
        while (!node.leaf) {
            node = node.children[node.n];
        }
        return { key: node.keys[node.n - 1], value: node.values[node.n - 1] };
    }

    _getSuccessor(idx) {
        let node = this.children[idx + 1];
        while (!node.leaf) {
            node = node.children[0];
        }
        return { key: node.keys[0], value: node.values[0] };
    }

    _merge(idx) {
        const child = this.children[idx];
        const sibling = this.children[idx + 1];
        const t = this.order;

        child.keys[t - 1] = this.keys[idx];
        child.values[t - 1] = this.values[idx];

        for (let j = 0; j < sibling.n; j++) {
            child.keys[t + j] = sibling.keys[j];
            child.values[t + j] = sibling.values[j];
        }

        if (!child.leaf) {
            for (let j = 0; j <= sibling.n; j++) {
                child.children[t + j] = sibling.children[j];
            }
        }

        child.n += sibling.n + 1;

        for (let j = idx; j < this.n - 1; j++) {
            this.keys[j] = this.keys[j + 1];
            this.values[j] = this.values[j + 1];
        }

        for (let j = idx + 1; j < this.n; j++) {
            this.children[j] = this.children[j + 1];
        }

        this.keys[this.n - 1] = undefined;
        this.values[this.n - 1] = undefined;
        this.children[this.n] = undefined;

        this.n--;
    }

    _borrowFromPrev(idx) {
        const child = this.children[idx];
        const sibling = this.children[idx - 1];

        for (let j = child.n - 1; j >= 0; j--) {
            child.keys[j + 1] = child.keys[j];
            child.values[j + 1] = child.values[j];
        }
        if (!child.leaf) {
            for (let j = child.n; j >= 0; j--) {
                child.children[j + 1] = child.children[j];
            }
        }

        child.keys[0] = this.keys[idx - 1];
        child.values[0] = this.values[idx - 1];

        if (!child.leaf) {
            child.children[0] = sibling.children[sibling.n];
            sibling.children[sibling.n] = undefined;
        }

        this.keys[idx - 1] = sibling.keys[sibling.n - 1];
        this.values[idx - 1] = sibling.values[sibling.n - 1];

        sibling.keys[sibling.n - 1] = undefined;
        sibling.values[sibling.n - 1] = undefined;

        child.n++;
        sibling.n--;
    }

    _borrowFromNext(idx) {
        const child = this.children[idx];
        const sibling = this.children[idx + 1];

        child.keys[child.n] = this.keys[idx];
        child.values[child.n] = this.values[idx];

        if (!child.leaf) {
            child.children[child.n + 1] = sibling.children[0];
        }

        this.keys[idx] = sibling.keys[0];
        this.values[idx] = sibling.values[0];

        for (let j = 0; j < sibling.n - 1; j++) {
            sibling.keys[j] = sibling.keys[j + 1];
            sibling.values[j] = sibling.values[j + 1];
        }
        if (!sibling.leaf) {
            for (let j = 0; j < sibling.n; j++) {
                sibling.children[j] = sibling.children[j + 1];
            }
            sibling.children[sibling.n] = undefined;
        }

        sibling.keys[sibling.n - 1] = undefined;
        sibling.values[sibling.n - 1] = undefined;

        child.n++;
        sibling.n--;
    }

    _fill(idx) {
        const t = this.order;
        if (idx > 0 && this.children[idx - 1] && this.children[idx - 1].n >= t) {
            this._borrowFromPrev(idx);
        } else if (idx < this.n && this.children[idx + 1] && this.children[idx + 1].n >= t) {
            this._borrowFromNext(idx);
        } else {
            if (idx < this.n) {
                this._merge(idx);
            } else {
                this._merge(idx - 1);
            }
        }
    }

    _removeFromLeaf(idx) {
        for (let j = idx; j < this.n - 1; j++) {
            this.keys[j] = this.keys[j + 1];
            this.values[j] = this.values[j + 1];
        }
        this.keys[this.n - 1] = undefined;
        this.values[this.n - 1] = undefined;
        this.n--;
    }

    _removeFromInternal(idx) {
        const t = this.order;
        const key = this.keys[idx];

        if (this.children[idx] && this.children[idx].n >= t) {
            const pred = this._getPredecessor(idx);
            this.keys[idx] = pred.key;
            this.values[idx] = pred.value;
            this.children[idx]._remove(pred.key, null, true);
        } else if (this.children[idx + 1] && this.children[idx + 1].n >= t) {
            const succ = this._getSuccessor(idx);
            this.keys[idx] = succ.key;
            this.values[idx] = succ.value;
            this.children[idx + 1]._remove(succ.key, null, true);
        } else {
            this._merge(idx);
            this.children[idx]._remove(key, null, true);
        }
    }

    _remove(key, value, removeEntire) {
        let i = 0;
        while (i < this.n && _btreeCmp(key, this.keys[i]) > 0) {
            i++;
        }

        if (i < this.n && _btreeCmp(key, this.keys[i]) === 0) {
            let shouldRemoveEntry = removeEntire;

            if (!shouldRemoveEntry && this.values[i]) {
                this.values[i].delete(value);
                shouldRemoveEntry = this.values[i].size === 0;
            }

            if (shouldRemoveEntry) {
                if (this.leaf) {
                    this._removeFromLeaf(i);
                } else {
                    this._removeFromInternal(i);
                }
                return true;
            }
            return false;
        } else {
            if (this.leaf) return false;

            const isLastChild = (i === this.n);

            if (this.children[i] && this.children[i].n < this.order) {
                this._fill(i);
            }

            if (isLastChild && i > this.n) {
                return this.children[i - 1]
                    ? this.children[i - 1]._remove(key, value, removeEntire)
                    : false;
            } else {
                return this.children[i]
                    ? this.children[i]._remove(key, value, removeEntire)
                    : false;
            }
        }
    }

    remove(key, value) {
        return this._remove(key, value, false);
    }

    removeKey(key) {
        return this._remove(key, null, true);
    }

    verify(isRoot = true) {
        const issues = [];
        for (let i = 0; i < this.n; i++) {
            if (this.keys[i] === undefined || this.keys[i] === null) {
                issues.push(`Invalid key (${this.keys[i]}) at index ${i}`);
            }
        }
        for (let i = 1; i < this.n; i++) {
            if (_btreeCmp(this.keys[i], this.keys[i - 1]) <= 0) {
                issues.push(`Key order violation at index ${i}`);
            }
        }
        if (!this.leaf) {
            for (let i = 0; i <= this.n; i++) {
                if (!this.children[i]) {
                    issues.push(`Missing child at index ${i} (node has ${this.n} keys)`);
                } else {
                    const childIssues = this.children[i].verify(false);
                    issues.push(...childIssues);
                }
            }
        }
        return issues;
    }
}

class BTreeIndex {
    constructor(order = 4) {
        this._root = null;
        this._order = order;
        this._size = 0;
    }

    insert(key, value) {
        // null/undefined are "no value" and are never indexed (queries on null scan)
        if (key === undefined || key === null) return;

        // Check for exact duplicate (key, value) to keep _size accurate
        if (this._root) {
            const existing = this._root.search(key);
            if (existing && existing.has(value)) {
                return; // Already present, no-op
            }
        }

        if (!this._root) {
            this._root = new BTreeNode(this._order, true);
            this._root.keys[0] = key;
            this._root.values[0] = new Set([value]);
            this._root.n = 1;
        } else {
            if (this._root.n === 2 * this._order - 1) {
                const s = new BTreeNode(this._order, false);
                s.children[0] = this._root;
                s.splitChild(0, this._root);

                let i = 0;
                const cmp = _btreeCmp(s.keys[0], key);
                if (cmp === 0) {
                    if (!s.values[0]) s.values[0] = new Set();
                    s.values[0].add(value);
                } else {
                    if (cmp < 0) i++;
                    s.children[i].insertNonFull(key, value);
                }

                this._root = s;
            } else {
                this._root.insertNonFull(key, value);
            }
        }
        this._size++;
    }

    find(key) {
        if (!this._root) return [];
        const values = this._root.search(key);
        return values ? Array.from(values) : [];
    }

    contains(key) {
        if (!this._root) return false;
        return this._root.search(key) !== null;
    }

    range(min, max, excludeMin = false, excludeMax = false) {
        if (!this._root) return [];
        const results = [];
        this._root.rangeSearch(min, max, results, excludeMin, excludeMax);
        return results;
    }

    rangeFrom(min, excludeMin = false) {
        if (!this._root) return [];
        const results = [];
        this._root.rangeSearch(min, null, results, excludeMin, false);
        return results;
    }

    rangeTo(max, excludeMax = false) {
        if (!this._root) return [];
        const results = [];
        this._root.rangeSearch(null, max, results, false, excludeMax);
        return results;
    }

    remove(key, value) {
        if (!this._root) return;
        const existing = this._root.search(key);
        if (existing && existing.has(value)) {
            this._root.remove(key, value);
            if (this._root.n === 0 && !this._root.leaf && this._root.children[0]) {
                this._root = this._root.children[0];
            }
            this._size--;
        }
    }

    verify() {
        if (!this._root) return { healthy: true, issues: [] };
        const issues = this._root.verify();
        if (issues.length > 0) {
            console.warn('BTree index issues detected (rebuild required):', issues);
        }
        return {
            healthy: issues.length === 0,
            issues,
            requiresRebuild: issues.length > 0
        };
    }

    clear() {
        this._root = null;
        this._size = 0;
    }

    get size() {
        return this._size;
    }

    /**
     * Export all entries as a flat sorted array for persistence.
     * Format: [[key, [docId1, docId2, ...]], ...]
     * @returns {Array}
     */
    toSortedEntries() {
        if (!this._root) return [];
        const entries = [];
        this._collectInOrder(this._root, entries);
        return entries;
    }

    /** @private In-order traversal to collect all key-value pairs */
    _collectInOrder(node, entries) {
        for (let i = 0; i < node.n; i++) {
            if (!node.leaf && node.children[i]) {
                this._collectInOrder(node.children[i], entries);
            }
            if (node.values[i] && node.values[i].size > 0) {
                entries.push([node.keys[i], Array.from(node.values[i])]);
            }
        }
        if (!node.leaf && node.children[node.n]) {
            this._collectInOrder(node.children[node.n], entries);
        }
    }

    /**
     * Restore a BTreeIndex from persisted sorted entries via O(n) bottom-up bulk-load.
     * Builds leaf nodes directly from sorted data, then constructs internal levels
     * using pre-extracted separators — no individual insert() calls, no comparisons,
     * and no child mutation (which avoids orphaning subtrees at depth ≥ 3).
     * @param {Array} entries - [[key, [docId1, ...]], ...] — MUST be sorted by key
     * @param {number} [order=4]
     * @returns {BTreeIndex}
     */
    static fromSortedEntries(entries, order = 4) {
        if (!Array.isArray(entries) || entries.length === 0) return new BTreeIndex(order);
        // Filter out null/undefined keys
        const clean = [];
        for (let i = 0; i < entries.length; i++) {
            if (entries[i][0] !== undefined && entries[i][0] !== null) clean.push(entries[i]);
        }
        return BTreeIndex._bulkLoad(clean.length, i => clean[i][0], i => new Set(clean[i][1]), order);
    }

    /**
     * Compact persisted form (struct-of-arrays): keys as a Float64Array when
     * every key is a number (otherwise a plain array), an interned docId table,
     * and every posting list concatenated into one Int32Array. Restoring is
     * dominated by typed-array copies instead of one small array per key.
     * @returns {{ keys: Float64Array|Array, offsets: Int32Array, postings: Int32Array, docIds: Array }}
     */
    toPersistable() {
        const keys = [];
        const offsets = [0];
        const postings = [];
        const docIds = [];
        const ord = new Map();
        let allNumbers = true;

        const visit = (node) => {
            for (let i = 0; i < node.n; i++) {
                if (!node.leaf && node.children[i]) visit(node.children[i]);
                const set = node.values[i];
                if (set && set.size > 0) {
                    const key = node.keys[i];
                    if (typeof key !== 'number') allNumbers = false;
                    keys.push(key);
                    for (const id of set) {
                        let o = ord.get(id);
                        if (o === undefined) { o = docIds.length; docIds.push(id); ord.set(id, o); }
                        postings.push(o);
                    }
                    offsets.push(postings.length);
                }
            }
            if (!node.leaf && node.children[node.n]) visit(node.children[node.n]);
        };
        if (this._root) visit(this._root);

        return {
            keys: allNumbers ? Float64Array.from(keys) : keys,
            offsets: Int32Array.from(offsets),
            postings: Int32Array.from(postings),
            docIds
        };
    }

    /**
     * Restore from toPersistable() output. Returns null if the shape is not recognised.
     * @param {object} p
     * @param {number} [order=4]
     * @returns {BTreeIndex|null}
     */
    static fromPersistable(p, order = 4) {
        if (!p || !p.keys || !p.offsets || !p.postings || !Array.isArray(p.docIds)) return null;
        const keys = p.keys;
        const offsets = p.offsets instanceof Int32Array ? p.offsets : Int32Array.from(p.offsets);
        const postings = p.postings instanceof Int32Array ? p.postings : Int32Array.from(p.postings);
        const docIds = p.docIds;
        const n = offsets.length - 1;
        if (n < 0 || keys.length < n) return null;
        return BTreeIndex._bulkLoad(n, i => keys[i], i => {
            const set = new Set();
            const end = offsets[i + 1];
            for (let j = offsets[i]; j < end; j++) set.add(docIds[postings[j]]);
            return set;
        }, order);
    }

    /**
     * O(n) bottom-up bulk load from n entries given by accessors (each entry is
     * read exactly once). Builds leaf nodes from the sorted data, then internal
     * levels from pre-extracted separators — no individual insert() calls.
     *
     * The loader trusts the order of its input, but verifies it in one linear
     * pass: entries persisted under an older comparator (or a damaged blob)
     * are sorted and merged instead of being built into an unsearchable tree.
     * @private
     */
    static _bulkLoad(n, keyAt, setAt, order = 4) {
        const tree = new BTreeIndex(order);
        if (n === 0) return tree;

        const maxKeys = 2 * order - 1;

        let sorted = true;
        for (let i = 1; i < n; i++) {
            if (_btreeCmp(keyAt(i - 1), keyAt(i)) >= 0) { sorted = false; break; }
        }
        if (!sorted) {
            const entries = new Array(n);
            for (let i = 0; i < n; i++) entries[i] = [keyAt(i), setAt(i)];
            entries.sort((x, y) => _btreeCmp(x[0], y[0]));
            const merged = [];
            for (const entry of entries) {
                const last = merged[merged.length - 1];
                if (last && _btreeCmp(last[0], entry[0]) === 0) {
                    for (const v of entry[1]) last[1].add(v);
                } else {
                    merged.push(entry);
                }
            }
            n = merged.length;
            keyAt = i => merged[i][0];
            setAt = i => merged[i][1];
        }

        let totalSize = 0;

        // ---------------------------------------------------------------
        // Step 1: Build leaf nodes AND pre-extract inter-leaf separators.
        //
        // In a B-tree (not B+) some keys live at internal nodes. We decide
        // up-front which entries become leaf data and which become separator
        // keys for parent nodes.
        //
        // Layout: L0  S0  L1  S1  ...  S(n-2)  L(n-1)
        //         ↑leaf  ↑sep  ↑leaf          ↑last leaf (no trailing sep)
        // ---------------------------------------------------------------

        // N entries = numLeaves * leafEntries + (numLeaves - 1) separators
        const numLeaves = n <= maxKeys ? 1 : Math.ceil((n + 1) / (maxKeys + 1));

        // Distribute entries among leaves as evenly as possible
        const totalLeafEntries = n - (numLeaves - 1);
        const basePerLeaf = Math.floor(totalLeafEntries / numLeaves);
        const extraLeaves = totalLeafEntries - basePerLeaf * numLeaves;

        const leaves = [];
        const separators = []; // entry indices
        let pos = 0;

        for (let li = 0; li < numLeaves; li++) {
            const count = basePerLeaf + (li < extraLeaves ? 1 : 0);
            const node = new BTreeNode(order, true);

            for (let j = 0; j < count; j++) {
                const set = setAt(pos);
                node.keys[j] = keyAt(pos);
                node.values[j] = set;
                node.n++;
                totalSize += set.size;
                pos++;
            }
            leaves.push(node);

            // Extract separator between this leaf and the next (not after the last)
            if (li < numLeaves - 1) {
                separators.push(pos++);
            }
        }

        // ---------------------------------------------------------------
        // Step 2: Build internal levels bottom-up using pre-extracted
        // separators. Children are never mutated, so no subtrees are lost.
        // ---------------------------------------------------------------
        let level = leaves;
        let seps = separators; // seps[j] separates level[j] and level[j + 1]

        while (level.length > 1) {
            // Spread the children evenly over ceil(c / (maxKeys + 1)) parents.
            // Greedy filling (7 separators per parent, remainder to the last)
            // produced a key-less parent whenever c ≡ 1 (mod 8).
            const c = level.length;
            const numParents = Math.ceil(c / (maxKeys + 1));
            const base = Math.floor(c / numParents);
            const extra = c % numParents;
            const parents = [];
            const nextSeps = [];
            let ci = 0;

            for (let k = 0; k < numParents; k++) {
                const count = base + (k < extra ? 1 : 0); // children of this parent (2..maxKeys+1)
                const parent = new BTreeNode(order, false);
                parent.children[0] = level[ci];
                for (let j = 1; j < count; j++) {
                    const sepIdx = seps[ci + j - 1];
                    const set = setAt(sepIdx);
                    parent.keys[j - 1] = keyAt(sepIdx);
                    parent.values[j - 1] = set;
                    parent.children[j] = level[ci + j];
                    parent.n++;
                    totalSize += set.size;
                }
                ci += count;
                parents.push(parent);
                // The separator between this parent's last child and the next parent's first
                if (k < numParents - 1) nextSeps.push(seps[ci - 1]);
            }

            level = parents;
            seps = nextSeps;
        }

        tree._root = level[0];
        tree._size = totalSize;
        return tree;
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
 * it), so no per-document forward map is kept in memory or on disk.
 */
class TextIndex {
    constructor() {
        this._postings = new Map();  // token → { arr: Int32Array, len: number, shared: boolean }
        this._docIds = [];           // ordinal → docId (null when freed)
        this._ordinal = new Map();   // docId → ordinal
        this._free = [];             // freed ordinals for reuse
        this._count = 0;
        this._segmenter = typeof Intl !== 'undefined' && Intl.Segmenter ?
            new Intl.Segmenter(undefined, { granularity: 'word' }) : null;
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
        if (this._segmenter) {
            words = [];
            for (const seg of this._segmenter.segment(lower)) {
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

    /** Unique tokens of a text, in first-seen order. */
    _uniqueTokens(text) {
        const tokens = this._tokenize(text);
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
        if (lo < len && arr[lo] === ord) return; // already present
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

    addDocument(text, docId) {
        if (typeof text !== 'string') return;
        let ord = this._ordinal.get(docId);
        if (ord === undefined) {
            ord = this._free.length > 0 ? this._free.pop() : this._docIds.length;
            this._docIds[ord] = docId;
            this._ordinal.set(docId, ord);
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
        if (typeof text === 'string') {
            const tokens = this._uniqueTokens(text);
            for (let i = 0; i < tokens.length; i++) this._postingRemove(tokens[i], ord);
        } else {
            for (const token of Array.from(this._postings.keys())) this._postingRemove(token, ord);
        }
        this._docIds[ord] = null;
        this._ordinal.delete(docId);
        this._free.push(ord);
        this._count--;
    }

    updateDocument(docId, newText, oldText) {
        if (this._ordinal.has(docId)) this.removeDocument(docId, oldText);
        if (typeof newText === 'string') this.addDocument(newText, docId);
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
        this._count = 0;
    }

    // ---- Persistence ----

    /**
     * Export: all posting lists concatenated into one Int32Array.
     * Format: { tokens, offsets: Int32Array(t+1), postings: Int32Array, docIds, tokv }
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
        return { tokens, offsets, postings, docIds: this._docIds.slice(), tokv: TextIndex.TOKENIZER_VERSION };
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

        if (data.postings && data.offsets && Array.isArray(data.tokens) && Array.isArray(data.docIds)) {
            const postings = data.postings instanceof Int32Array ? data.postings : Int32Array.from(data.postings);
            const offsets = data.offsets instanceof Int32Array ? data.offsets : Int32Array.from(data.offsets);
            idx._docIds = data.docIds.slice();
            for (let ord = 0; ord < idx._docIds.length; ord++) {
                const id = idx._docIds[ord];
                if (id === null || id === undefined) { idx._docIds[ord] = null; idx._free.push(ord); }
                else { idx._ordinal.set(id, ord); idx._count++; }
            }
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
            this._dirty = true;
            return;
        }
        const i = this._n;
        this._ensureCapacity(i + 1);
        this._lat[i] = coords.lat;
        this._lng[i] = coords.lng;
        this._ids[i] = docId;
        this._pos.set(docId, i);
        this._n = i + 1;
        this._dirty = true;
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

    /** Indices 0..n-1 ordered by keys[i] — LSD radix sort, 2 passes of 16 bits, integer-only. */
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
        const minLat = clat - latDeg, maxLat = clat + latDeg;
        const minLng = clng - lngDeg, maxLng = clng + lngDeg;
        const threshSq = latDeg * latDeg;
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
        }
        idx._dirty = true;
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
        this._map = new Map(); // value → Set<docId>
        this._count = 0;
    }

    insert(value, docId) {
        if (value === undefined || value === null) return;
        let bucket = this._map.get(value);
        if (!bucket) {
            bucket = new Set();
            this._map.set(value, bucket);
        }
        if (!bucket.has(docId)) {
            bucket.add(docId);
            this._count++;
        }
    }

    find(value) {
        const bucket = this._map.get(value);
        return bucket ? Array.from(bucket) : [];
    }

    remove(value, docId) {
        const bucket = this._map.get(value);
        if (bucket && bucket.delete(docId)) {
            this._count--;
            if (bucket.size === 0) this._map.delete(value);
        }
    }

    has(value) {
        return this._map.has(value);
    }

    clear() {
        this._map.clear();
        this._count = 0;
    }

    get size() {
        return this._count;
    }

    /**
     * Export for persistence. Format: [[value, [docId, ...]], ...]
     * @returns {Array}
     */
    toSerializable() {
        const entries = [];
        for (const [value, docIds] of this._map) {
            entries.push([value, Array.from(docIds)]);
        }
        return entries;
    }

    /**
     * Restore from persisted data.
     * @param {Array} entries - [[value, [docId, ...]], ...]
     * @returns {HashIndex}
     */
    static fromSerialized(entries) {
        const idx = new HashIndex();
        if (!Array.isArray(entries)) return idx;
        for (const [value, docIds] of entries) {
            if (value === undefined || value === null) continue;
            const bucket = new Set(docIds);
            idx._map.set(value, bucket);
            idx._count += bucket.size;
        }
        return idx;
    }

    /**
     * Verify index integrity.
     * @returns {{ healthy: boolean, issues: Array, requiresRebuild: boolean }}
     */
    verify() {
        const issues = [];
        for (const [value, bucket] of this._map) {
            if (!(bucket instanceof Set)) {
                issues.push(`Value '${value}' has non-Set bucket`);
            }
        }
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

/**
 * Index lifecycle:
 *
 *   definitions ──▶ restore from __meta blob ──▶ ready
 *                └─▶ (missing / stale / unreadable) ──▶ rebuild by scanning ──▶ ready
 *
 * Neither path blocks Collection.init(). While an index is 'restoring' or
 * 'rebuilding', writes that touch it are buffered and replayed before it is
 * marked ready, so the structure never misses a change. Queries can use an
 * index that is 'ready'; one that is 'restoring' is awaited (fast: a decode);
 * one that is 'rebuilding' is skipped in favour of a scan.
 *
 * Persistence: each index is stored as ONE record in the __meta store whose
 * `_blob` is a TurboSerial-encoded Uint8Array — a single memcpy for IDB's
 * structured clone instead of a clone of every nested array. Records written
 * by older versions (nested arrays in the documents store under
 * `__lacerta_idx_<name>`) are still read, migrated on first persist, and
 * deleted afterwards.
 */
class IndexManager {
    constructor(collection) {
        this._collection = collection;
        this._serializer = collection.database._serializer;
        this._base64 = collection.database._base64;
        this._indexes = new Map();       // name → definition
        this._indexData = new Map();     // name → structure (present once ready)
        this._state = new Map();         // name → 'restoring' | 'rebuilding' | 'ready' | 'failed'
        this._ready = new Map();         // name → { promise, resolve }
        this._pendingWrites = new Map(); // name → [{ docId, oldValue, newValue }] while not ready
        this._background = new Set();    // in-flight restore/rebuild promises
        this._legacyToDelete = new Set();// legacy documents-store records to delete after migration

        // Debounced persistence — coalesce many writes into one IDB save
        this._dirtyIndexes = new Set();
        this._persistTimer = null;
        this._persistDelay = 2000; // ms — save at most every 2s
        this._persisting = null;
    }

    get indexes() {
        return this._indexes;
    }

    /** Legacy reserved _id prefix: index blobs used to live in the documents store */
    static get IDX_PREFIX() { return '__lacerta_idx_'; }

    /** __meta key prefix under which this collection's index blobs live */
    static blobPrefix(dbName, collName) {
        return `idx\u0000${dbName}\u0000${collName}\u0000`;
    }

    /** [lower, upper] key range covering every index blob of a collection */
    static blobRange(dbName, collName) {
        const prefix = IndexManager.blobPrefix(dbName, collName);
        return [prefix, prefix + '\uffff'];
    }

    get _dbName() { return this._collection.database.name; }
    get _collName() { return this._collection.name; }
    _metaKey() { return `idxmeta_${this._dbName}_${this._collName}`; }
    _blobKey(indexName) { return `${IndexManager.blobPrefix(this._dbName, this._collName)}${indexName}`; }
    _legacyKey(indexName) { return `${IndexManager.IDX_PREFIX}${indexName}`; }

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
        if (state === 'failed' && error) this._lastError = error;
        if (state === 'restoring' || state === 'rebuilding') {
            const existing = this._ready.get(indexName);
            if (!existing || existing.settled) {
                const entry = { settled: false };
                entry.promise = new Promise(resolve => { entry.resolve = resolve; });
                this._ready.set(indexName, entry);
            }
            if (!this._pendingWrites.has(indexName)) this._pendingWrites.set(indexName, []);
        } else {
            const entry = this._ready.get(indexName);
            if (entry && !entry.settled) {
                entry.settled = true;
                entry.resolve(state);
            }
        }
    }

    _track(promise) {
        this._background.add(promise);
        promise.finally(() => this._background.delete(promise)).catch(() => {});
        return promise;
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
        await this._saveIndexMetadata();
        try {
            await this._rebuild(indexName);
        } catch (e) {
            this._indexes.delete(indexName);
            this._state.delete(indexName);
            this._pendingWrites.delete(indexName);
            this._saveIndexMetadata().catch(() => {});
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
        await this._saveIndexMetadata();
        this._track(this._rebuild(indexName).catch(e => {
            console.warn(`[IndexManager] Background build of '${indexName}' failed:`, e.message);
        }));
        return indexName;
    }

    _define(fieldPath, options) {
        const indexName = options.name || fieldPath;

        if (this._indexes.has(indexName)) {
            throw new LacertaDBError(`Index '${indexName}' already exists`, 'INDEX_EXISTS');
        }

        this._indexes.set(indexName, {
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

    /**
     * Full rebuild: scan all documents from IDB, extract field values, build index.
     * This is the SLOW path — only used on first-ever index creation or when
     * persisted index data is missing/corrupt. Writes that arrive during the
     * scan are buffered and replayed before the index is marked ready.
     */
    rebuildIndex(indexName) {
        return this._rebuild(indexName);
    }

    /** Rebuild every defined index (used after clear()). */
    async rebuildAll() {
        for (const indexName of this._indexes.keys()) {
            await this._rebuild(indexName);
        }
    }

    async _rebuild(indexName) {
        const index = this._indexes.get(indexName);
        if (!index) {
            throw new LacertaDBError(`Index '${indexName}' not found`, 'INDEX_NOT_FOUND');
        }

        this._setState(indexName, 'rebuilding');
        this._indexData.delete(indexName);
        const indexData = this._createIndexStructure(index.type);

        try {
            await this._scanInto(index, indexData, indexName);
        } catch (e) {
            this._pendingWrites.delete(indexName);
            this._setState(indexName, 'failed', e);
            throw e;
        }

        this._replayPending(indexName, index, indexData);
        this._indexData.set(indexName, indexData);
        this._setState(indexName, 'ready');

        // Persist immediately after a full rebuild so next load is fast
        await this._persistIndex(indexName);
    }

    async _scanInto(index, indexData, indexName) {
        let lastKey = null;
        const batchSize = 200;
        const encryption = this._collection.database.encryption;

        while (true) {
            const batch = await this._collection._indexedDB.getBatch(
                this._collection._db,
                this._collection._storeName,
                lastKey,
                batchSize
            );

            if (batch.length === 0) break;
            lastKey = batch[batch.length - 1]._id;

            // Unpack the whole batch concurrently — decrypt/decompress are async
            // and independent, so awaiting them one by one only adds latency.
            const docs = await Promise.all(batch.map(async docData => {
                if (typeof docData._id === 'string' && docData._id.startsWith(IndexManager.IDX_PREFIX)) {
                    return null; // legacy persisted index entry
                }
                if (!docData.packedData) return docData;
                const d = new Document(docData, {
                    compressed: docData._compressed,
                    encrypted: docData._encrypted
                }, this._serializer);
                try {
                    await d.unpack(encryption);
                } catch (e) {
                    // A single unreadable document must not abort the rebuild.
                    console.warn(`[IndexManager] Skipping '${docData._id}' during rebuild of '${indexName}':`, e.message);
                    return null;
                }
                return d.objectOutput();
            }));

            for (const doc of docs) {
                if (!doc) continue;

                let value = this._getFieldValue(doc, index.fieldPath);

                if (index.sparse && (value === null || value === undefined)) {
                    continue;
                }

                if (index.hashed) {
                    value = await this._hashKeys(value);
                }

                if (index.unique && IndexManager._isKeyedType(index.type)) {
                    for (const key of IndexManager._expandKeys(value)) {
                        const holders = indexData.find(key);
                        if (holders.length > 0 && holders[0] !== doc._id) {
                            throw new LacertaDBError(
                                `Unique index '${indexName}' cannot be built: value ${IndexManager._describeKey(key)} appears in more than one document`,
                                'UNIQUE_CONSTRAINT_VIOLATION'
                            );
                        }
                    }
                }

                this._addToIndex(indexData, value, doc._id, index.type);
            }

            if (batch.length < batchSize) break;
        }
    }

    // ---- Restore ----

    /**
     * Load index definitions and start restoring their data in the background.
     * @param {{ definitions: object|null, blobs: Array<object> }|null} [preloaded]
     *        records read by Collection.init() in a single __meta transaction.
     *        When omitted, they are read here.
     */
    async loadIndexMetadata(preloaded = null) {
        const idb = this._collection._db;
        let defRecord = null;
        let blobs = [];

        if (preloaded) {
            defRecord = preloaded.definitions || null;
            blobs = preloaded.blobs || [];
        } else if (idb && idb.objectStoreNames.contains('__meta')) {
            const [def, range] = await Database._metaRead(idb, [
                { key: this._metaKey() },
                { range: IndexManager.blobRange(this._dbName, this._collName) }
            ]);
            defRecord = def;
            blobs = range || [];
        }

        let bytes = _metaBytes(defRecord, this._base64);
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

        if (!bytes) return;

        let metadata;
        try {
            metadata = this._serializer.deserialize(bytes);
        } catch (error) {
            console.error('Failed to load index metadata:', error);
            return;
        }
        if (!metadata || !Array.isArray(metadata.indexes)) return;

        for (const indexDef of metadata.indexes) {
            const { name, ...index } = indexDef;
            this._indexes.set(name, index);
        }

        if (legacyLsKey) {
            // Migrate definitions to IDB; drop the localStorage copy once written
            this._saveIndexMetadata().then(() => _lsRemove(legacyLsKey)).catch(() => {});
        }

        const blobByKey = new Map();
        for (const record of blobs) {
            if (record && record._id) blobByKey.set(record._id, record);
        }

        for (const indexName of this._indexes.keys()) {
            this._startRestore(indexName, blobByKey.get(this._blobKey(indexName)) || null);
        }
    }

    _startRestore(indexName, record) {
        this._setState(indexName, 'restoring');
        const promise = (async () => {
            // Yield a macrotask: init() resolves first, each index decodes in its own task.
            await new Promise(resolve => setTimeout(resolve, 0));
            let structure = null;
            try {
                structure = this._structureFromRecord(indexName, record);
            } catch (e) {
                console.warn(`[IndexManager] Persisted index '${indexName}' is unreadable, will rebuild:`, e.message);
            }
            if (!structure && !record) {
                try {
                    structure = await this._restoreFromLegacy(indexName);
                } catch (e) {
                    structure = null;
                }
            }

            if (structure) {
                const index = this._indexes.get(indexName);
                if (!index) return; // dropped meanwhile
                this._replayPending(indexName, index, structure);
                this._indexData.set(indexName, structure);
                this._setState(indexName, 'ready');
                if (this._legacyToDelete.has(indexName)) {
                    this._schedulePersist(indexName); // migrate to the new format, then drop the legacy record
                }
                return;
            }

            if (!this._indexes.has(indexName)) return;
            await this._rebuild(indexName);
        })().catch(e => {
            console.warn(`[IndexManager] Could not restore or rebuild index '${indexName}':`, e.message);
        });
        return this._track(promise);
    }

    /** Build a structure from a __meta blob record, or return null when it can't be used. */
    _structureFromRecord(indexName, record) {
        if (!record) return null;
        const index = this._indexes.get(indexName);
        if (!index) return null;

        // Type guard: reject if persisted type doesn't match current definition
        if (record._type && record._type !== index.type) {
            console.warn(`[IndexManager] Type mismatch for '${indexName}': stored=${record._type}, expected=${index.type}`);
            return null;
        }

        let payload = null;
        if (record._blob instanceof Uint8Array) {
            payload = this._serializer.deserialize(record._blob);
        } else if (record._blob instanceof ArrayBuffer) {
            payload = this._serializer.deserialize(new Uint8Array(record._blob));
        } else if (record._entries !== undefined) {
            payload = { entries: record._entries }; // legacy nested-array format
        } else if (record._data !== undefined) {
            payload = { data: record._data };
        }
        if (!payload) return null;

        return this._structureFromPayload(index.type, payload);
    }

    _structureFromPayload(type, payload) {
        switch (type) {
            case 'btree':
                if (payload.keys) return BTreeIndex.fromPersistable(payload, 4);
                if (!Array.isArray(payload.entries)) return null;
                return BTreeIndex.fromSortedEntries(payload.entries, 4);
            case 'hash':
                if (!Array.isArray(payload.entries)) return null;
                return HashIndex.fromSerialized(payload.entries);
            case 'text':
                // Only the typed-postings format of the current tokenizer is restored;
                // anything else (0.14/early-0.15 blobs) is rebuilt in the background.
                if (!payload.data || !payload.data.postings || payload.data.tokv !== TextIndex.TOKENIZER_VERSION) return null;
                return TextIndex.fromSerialized(payload.data);
            case 'geo':
                if (!payload.data || !payload.data.coords || !payload.data.docIds) return null;
                return GeoIndex.fromSerialized(payload.data);
            default:
                return null;
        }
    }

    /** Read a pre-0.15 index record from the documents store, if one exists. */
    async _restoreFromLegacy(indexName) {
        const stored = await this._collection._indexedDB.get(
            this._collection._db, this._collection._storeName, this._legacyKey(indexName)
        );
        if (!stored) return null;
        // Whether it converts or the index gets rebuilt, the legacy record is
        // deleted once the new-format blob has been written.
        this._legacyToDelete.add(indexName);
        return this._structureFromRecord(indexName, stored);
    }

    // ---- Persistence ----

    /**
     * Persist a single index to the __meta store.
     * @param {string} indexName
     */
    async _persistIndex(indexName) {
        const payload = this._buildIndexPayload(indexName);
        if (!payload) return;
        return this._writeIndexPayloads([payload]);
    }

    /**
     * Serialize one index to a storable record. SYNCHRONOUS on purpose: it must
     * be callable from destroy() before _indexData is cleared.
     * @param {string} indexName
     * @returns {object|null} record, or null if the index can't be serialized
     * @private
     */
    _buildIndexPayload(indexName) {
        const indexData = this._indexData.get(indexName);
        const index = this._indexes.get(indexName);
        if (!indexData || !index) return null;

        try {
            let body;
            switch (index.type) {
                case 'btree':
                    if (!(indexData instanceof BTreeIndex)) return null;
                    body = indexData.toPersistable();
                    break;
                case 'hash':
                    if (!(indexData instanceof HashIndex)) return null;
                    body = { entries: indexData.toSerializable() };
                    break;
                case 'text':
                    if (!(indexData instanceof TextIndex)) return null;
                    body = { data: indexData.toSerializable() };
                    break;
                case 'geo':
                    if (!(indexData instanceof GeoIndex)) return null;
                    body = { data: indexData.toSerializable() };
                    break;
                default:
                    return null; // Unknown type, skip
            }

            return {
                _id: this._blobKey(indexName),
                _index: indexName,
                _type: index.type,
                _persisted_at: Date.now(),
                _size: indexData.size || 0,
                _blob: _ownBytes(this._serializer.serialize(body))
            };
        } catch (e) {
            console.warn(`[IndexManager] Failed to serialize index '${indexName}':`, e.message);
            return null;
        }
    }

    /**
     * Write pre-built index records to IDB in one transaction.
     * @param {Array<object>} payloads
     * @private
     */
    async _writeIndexPayloads(payloads) {
        if (payloads.length === 0) return;
        const idb = this._collection._db;
        if (!idb || !idb.objectStoreNames.contains('__meta')) return;
        try {
            await Database._writeMetaMany(idb, payloads);
        } catch (e) {
            console.warn('[IndexManager] Failed to persist index data; will retry:', e.message);
            for (const payload of payloads) this._dirtyIndexes.add(payload._index);
            this._schedulePersist();
            return;
        }
        // Migration complete for indexes that came from the legacy format
        for (const payload of payloads) {
            if (this._legacyToDelete.delete(payload._index)) {
                this._collection._indexedDB.delete(
                    this._collection._db, this._collection._storeName, this._legacyKey(payload._index)
                ).catch(() => {});
            }
        }
    }

    /**
     * Schedule a debounced persist for modified indexes.
     * Coalesces rapid writes into a single IDB save.
     * @param {string} [indexName]
     */
    _schedulePersist(indexName) {
        if (indexName !== undefined) this._dirtyIndexes.add(indexName);
        if (this._persistTimer) return;

        this._persistTimer = setTimeout(() => {
            this._persistTimer = null;
            this._persistDirty();
        }, this._persistDelay);
    }

    _persistDirty() {
        if (this._persisting) return this._persisting;
        const payloads = [];
        for (const name of this._dirtyIndexes) {
            if (!this.isReady(name)) continue; // will be persisted when its rebuild completes
            const payload = this._buildIndexPayload(name);
            if (payload) payloads.push(payload);
        }
        this._dirtyIndexes.clear();
        this._persisting = this._writeIndexPayloads(payloads).finally(() => {
            this._persisting = null;
        });
        return this._persisting;
    }

    /** Flush any pending index persistence immediately (e.g., before close) */
    async flushPersistence() {
        if (this._persistTimer) {
            clearTimeout(this._persistTimer);
            this._persistTimer = null;
        }
        if (this._persisting) await this._persisting;
        if (this._dirtyIndexes.size > 0) await this._persistDirty();
    }

    // ---- Structures ----

    _createIndexStructure(type) {
        switch (type) {
            case 'btree':
                return new BTreeIndex();
            case 'hash':
                return new HashIndex();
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
        return type === 'btree' || type === 'hash';
    }

    /**
     * Multikey expansion: an array value indexes each element (MongoDB
     * semantics), so { tags: 'a' } finds { tags: ['a', 'b'] } through the
     * index exactly as the scan does. null/undefined never produce keys.
     */
    static _expandKeys(value) {
        if (Array.isArray(value)) {
            const keys = [];
            for (let i = 0; i < value.length; i++) {
                const v = value[i];
                if (v !== undefined && v !== null && !Array.isArray(v)) keys.push(v);
            }
            return keys;
        }
        return value === undefined || value === null ? [] : [value];
    }

    static _describeKey(key) {
        try { return JSON.stringify(key); } catch (e) { return String(key); }
    }

    _addToIndex(indexData, value, docId, type) {
        switch (type) {
            case 'btree':
            case 'hash':
                for (const key of IndexManager._expandKeys(value)) indexData.insert(key, docId);
                break;
            case 'text':
                indexData.addDocument(value, docId);
                break;
            case 'geo':
                indexData.addPoint(value, docId);
                break;
        }
    }

    _applyChange(index, indexData, docId, oldValue, newValue) {
        switch (index.type) {
            case 'btree':
            case 'hash':
                for (const key of IndexManager._expandKeys(oldValue)) indexData.remove(key, docId);
                for (const key of IndexManager._expandKeys(newValue)) indexData.insert(key, docId);
                break;
            case 'text':
                if (oldValue !== undefined || newValue !== undefined) {
                    indexData.updateDocument(docId, typeof newValue === 'string' ? newValue : undefined,
                        typeof oldValue === 'string' ? oldValue : undefined);
                }
                break;
            case 'geo':
                if (oldValue) indexData.removePoint(docId);
                if (newValue) indexData.addPoint(newValue, docId);
                break;
        }
    }

    _replayPending(indexName, index, indexData) {
        const queue = this._pendingWrites.get(indexName);
        this._pendingWrites.delete(indexName);
        if (!queue || queue.length === 0) return;
        for (const w of queue) {
            this._applyChange(index, indexData, w.docId, w.oldValue, w.newValue);
        }
        this._schedulePersist(indexName);
    }

    async _hashVal(val) {
        const msg = new TextEncoder().encode(String(val));
        const hash = await crypto.subtle.digest('SHA-256', msg);
        return this._base64.encode(new Uint8Array(hash));
    }

    /** Hash a value for a hashed index — element-wise for arrays (multikey). */
    async _hashKeys(value) {
        if (value === undefined || value === null) return value;
        if (Array.isArray(value)) {
            const out = [];
            for (const v of value) if (v !== undefined && v !== null) out.push(await this._hashVal(v));
            return out;
        }
        return this._hashVal(value);
    }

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

        // `exact` means the index answers this field condition completely, so
        // Collection.query() can skip re-evaluating it (it still evaluates the
        // other fields). Text and geo conditions are the ones worth skipping:
        // their scan-side evaluation tokenizes or does trigonometry per document.
        if (index.type === 'text') {
            if (!_isPlainObject(cond) || typeof cond.$search !== 'string') return null;
            return { predicate: { $search: cond.$search }, exact: Object.keys(cond).length === 1 };
        }
        if (index.type === 'geo') {
            if (!_isPlainObject(cond)) return null;
            const single = Object.keys(cond).length === 1;
            if (cond.$near && _isGeoPoint(cond.$near.coordinates)) return { predicate: { $near: cond.$near }, exact: single };
            if (cond.$within) return { predicate: { $within: cond.$within }, exact: single };
            return null;
        }

        const keyable = v => v !== undefined && v !== null && !Array.isArray(v) && !(v instanceof RegExp) &&
            !_isPlainObject(v) && !(index.type === 'hash' && typeof v === 'object');

        if (cond instanceof RegExp) return null;
        if (!_isPlainObject(cond) || Object.keys(cond).length === 0 || Object.keys(cond)[0].charCodeAt(0) !== 36) {
            return keyable(cond) ? { predicate: { $eq: cond }, exact: false } : null; // literal
        }

        if (cond.$eq !== undefined) return keyable(cond.$eq) ? { predicate: { $eq: cond.$eq }, exact: false } : null;
        if (cond.$in !== undefined) {
            return Array.isArray(cond.$in) && cond.$in.length > 0 && cond.$in.every(keyable)
                ? { predicate: { $in: cond.$in }, exact: false } : null;
        }
        if (index.type === 'btree' && !index.hashed) {
            const range = {};
            for (const op of ['$gt', '$gte', '$lt', '$lte']) {
                if (cond[op] !== undefined && keyable(cond[op])) range[op] = cond[op];
            }
            if (Object.keys(range).length > 0) return { predicate: range, exact: false };
        }
        return null;
    }

    /**
     * Check `doc` against every unique index before it is written.
     * @param {string} docId id the document will have (its own entries are ignored)
     * @param {object} doc document data
     * @param {Map} [batchSeen] per-batch memory so two new documents in one
     *        batch cannot share a unique value
     * @returns {Promise<string|null>} violation message, or null when clear
     */
    async checkUnique(docId, doc, batchSeen = null) {
        for (const [indexName, index] of this._indexes) {
            if (!index.unique || !IndexManager._isKeyedType(index.type)) continue;

            let value = this._getFieldValue(doc, index.fieldPath);
            if (value === undefined || value === null) continue;
            if (index.hashed) value = await this._hashKeys(value);
            const keys = IndexManager._expandKeys(value);
            if (keys.length === 0) continue;

            if (this._state.get(indexName) !== 'ready') await this.whenReady(indexName);
            const indexData = this._indexData.get(indexName);

            for (const key of keys) {
                if (indexData) {
                    const holders = indexData.find(key);
                    for (let i = 0; i < holders.length; i++) {
                        if (holders[i] !== docId) {
                            return `Unique index '${indexName}': value ${IndexManager._describeKey(key)} already exists`;
                        }
                    }
                }
                if (batchSeen) {
                    let seenKeys = batchSeen.get(indexName);
                    if (!seenKeys) { seenKeys = new Map(); batchSeen.set(indexName, seenKeys); }
                    const owner = seenKeys.get(key);
                    if (owner !== undefined && owner !== docId) {
                        return `Unique index '${indexName}': value ${IndexManager._describeKey(key)} appears twice in this batch`;
                    }
                    seenKeys.set(key, docId);
                }
            }
        }
        return null;
    }

    // ---- Writes ----

    async updateIndexForDocument(docId, oldDoc, newDoc) {
        for (const [indexName, index] of this._indexes) {
            const state = this._state.get(indexName);
            if (state === 'failed') continue;

            let oldValue = oldDoc ? this._getFieldValue(oldDoc, index.fieldPath) : undefined;
            let newValue = newDoc ? this._getFieldValue(newDoc, index.fieldPath) : undefined;

            if (index.hashed) {
                oldValue = await this._hashKeys(oldValue);
                newValue = await this._hashKeys(newValue);
            }

            if (oldValue === newValue) continue;

            const indexData = this._indexData.get(indexName);
            if (this._state.get(indexName) !== 'ready' || !indexData) {
                // Not ready: buffer, replayed before the index becomes ready
                const queue = this._pendingWrites.get(indexName);
                if (queue) queue.push({ docId, oldValue, newValue });
                continue;
            }

            this._applyChange(index, indexData, docId, oldValue, newValue);
            this._schedulePersist(indexName);
        }
    }

    // ---- Queries ----

    async query(indexName, queryOptions) {
        const index = this._indexes.get(indexName);
        if (!index) {
            throw new LacertaDBError(`Index '${indexName}' not found`, 'INDEX_NOT_FOUND');
        }

        if (this._state.get(indexName) !== 'ready') {
            // restoring (a decode) or rebuilding (a scan): wait rather than answer from nothing.
            // Collection.query() avoids picking a rebuilding index in the first place.
            await this.whenReady(indexName);
        }
        const indexData = this._indexData.get(indexName);
        if (!this.isReady(indexName) || !indexData) {
            throw new LacertaDBError(`Index '${indexName}' is not ready`, 'INDEX_NOT_READY');
        }

        if (index.hashed) {
            if (_isPlainObject(queryOptions)) {
                const hashed = {};
                if (queryOptions.$eq !== undefined) hashed.$eq = await this._hashVal(queryOptions.$eq);
                if (Array.isArray(queryOptions.$in)) hashed.$in = await Promise.all(queryOptions.$in.map(v => this._hashVal(v)));
                queryOptions = hashed; // ranges are meaningless on hashed keys and are dropped
            } else {
                queryOptions = await this._hashVal(queryOptions);
            }
        }

        return this._queryIndex(indexData, queryOptions, index.type);
    }

    _queryIndex(indexData, options, type) {
        switch (type) {
            case 'btree':
                return this._queryBTree(indexData, options);
            case 'hash':
                return this._queryHash(indexData, options);
            case 'text':
                return this._queryText(indexData, options);
            case 'geo':
                return this._queryGeo(indexData, options);
            default:
                return [];
        }
    }

    _queryBTree(indexData, options) {
        if (typeof options !== 'object' || options === null) {
            return indexData.find(options);
        }

        const results = new Set();

        if (options.$eq !== undefined) {
            const docs = indexData.find(options.$eq);
            docs.forEach(doc => results.add(doc));
            return Array.from(results);
        }

        if (Array.isArray(options.$in)) {
            for (const value of options.$in) {
                const docs = indexData.find(value);
                for (let i = 0; i < docs.length; i++) results.add(docs[i]);
            }
            return Array.from(results);
        }

        const hasGte = options.$gte !== undefined;
        const hasGt  = options.$gt  !== undefined;
        const hasLte = options.$lte !== undefined;
        const hasLt  = options.$lt  !== undefined;

        if (hasGte || hasGt || hasLte || hasLt) {
            const min        = hasGte ? options.$gte : (hasGt ? options.$gt : null);
            const max        = hasLte ? options.$lte : (hasLt ? options.$lt : null);
            const excludeMin = !hasGte && hasGt;
            const excludeMax = !hasLte && hasLt;

            const docs = indexData.range(min, max, excludeMin, excludeMax);
            docs.forEach(doc => results.add(doc));
        }

        return Array.from(results);
    }

    _queryHash(indexData, options) {
        if (typeof options !== 'object' || options === null) {
            return indexData.find(options);
        }
        if (options.$eq !== undefined) {
            return indexData.find(options.$eq);
        }

        if (options.$in !== undefined) {
            const results = new Set();
            for (const value of options.$in) {
                const docs = indexData.find(value);
                for (let i = 0; i < docs.length; i++) results.add(docs[i]);
            }
            return Array.from(results);
        }

        return [];
    }

    _queryText(indexData, options) {
        if (options.$search) {
            return indexData.search(options.$search);
        }
        return [];
    }

    _queryGeo(indexData, options) {
        if (options.$near) {
            return indexData.findNear(
                options.$near.coordinates,
                options.$near.maxDistance === undefined ? Infinity : options.$near.maxDistance
            );
        }
        if (options.$within) {
            return indexData.findWithin(options.$within);
        }
        return [];
    }

    async dropIndex(indexName) {
        this._indexes.delete(indexName);
        this._indexData.delete(indexName);
        this._dirtyIndexes.delete(indexName);
        this._pendingWrites.delete(indexName);
        this._setState(indexName, 'failed'); // settles any waiter
        this._state.delete(indexName);
        this._ready.delete(indexName);
        await this._saveIndexMetadata();

        // Remove persisted index data (new and legacy locations)
        const idb = this._collection._db;
        if (idb && idb.objectStoreNames.contains('__meta')) {
            Database._deleteMeta(idb, this._blobKey(indexName)).catch(() => {});
        }
        this._collection._indexedDB.delete(
            this._collection._db, this._collection._storeName, this._legacyKey(indexName)
        ).catch(() => {});
    }

    _getFieldValue(doc, path) {
        return queryEngine.getFieldValue(doc, path);
    }

    async _saveIndexMetadata() {
        const metadata = {
            indexes: Array.from(this._indexes.entries()).map(([name, index]) => ({
                name,
                ...index
            }))
        };
        const bytes = _ownBytes(this._serializer.serialize(metadata));

        const idb = this._collection._db;
        if (idb && idb.objectStoreNames.contains('__meta')) {
            await Database._writeMeta(idb, this._metaKey(), { bytes });
        } else {
            // Fallback: localStorage
            const key = `lacertadb_${this._dbName}_${this._collName}_indexes`;
            _lsSet(key, this._base64.encode(bytes));
        }
    }

    getIndexStats() {
        const stats = {};
        for (const [name, index] of this._indexes) {
            const indexData = this._indexData.get(name);
            stats[name] = {
                ...index,
                state: this._state.get(name) || 'unknown',
                size: indexData ? indexData.size || indexData.length || 0 : 0,
                memoryUsage: this._estimateMemoryUsage(indexData)
            };
        }
        return stats;
    }

    _estimateMemoryUsage(indexData) {
        if (!indexData) return 0;
        if (indexData instanceof BTreeIndex) return indexData.size * 120;
        if (indexData instanceof TextIndex) {
            // tokens + 4 bytes per posting + the ordinal table
            let bytes = indexData._docIds.length * 48;
            for (const [token, p] of indexData._postings) {
                bytes += token.length * 2 + 32 + p.len * 4;
            }
            return bytes;
        }
        if (indexData instanceof GeoIndex) return indexData.size * 80;
        if (indexData instanceof HashIndex) return indexData.size * 100;
        return 0;
    }

    /**
     * Verify every index (waits for in-flight restores first) and rebuild the
     * ones that fail. Opt-in: this is no longer run on every load.
     */
    async verifyIndexes() {
        await this.ready();
        const report = {};
        for (const [name, index] of this._indexes) {
            const indexData = this._indexData.get(name);
            if (!indexData) {
                report[name] = { status: 'missing', rebuilt: true };
                await this._rebuild(name);
            } else if (indexData.verify) {
                const result = indexData.verify();
                if (result.requiresRebuild) {
                    await this._rebuild(name);
                    result.rebuilt = true;
                }
                report[name] = result;
            } else {
                report[name] = { status: 'ok' };
            }
        }
        return report;
    }

    /**
     * Tear down, flushing pending index writes.
     * @returns {Promise<void>} resolves once queued writes have been attempted
     */
    destroy() {
        if (this._persistTimer) {
            clearTimeout(this._persistTimer);
            this._persistTimer = null;
        }

        // Snapshot dirty indexes BEFORE clearing the structures below.
        const payloads = [];
        for (const name of this._dirtyIndexes) {
            if (!this.isReady(name)) continue;
            const payload = this._buildIndexPayload(name);
            if (payload) payloads.push(payload);
        }

        for (const [name, indexData] of this._indexData) {
            if (indexData && indexData.clear) {
                indexData.clear();
            }
        }
        this._indexData.clear();
        this._indexes.clear();
        this._dirtyIndexes.clear();
        this._pendingWrites.clear();
        for (const name of Array.from(this._ready.keys())) this._setState(name, 'failed');
        this._state.clear();
        this._ready.clear();

        const pending = this._persisting ? this._persisting.catch(() => {}) : Promise.resolve();
        return pending.then(() => this._writeIndexPayloads(payloads));
    }
}


class OPFSUtility {
    async saveAttachments(dbName, collectionName, documentId, attachments) {
        try {
            const attachmentPaths = [];
            const root = await navigator.storage.getDirectory();
            const dbDir = await root.getDirectoryHandle(dbName, { create: true });
            const collDir = await dbDir.getDirectoryHandle(collectionName, { create: true });
            const docDir = await collDir.getDirectoryHandle(documentId, { create: true });

            for (const [index, attachment] of attachments.entries()) {
                const filename = `${index}_${attachment.name || 'file'}`;
                const fileHandle = await docDir.getFileHandle(filename, { create: true });
                const writable = await fileHandle.createWritable();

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

                const blob = new Blob([dataToWrite], { type: attachment.type || 'application/octet-stream' });
                await writable.write(blob);
                await writable.close();

                const path = `/${dbName}/${collectionName}/${documentId}/${filename}`;
                attachmentPaths.push({
                    path,
                    name: attachment.name,
                    type: attachment.type,
                    size: dataToWrite.byteLength,
                    originalName: attachment.originalName || attachment.name
                });
            }
            return attachmentPaths;
        } catch (error) {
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
// IndexedDB Utility (Optimized with Batches)
// ========================

class IndexedDBUtility {
    constructor() {
        this._mutex = new AsyncMutex();
    }

    async performTransaction(db, storeNames, mode, callback, retries = 3) {
        // Optimization: Only use exclusive mutex for readwrite transactions
        if (mode === 'readonly') {
            return this._runTx(db, storeNames, mode, callback, retries);
        } else {
            return this._mutex.runExclusive(() => this._runTx(db, storeNames, mode, callback, retries));
        }
    }

    async _runTx(db, storeNames, mode, callback, retries) {
        let lastError;
        for (let i = 0; i < retries; i++) {
            try {
                return await new Promise((resolve, reject) => {
                    const transaction = db.transaction(storeNames, mode);
                    let result;

                    transaction.oncomplete = () => resolve(result);
                    transaction.onerror = () => reject(transaction.error);
                    transaction.onabort = () => reject(new Error('Transaction aborted'));

                    try {
                        const cbResult = callback(transaction);
                        if (cbResult instanceof Promise) {
                            cbResult.then(res => { result = res; }).catch(reject);
                        } else {
                            result = cbResult;
                        }
                    } catch (error) {
                        reject(error);
                    }
                });
            } catch (error) {
                lastError = error;
                if (i < retries - 1) {
                    await new Promise(resolve => setTimeout(resolve, (2 ** i) * 100));
                }
            }
        }
        throw new LacertaDBError('Transaction failed after retries', 'TRANSACTION_FAILED', lastError);
    }

    _promisifyRequest(requestFactory) {
        return new Promise((resolve, reject) => {
            const request = requestFactory();
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
            request.onabort = () => reject(new DOMException('Request aborted', 'AbortError'));
        });
    }

    // New: Batched Retrieval for processing large datasets efficiently
    async getBatch(db, storeName, lastKey, limit) {
        return this.performTransaction(db, [storeName], 'readonly', tx => {
            const store = tx.objectStore(storeName);
            let range;
            if (lastKey !== null && lastKey !== undefined) {
                range = IDBKeyRange.lowerBound(lastKey, true); // true = open range (skip lastKey)
            }
            // Use getAll which is faster than cursor for batches
            return this._promisifyRequest(() => store.getAll(range, limit));
        });
    }

    add(db, storeName, value, key) {
        return this.performTransaction(db, [storeName], 'readwrite', tx => {
            const store = tx.objectStore(storeName);
            return this._promisifyRequest(() => key !== undefined ? store.add(value, key) : store.add(value));
        });
    }

    put(db, storeName, value, key) {
        return this.performTransaction(db, [storeName], 'readwrite', tx => {
            const store = tx.objectStore(storeName);
            return this._promisifyRequest(() => key !== undefined ? store.put(value, key) : store.put(value));
        });
    }

    get(db, storeName, key) {
        return this.performTransaction(db, [storeName], 'readonly', tx => {
            return this._promisifyRequest(() => tx.objectStore(storeName).get(key));
        });
    }

    getAll(db, storeName, query, count) {
        return this.performTransaction(db, [storeName], 'readonly', tx => {
            return this._promisifyRequest(() => tx.objectStore(storeName).getAll(query, count));
        });
    }

    delete(db, storeName, key) {
        return this.performTransaction(db, [storeName], 'readwrite', tx => {
            return this._promisifyRequest(() => tx.objectStore(storeName).delete(key));
        });
    }

    clear(db, storeName) {
        return this.performTransaction(db, [storeName], 'readwrite', tx => {
            return this._promisifyRequest(() => tx.objectStore(storeName).clear());
        });
    }

    count(db, storeName, query) {
        return this.performTransaction(db, [storeName], 'readonly', tx => {
            return this._promisifyRequest(() => tx.objectStore(storeName).count(query));
        });
    }

    async batchOperation(db, operations, storeName = 'documents') {
        return new Promise((resolve, reject) => {
            const results = new Array(operations.length);
            let hasError = false;

            const transaction = db.transaction([storeName], 'readwrite');
            const store = transaction.objectStore(storeName);

            transaction.oncomplete = () => resolve(results);
            transaction.onerror = () => {
                // Fill remaining results with error
                for (let i = 0; i < results.length; i++) {
                    if (!results[i]) results[i] = { success: false, error: transaction.error?.message || 'Transaction failed' };
                }
                reject(new LacertaDBError('Batch transaction failed', 'TRANSACTION_FAILED', transaction.error));
            };
            transaction.onabort = () => {
                for (let i = 0; i < results.length; i++) {
                    if (!results[i]) results[i] = { success: false, error: 'Transaction aborted' };
                }
                reject(new LacertaDBError('Batch transaction aborted', 'TRANSACTION_ABORTED'));
            };

            // Fire all IDB requests synchronously in a tight loop — no Promises per request
            for (let i = 0; i < operations.length; i++) {
                const op = operations[i];
                let request;
                try {
                    switch (op.type) {
                        case 'add':
                            request = store.add(op.data);
                            break;
                        case 'put':
                            request = store.put(op.data);
                            break;
                        case 'delete':
                            request = store.delete(op.key);
                            break;
                        default:
                            results[i] = { success: false, error: `Unknown operation type: ${op.type}` };
                            continue;
                    }

                    // Capture index in closure for async callbacks
                    const idx = i;
                    request.onsuccess = () => {
                        results[idx] = { success: true, result: request.result };
                    };
                    request.onerror = (e) => {
                        results[idx] = { success: false, error: request.error?.message || 'Request failed' };
                        // Prevent the error from aborting the entire transaction
                        e.preventDefault();
                        e.stopPropagation();
                    };
                } catch (error) {
                    results[i] = { success: false, error: error.message };
                }
            }
        });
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
            let packed = _ownBytes(this._serializer.serialize(this.data));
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
        let packed = _ownBytes(this._serializer.serialize(this.data));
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

    databaseOutput() {
        return {
            _id: this._id,
            _created: this._created,
            _modified: this._modified,
            _permanent: this._permanent,
            _encrypted: this._encrypted,
            _compressed: this._compressed,
            _attachments: this._attachments,
            packedData: this._packedData
        };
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
        this._idb = idb;
        this._metaKey = metaKey;
        this._lsKey = lsKey;
        this._dirty = false;
        this._cancelSave = null;
        this._persisting = null;
        this._lastError = null;
        this._retryDelay = 1000;
        this._legacyLsKey = null; // set when hydrated from localStorage: removed after the first IDB write
    }

    /** Set the IDB connection for persistence */
    setIDB(idb) {
        this._idb = idb;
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
        if (this._cancelSave) return;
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
        if (!this._dirty || !this._serializer || !this._base64 || !this._metaKey) return Promise.resolve();

        let bytes;
        try {
            bytes = _ownBytes(this._serializer.serialize(this._toStorable()));
        } catch (e) {
            this._lastError = e;
            console.error(`${this.constructor.name} serialization failed:`, e);
            return Promise.resolve();
        }

        this._dirty = false;
        const idb = this._idb;
        const legacyKey = this._legacyLsKey;

        this._persisting = (async () => {
            if (idb && idb.objectStoreNames.contains('__meta')) {
                await Database._writeMeta(idb, this._metaKey, { bytes });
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
            if (e && (e.name === 'QuotaExceededError' || (e.originalError && e.originalError.name === 'QuotaExceededError'))) {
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
        for (let attempt = 0; attempt < 3; attempt++) {
            if (this._persisting) await this._persisting;
            if (!this._dirty) return;
            await this._persistToStorage();
        }
        if (this._dirty) {
            throw new LacertaDBError(`${this.constructor.name} flush failed`, 'META_FLUSH_FAILED', this._lastError);
        }
    }

    /** Force immediate save (for critical operations like clearAll) */
    save() {
        this._dirty = true;
        this._cancelTimer();
        return this._persistToStorage();
    }

    /** Stop timers. Does not flush — callers flush() first. */
    destroy() {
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
        this.sizeKB = 0;
        this.length = 0;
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

    setCollection(collectionMetadata) {
        this.collections[collectionMetadata.name] = collectionMetadata.getAggregateSnapshot();
        this._recalculate();
        this._scheduleSave();
    }

    removeCollection(collectionName) {
        delete this.collections[collectionName];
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

class AggregationPipeline {
    constructor() {
        this.stages = {
            '$match': (docs, condition) => docs.filter(doc => queryEngine.evaluate(doc, condition)),

            '$project': (docs, projection) => docs.map(doc => {
                const projected = {};
                for (const key in projection) {
                    const value = projection[key];
                    if (value === 1 || value === true) {
                        projected[key] = queryEngine.getFieldValue(doc, key);
                    } else if (typeof value === 'string' && value.startsWith('$')) {
                        projected[key] = queryEngine.getFieldValue(doc, value.substring(1));
                    }
                }
                if (Object.values(projection).some(v => v === 0 || v === false)) {
                    const exclusions = Object.keys(projection).filter(k => projection[k] === 0 || projection[k] === false);
                    const included = { ...doc };
                    exclusions.forEach(key => delete included[key]);
                    return included;
                }
                return projected;
            }),

            // Total order (same comparator as the B-tree): mixed types and
            // missing values no longer compare as "equal", so results are stable.
            '$sort': (docs, sortSpec) => [...docs].sort((a, b) => {
                for (const key in sortSpec) {
                    const order = sortSpec[key] < 0 ? -1 : 1;
                    const c = _btreeCmp(queryEngine.getFieldValue(a, key), queryEngine.getFieldValue(b, key));
                    if (c !== 0) return c * order;
                }
                return 0;
            }),

            '$limit': (docs, limit) => docs.slice(0, limit),

            '$skip': (docs, skip) => docs.slice(skip),

            '$group': (docs, groupSpec) => {
                const groups = new Map();
                const idExpr = groupSpec._id === undefined ? null : groupSpec._id;

                // Fast key generation: avoid recursive stableStringify for primitives/flat arrays
                const fastKey = (val) => {
                    if (val === null || val === undefined) return '\x00null';
                    const t = typeof val;
                    if (t === 'string') return '\x01' + val;
                    if (t === 'number' || t === 'boolean' || t === 'bigint') return '\x02' + val;
                    if (val instanceof Date) return '\x05' + val.getTime();
                    if (Array.isArray(val)) return '\x03[' + val.map(fastKey).join(',') + ']';
                    // Object key: sorted JSON (last resort)
                    const sorted = Object.keys(val).sort();
                    return '\x04{' + sorted.map(k => k + ':' + fastKey(val[k])).join(',') + '}';
                };

                for (const doc of docs) {
                    const idValue = this._evalExpr(doc, idExpr);
                    const groupKey = fastKey(idValue);
                    let group = groups.get(groupKey);
                    if (!group) {
                        group = { _id: idValue, docs: [] }; // the resolved value, not the mangled key
                        groups.set(groupKey, group);
                    }
                    group.docs.push(doc);
                }

                const results = [];
                for (const group of groups.values()) {
                    const result = { _id: group._id };
                    for (const fieldKey in groupSpec) {
                        if (fieldKey === '_id') continue;
                        const accumulator = groupSpec[fieldKey];
                        if (!_isPlainObject(accumulator)) continue;
                        const op = Object.keys(accumulator)[0];
                        const expr = accumulator[op];
                        result[fieldKey] = this._accumulate(op, expr, group.docs);
                    }
                    results.push(result);
                }
                return results;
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
     * Evaluate a (small) aggregation expression against a document:
     *   '$field.path'  → field value
     *   literal        → itself (numbers, strings, booleans, null)
     *   { k: expr }    → object with each value evaluated (for compound _id)
     *   [expr, ...]    → array of evaluated members
     */
    _evalExpr(doc, expr) {
        if (typeof expr === 'string') {
            return expr.charCodeAt(0) === 36 ? queryEngine.getFieldValue(doc, expr.substring(1)) : expr;
        }
        if (Array.isArray(expr)) return expr.map(e => this._evalExpr(doc, e));
        if (_isPlainObject(expr)) {
            const out = {};
            for (const k in expr) out[k] = this._evalExpr(doc, expr[k]);
            return out;
        }
        return expr;
    }

    _accumulate(op, expr, docs) {
        const values = () => docs.map(d => this._evalExpr(d, expr));
        switch (op) {
            case '$sum': {
                let sum = 0;
                for (const d of docs) {
                    const v = this._evalExpr(d, expr);
                    if (typeof v === 'number' && v === v) sum += v; // non-numeric values are ignored, like MongoDB
                }
                return sum;
            }
            case '$avg': {
                let sum = 0, n = 0;
                for (const d of docs) {
                    const v = this._evalExpr(d, expr);
                    if (typeof v === 'number' && v === v) { sum += v; n++; }
                }
                return n === 0 ? null : sum / n;
            }
            case '$count': return docs.length;
            case '$max': {
                let best;
                for (const v of values()) {
                    if (v === undefined || v === null) continue;
                    if (best === undefined || _btreeCmp(v, best) > 0) best = v;
                }
                return best === undefined ? null : best;
            }
            case '$min': {
                let best;
                for (const v of values()) {
                    if (v === undefined || v === null) continue;
                    if (best === undefined || _btreeCmp(v, best) < 0) best = v;
                }
                return best === undefined ? null : best;
            }
            case '$first': return docs.length ? this._evalExpr(docs[0], expr) : null;
            case '$last': return docs.length ? this._evalExpr(docs[docs.length - 1], expr) : null;
            case '$push': return values();
            case '$addToSet': {
                const out = [];
                for (const v of values()) if (!out.some(x => _deepEqual(x, v))) out.push(v);
                return out;
            }
            default:
                throw new LacertaDBError(`Unknown accumulator: ${op}`, 'UNKNOWN_ACCUMULATOR');
        }
    }

    async execute(docs, pipeline, db) {
        let result = docs;
        for (const stage of pipeline) {
            const stageName = Object.keys(stage)[0];
            const stageSpec = stage[stageName];
            const stageFunction = this.stages[stageName];

            if (!stageFunction) {
                throw new LacertaDBError(`Unknown aggregation stage: ${stageName}`, 'UNKNOWN_STAGE');
            }

            if (stageName === '$lookup') {
                result = await stageFunction(result, stageSpec, db);
            } else {
                result = stageFunction(result, stageSpec);
            }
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
        return localStorage.getItem(`lacertadb_${this.database.name}_version`) || '1.0.0';
    }

    _saveVersion(version) {
        localStorage.setItem(`lacertadb_${this.database.name}_version`, version);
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
                await coll.batchUpdate(updates);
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
 * Deterministic cache key for a query (filter + options). The key is the
 * canonical string itself rather than a 32-bit hash of it: a hash collision
 * would hand one query another query's cached results.
 * @param {object} filter
 * @param {object} options
 * @returns {string}
 */
function _stableCacheKey(filter, options) {
    const replacer = (_, v) => {
        if (v === undefined) return '\u0000undefined';
        if (typeof v === 'number') return v !== v ? '\u0000NaN' : (v === Infinity ? '\u0000Inf' : (v === -Infinity ? '\u0000-Inf' : v));
        if (typeof v === 'bigint') return '\u0000n' + v.toString();
        if (v instanceof RegExp) return '\u0000re/' + v.source + '/' + v.flags;
        if (v instanceof Map) return { '\u0000map': Array.from(v.entries()) };
        if (v instanceof Set) return { '\u0000set': Array.from(v) };
        if (ArrayBuffer.isView(v)) return { '\u0000bin': Array.from(v) };
        if (v && typeof v === 'object' && !Array.isArray(v)) {
            const sorted = {};
            for (const k of Object.keys(v).sort()) sorted[k] = v[k];
            return sorted;
        }
        return v;
    };
    return JSON.stringify({ f: filter, o: options }, replacer);
}

// ========================
// Collection Class (Optimized)
// ========================

class Collection {
    constructor(name, database) {
        this.name = name;
        this.database = database;
        this._serializer = database._serializer;
        this._base64 = database._base64;
        this._storeName = name;    // Object store name within the consolidated database
        this._metadata = null;
        this._settings = database.settings;
        this._indexedDB = new IndexedDBUtility();
        this._opfs = new OPFSUtility();
        this._cleanupInterval = null;
        this._events = new Map();

        this._indexManager = new IndexManager(this);
        this._cacheStrategy = new CacheStrategy({
            type: 'lru',
            maxSize: 100,
            ttl: 60000,
            enabled: true
        });

        // Document-level cache: avoids IDB reads + deserialization for repeated get() calls
        this._docCache = new LRUCache(200);

        // Generation counter: bumped on every write, included in query cache keys.
        // Old cache entries die naturally via LRU eviction — no nuclear clear() needed.
        this._cacheGeneration = 0;

        // Pending indexes: definitions registered before init() — applied during init
        this._pendingIndexes = [];

        this._performanceMonitor = database.performanceMonitor;
        this._initialized = false;
        this._initPromise = null;
        this._freeing = null;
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

    /**
     * Initialize once. Concurrent callers share the same in-flight promise, so
     * five components asking for the collection at mount time cost one init.
     * @returns {Promise<Collection>}
     */
    init() {
        if (this._initialized) return Promise.resolve(this);
        if (!this._initPromise) {
            this._initPromise = this._init().then(() => {
                this._initialized = true;
                return this;
            }, e => {
                this._initPromise = null;
                throw e;
            });
        }
        return this._initPromise;
    }

    async _init() {
        // Use the parent Database's consolidated IDB connection
        await this.database._ensureStore(this._storeName);

        // One __meta transaction: collection metadata + index definitions + every
        // persisted index blob of this collection.
        const dbName = this.database.name;
        const [collRecord, idxRecord, blobs] = await Database._metaRead(this._db, [
            { key: `collmeta_${dbName}_${this.name}` },
            { key: `idxmeta_${dbName}_${this.name}` },
            { range: IndexManager.blobRange(dbName, this.name) }
        ]);

        this._metadata = CollectionMetadata.fromRecord(
            this.name, collRecord, this._serializer, this._base64, dbName, this._db
        );

        // Index definitions load now; their data restores (or rebuilds) in the
        // background. Queries scan until an index is ready.
        await this._indexManager.loadIndexMetadata({ definitions: idxRecord, blobs: blobs || [] });

        // Apply any indexes that were registered before init()
        if (this._pendingIndexes.length > 0) {
            const pending = this._pendingIndexes;
            this._pendingIndexes = [];
            for (const { fieldPath, options } of pending) {
                if (!this._indexManager.indexes.has(options.name || fieldPath)) {
                    await this._indexManager.defineIndex(fieldPath, options).catch(() => {});
                }
            }
        }

        if (this._settings.freeSpaceEvery > 0 && this._settings.sizeLimitKB !== Infinity) {
            this._cleanupInterval = setInterval(() => this._freeSpace().catch(() => {}), this._settings.freeSpaceEvery);
        }
    }

    /** Wait for init and for the database connection to be open. */
    async _ready() {
        if (!this._initialized) await this.init();
        if (!this.database._db) await this.database._ensureOpen();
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
     * caller's mutation silently corrupts every later read (and the old-value
     * side of the next index update). Cloning is the default; opt out with
     * `new LacertaDB({ cloneResults: false })` or per database.
     */
    _out(value) {
        if (!this.database._cloneResults || value === null || typeof value !== 'object') return value;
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

    // Index methods
    async createIndex(fieldPath, options = {}) {
        // If not yet initialized, queue the definition — will be applied during init()
        if (!this._initialized) {
            this._pendingIndexes.push({ fieldPath, options });
            return options.name || fieldPath;
        }
        await this._ready();
        return await this._indexManager.createIndex(fieldPath, options);
    }

    async dropIndex(indexName) {
        await this._ready();
        return this._indexManager.dropIndex(indexName);
    }

    async getIndexes() {
        return this._indexManager.getIndexStats();
    }

    async verifyIndexes() {
        await this._ready();
        return await this._indexManager.verifyIndexes();
    }

    configureCacheStrategy(config) {
        this._cacheStrategy.updateStrategy(config);
    }

    async add(documentData, options = {}) {
        await this._ready();

        if (options.encrypted && !this.database.isEncrypted) {
            throw new LacertaDBError(
                'Document-level encryption requires database-level encryption. Use getSecureDatabase() to create an encrypted database.',
                'ENCRYPTION_NOT_INITIALIZED'
            );
        }

        await this._trigger('beforeAdd', documentData);

        const input = Collection._splitInput(documentData);
        const doc = new Document({data: input.data, _id: options.id || input.id}, {
            compressed: options.compressed || false,
            permanent: options.permanent || false
        }, this._serializer);

        const violation = await this._indexManager.checkUnique(doc._id, doc.data);
        if (violation) throw new LacertaDBError(violation, 'UNIQUE_CONSTRAINT_VIOLATION');

        const attachments = options.attachments;
        if (attachments && attachments.length > 0) {
            const preparedAttachments = await Promise.all(
                attachments.map(att => (att instanceof File || att instanceof Blob) ?
                    OPFSUtility.prepareAttachment(att, att.name) :
                    Promise.resolve(att))
            );
            doc._attachments = await this._opfs.saveAttachments(this.database.name, this.name, doc._id, preparedAttachments);
        }

        await doc.pack(this.database.encryption);
        const dbOutput = doc.databaseOutput();
        await this._indexedDB.add(this._db, this._storeName, dbOutput);

        const fullDoc = doc.objectOutput();
        await this._indexManager.updateIndexForDocument(doc._id, null, fullDoc);

        const sizeKB = dbOutput.packedData.byteLength / 1024;
        this._metadata.addDocument(doc._id, sizeKB);
        this.database.metadata.setCollection(this._metadata);

        await this._checkSpaceLimit();
        await this._trigger('afterAdd', doc);
        this._cacheGeneration++;
        this._docCache.set(doc._id, fullDoc);
        return doc._id;
    }

    async get(docId, options = {}) {
        await this._ready();

        // Document-level cache: return immediately if cached (skips IDB + deserialize)
        if (!options.includeAttachments) {
            const cached = this._docCache.get(docId);
            if (cached) return this._out(cached);
        }

        const stored = await this._indexedDB.get(this._db, this._storeName, docId);
        if (!stored) {
            throw new LacertaDBError(`Document with id '${docId}' not found.`, 'DOCUMENT_NOT_FOUND');
        }

        const doc = new Document(stored, {
            encrypted: stored._encrypted,
            compressed: stored._compressed
        }, this._serializer);

        if (stored.packedData) {
            await doc.unpack(this.database.encryption);
        }

        if (options.includeAttachments && doc._attachments.length > 0) {
            doc.data._attachments = await this._opfs.getAttachments(doc._attachments);
        }

        await this._trigger('afterGet', doc);
        const output = doc.objectOutput(options.includeAttachments);
        // Populate document cache (skip if attachments were included — those are transient)
        if (!options.includeAttachments) {
            this._docCache.set(docId, output);
            return this._out(output);
        }
        return output;
    }

    /**
     * Fetch many documents by id in ONE read transaction (cache hits are not
     * re-read). Missing or unreadable ids are omitted. Used by indexed queries
     * instead of one get() — and one transaction — per result.
     * @param {Array<string>} docIds
     * @returns {Promise<Array<object>>}
     */
    async _getMany(docIds) {
        await this._ready();
        const out = new Array(docIds.length);
        const missing = [];
        for (let i = 0; i < docIds.length; i++) {
            const cached = this._docCache.get(docIds[i]);
            if (cached) out[i] = cached;
            else missing.push(i);
        }

        if (missing.length > 0) {
            const records = await this._indexedDB.performTransaction(this._db, [this._storeName], 'readonly', tx => {
                const store = tx.objectStore(this._storeName);
                return Promise.all(missing.map(i => this._indexedDB._promisifyRequest(() => store.get(docIds[i]))));
            });

            const hasGetHook = (this._events.get('afterGet') || []).length > 0;
            const unpacked = await Promise.all(records.map(async (stored, k) => {
                if (!stored) return null;
                try {
                    const doc = new Document(stored, {
                        encrypted: stored._encrypted,
                        compressed: stored._compressed
                    }, this._serializer);
                    if (stored.packedData) await doc.unpack(this.database.encryption);
                    return doc;
                } catch (error) {
                    console.error(`Failed to unpack document ${docIds[missing[k]]}:`, error);
                    return null;
                }
            }));

            for (let k = 0; k < unpacked.length; k++) {
                const doc = unpacked[k];
                if (!doc) continue;
                if (hasGetHook) await this._trigger('afterGet', doc);
                const output = doc.objectOutput();
                this._docCache.set(docIds[missing[k]], output);
                out[missing[k]] = output;
            }
        }

        return out.filter(Boolean);
    }

    async getAll(options = {}) {
        await this._ready();

        const stored = await this._indexedDB.getAll(this._db, this._storeName, undefined, options.limit);
        // Filter out legacy persisted index entries (reserved _id prefix)
        const userDocs = stored.filter(d => !(typeof d._id === 'string' && d._id.startsWith(IndexManager.IDX_PREFIX)));
        return Promise.all(userDocs.map(async docData => {
            try {
                const doc = new Document(docData, {
                    encrypted: docData._encrypted,
                    compressed: docData._compressed
                }, this._serializer);
                if (docData.packedData) {
                    await doc.unpack(this.database.encryption);
                }
                return doc.objectOutput();
            } catch (error) {
                console.error(`Failed to unpack document ${docData._id}:`, error);
                return null;
            }
        })).then(docs => docs.filter(Boolean));
    }

    async update(docId, updates, options = {}) {
        await this._ready();

        await this._trigger('beforeUpdate', {docId, updates});

        const stored = await this._indexedDB.get(this._db, this._storeName, docId);
        if (!stored) {
            throw new LacertaDBError(`Document with id '${docId}' not found for update.`, 'DOCUMENT_NOT_FOUND');
        }

        const existingDoc = new Document(stored, {
            encrypted: stored._encrypted,
            compressed: stored._compressed
        }, this._serializer);
        if (stored.packedData) await existingDoc.unpack(this.database.encryption);

        const oldDocOutput = existingDoc.objectOutput();
        const oldSizeKB = stored.packedData ? stored.packedData.byteLength / 1024 : 0;
        const updatedData = {...existingDoc.data, ...Collection._splitInput(updates).data};

        const violation = await this._indexManager.checkUnique(docId, updatedData);
        if (violation) throw new LacertaDBError(violation, 'UNIQUE_CONSTRAINT_VIOLATION');

        const doc = new Document({
            _id: docId,
            _created: stored._created,
            data: updatedData
        }, {
            compressed: options.compressed !== undefined ? options.compressed : stored._compressed,
            permanent: options.permanent !== undefined ? options.permanent : stored._permanent
        }, this._serializer);
        doc._modified = Date.now();

        const attachments = options.attachments;
        if (attachments && attachments.length > 0) {
            await this._opfs.deleteAttachments(this.database.name, this.name, docId);
            const preparedAttachments = await Promise.all(
                attachments.map(att => (att instanceof File || att instanceof Blob) ?
                    OPFSUtility.prepareAttachment(att, att.name) :
                    Promise.resolve(att))
            );
            doc._attachments = await this._opfs.saveAttachments(this.database.name, this.name, doc._id, preparedAttachments);
        } else {
            doc._attachments = stored._attachments;
        }

        await doc.pack(this.database.encryption);
        const dbOutput = doc.databaseOutput();
        await this._indexedDB.put(this._db, this._storeName, dbOutput);

        const newDocOutput = doc.objectOutput();
        await this._indexManager.updateIndexForDocument(doc._id, oldDocOutput, newDocOutput);

        const sizeKB = dbOutput.packedData.byteLength / 1024;
        this._metadata.updateDocument(doc._id, oldSizeKB, sizeKB);
        this.database.metadata.setCollection(this._metadata);

        await this._trigger('afterUpdate', doc);
        this._cacheGeneration++;
        this._docCache.set(doc._id, newDocOutput);
        return doc._id;
    }

    /**
     * Insert or update a document atomically.
     * If a document with the given id exists, merges updates; otherwise creates it.
     * @param {string} docId
     * @param {object} data
     * @param {object} [options]
     * @returns {Promise<string>} Document ID
     */
    async upsert(docId, data, options = {}) {
        await this._ready();

        const existing = await this._indexedDB.get(this._db, this._storeName, docId);
        if (existing) {
            return this.update(docId, data, options);
        }
        return this.add(data, { ...options, id: docId });
    }

    async delete(docId, options = {}) {
        await this._ready();

        await this._trigger('beforeDelete', docId);

        const stored = await this._indexedDB.get(this._db, this._storeName, docId);
        if (!stored) {
            throw new LacertaDBError('Document not found for deletion', 'DOCUMENT_NOT_FOUND');
        }

        if (stored._permanent && !options.force) {
            throw new LacertaDBError(
                'Cannot delete a permanent document. Use options.force = true to force deletion.',
                'PERMANENT_DOCUMENT_PROTECTION'
            );
        }

        if (stored._permanent && options.force) {
            console.warn(`Force deleting permanent document: ${docId}`);
        }

        // Unpack the doc we already fetched — no second IDB read
        const existingDoc = new Document(stored, {
            encrypted: stored._encrypted,
            compressed: stored._compressed
        }, this._serializer);
        if (stored.packedData) {
            try {
                await existingDoc.unpack(this.database.encryption);
            } catch (e) {
                // A corrupt document must still be deletable; index entries are
                // cleaned up by id from whatever fields are available.
                console.warn(`Unpack failed for '${docId}' during delete; deleting anyway.`, e.message);
            }
        }
        const fullDoc = existingDoc.objectOutput();

        await this._indexManager.updateIndexForDocument(docId, fullDoc, null);

        await this._indexedDB.delete(this._db, this._storeName, docId);
        const attachments = stored._attachments;
        if (attachments && attachments.length > 0) {
            await this._opfs.deleteAttachments(this.database.name, this.name, docId);
        }

        this._metadata.removeDocument(docId, stored.packedData ? stored.packedData.byteLength / 1024 : 0);
        this.database.metadata.setCollection(this._metadata);

        await this._trigger('afterDelete', docId);
        this._cacheGeneration++;
        this._docCache.delete(docId);
    }

    async query(filter = {}, options = {}) {
        await this._ready();

        const startTime = performance.now();

        const cacheKey = this._cacheGeneration + '\u0000' + _stableCacheKey(filter, options);
        const cached = this._cacheStrategy.get(cacheKey);

        if (cached) {
            if (this._performanceMonitor) this._performanceMonitor.recordCacheHit();
            return this._out(cached);
        }
        if (this._performanceMonitor) this._performanceMonitor.recordCacheMiss();

        let results;
        let usedIndex = false;

        // --- Index selection: the most selective index that can answer one
        // of the filter's field conditions. 'ready' indexes qualify;
        // 'restoring' ones are awaited (a decode); 'rebuilding' ones are
        // skipped — a scan is cheaper than waiting. An index only produces
        // CANDIDATES: the full filter is re-applied to what it returns, so an
        // operator the index can't express never changes the result.
        let bestIndex = null;
        let bestSize = Infinity;

        for (const [indexName, index] of this._indexManager.indexes) {
            const state = this._indexManager.state(indexName);
            if (state !== 'ready' && state !== 'restoring') continue;
            if (!Object.prototype.hasOwnProperty.call(filter, index.fieldPath)) continue;
            const usable = this._indexManager.usablePredicate(indexName, filter[index.fieldPath]);
            if (!usable) continue;

            const indexData = this._indexManager._indexData.get(indexName);
            // A restoring index has no size yet: eligible, but any ready index wins
            const size = indexData ? (indexData.size || 0) : Number.MAX_SAFE_INTEGER;
            if (size < bestSize) {
                bestSize = size;
                bestIndex = { indexName, fieldPath: index.fieldPath, ...usable };
            }
        }

        if (bestIndex) {
            const docIds = await this._indexManager.query(bestIndex.indexName, bestIndex.predicate);
            const candidates = await this._getMany(docIds);

            // Re-apply the filter to the candidates — minus the condition the
            // index answered exactly.
            let residual = filter;
            if (bestIndex.exact) {
                residual = {};
                for (const key in filter) if (key !== bestIndex.fieldPath) residual[key] = filter[key];
            }
            results = Object.keys(residual).length > 0
                ? candidates.filter(doc => queryEngine.evaluate(doc, residual))
                : candidates;
            usedIndex = true;
        }

        if (!usedIndex) {
            const hasFilter = Object.keys(filter).length > 0;
            // Can we short-circuit? Only if no sort is needed.
            const canShortCircuit = !options.sort && hasFilter;
            const target = canShortCircuit ? (options.skip || 0) + (options.limit || Infinity) : Infinity;

            results = await this._scanWithFilter(
                hasFilter ? filter : null,
                target
            );

            // A $near predicate answered by a scan is still ordered by distance,
            // as it would be through a geo index.
            if (hasFilter && !options.sort) {
                for (const key in filter) {
                    const cond = filter[key];
                    if (_isPlainObject(cond) && cond.$near && _isGeoPoint(cond.$near.coordinates)) {
                        const center = cond.$near.coordinates;
                        const dist = doc => {
                            const v = queryEngine.getFieldValue(doc, key);
                            return _isGeoPoint(v) ? _haversineMeters(center, v) : Infinity;
                        };
                        results = results.map(d => [dist(d), d]).sort((a, b) => a[0] - b[0]).map(x => x[1]);
                        break;
                    }
                }
            }
        }

        if (options.sort) results = aggregationPipeline.stages.$sort(results, options.sort);
        if (options.skip) results = aggregationPipeline.stages.$skip(results, options.skip);
        if (options.limit) results = aggregationPipeline.stages.$limit(results, options.limit);
        if (options.projection) results = aggregationPipeline.stages.$project(results, options.projection);

        if (this._performanceMonitor) {
            this._performanceMonitor.recordOperation(
                usedIndex ? 'indexed-query' : 'full-scan-query',
                performance.now() - startTime
            );
        }

        this._cacheStrategy.set(cacheKey, results);

        return this._out(results);
    }

    /**
     * Cursor-based scan: fetches documents in batches, deserializes each batch
     * concurrently, evaluates the filter, and stops early when the target
     * count is reached. Avoids loading + deserializing the entire collection
     * for selective queries.
     *
     * @param {object|null} filter - Query filter, or null for all docs
     * @param {number} target - Stop after collecting this many matches (Infinity = no limit)
     * @returns {Promise<Array>}
     */
    async _scanWithFilter(filter, target) {
        const results = [];
        let lastKey = null;
        const batchSize = 200;
        const encryption = this.database.encryption;
        const predicate = filter ? queryEngine.compile(filter) : null;
        const serializer = this._serializer;

        while (true) {
            const batch = await this._indexedDB.getBatch(
                this._db, this._storeName, lastKey, batchSize
            );

            if (batch.length === 0) break;
            lastKey = batch[batch.length - 1]._id;

            // Plain documents (no encryption, no compression) decode synchronously:
            // no promise per document. Otherwise the batch is unpacked concurrently.
            let needsAsync = false;
            for (let i = 0; i < batch.length; i++) {
                const d = batch[i];
                if ((d._encrypted && encryption) || d._compressed) { needsAsync = true; break; }
            }

            let outputs;
            if (!needsAsync) {
                outputs = new Array(batch.length);
                for (let i = 0; i < batch.length; i++) {
                    const docData = batch[i];
                    if (typeof docData._id === 'string' && docData._id.startsWith(IndexManager.IDX_PREFIX)) {
                        outputs[i] = null; // legacy persisted index entry
                        continue;
                    }
                    try {
                        const doc = new Document(docData, { encrypted: docData._encrypted, compressed: docData._compressed }, serializer);
                        if (docData.packedData) doc.unpackSync();
                        outputs[i] = doc.objectOutput();
                    } catch (error) {
                        console.error(`Failed to unpack document ${docData._id}:`, error);
                        outputs[i] = null;
                    }
                }
            } else {
                outputs = await Promise.all(batch.map(async docData => {
                    if (typeof docData._id === 'string' && docData._id.startsWith(IndexManager.IDX_PREFIX)) {
                        return null;
                    }
                    try {
                        const doc = new Document(docData, { encrypted: docData._encrypted, compressed: docData._compressed }, serializer);
                        if (docData.packedData) await doc.unpack(encryption);
                        return doc.objectOutput();
                    } catch (error) {
                        console.error(`Failed to unpack document ${docData._id}:`, error);
                        return null;
                    }
                }));
            }

            for (let i = 0; i < outputs.length; i++) {
                const output = outputs[i];
                if (!output) continue;
                if (predicate === null || predicate(output)) {
                    results.push(output);
                    this._docCache.set(batch[i]._id, output);

                    if (results.length >= target) return results;
                }
            }

            if (batch.length < batchSize) break;
        }

        return results;
    }

    async aggregate(pipeline) {
        await this._ready();

        const startTime = performance.now();

        // Optimization: push leading $match down to query() which can use indexes
        let docs;
        let remainingPipeline = pipeline;
        if (pipeline.length > 0 && pipeline[0].$match) {
            docs = await this.query(pipeline[0].$match);
            remainingPipeline = pipeline.slice(1);
        } else {
            docs = await this.getAll();
        }

        const result = await aggregationPipeline.execute(docs, remainingPipeline, this.database);
        if (this._performanceMonitor) this._performanceMonitor.recordOperation('aggregate', performance.now() - startTime);
        return result;
    }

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
    async batchAdd(documents, options = {}) {
        await this._ready();

        const startTime = performance.now();
        const operations = [];
        const docs = [];        // Document per operation
        const outcome = [];     // per input: { doc } or { error }
        const useSync = !this.database.encryption && !(options.compressed);
        const batchSeen = new Map();

        for (const documentData of documents) {
            let input;
            try {
                input = Collection._splitInput(documentData, !!options.preserveMeta);
            } catch (e) {
                outcome.push({ error: e.message });
                continue;
            }
            const doc = new Document({
                data: input.data,
                _id: input.id,
                _created: input.created,
                _modified: input.modified,
                _attachments: input.attachments
            }, {
                compressed: options.compressed || false,
                permanent: options.permanent !== undefined ? options.permanent : (input.permanent || false)
            }, this._serializer);

            const violation = await this._indexManager.checkUnique(doc._id, doc.data, batchSeen);
            if (violation) {
                outcome.push({ error: violation, id: doc._id });
                continue;
            }

            if (useSync) {
                doc.packSync();
            } else {
                await doc.pack(this.database.encryption);
            }
            operations.push({
                type: 'add',
                data: doc.databaseOutput()
            });
            docs.push(doc);
            outcome.push({ doc });
        }

        const dbResults = operations.length > 0
            ? await this._indexedDB.batchOperation(this._db, operations, this._storeName)
            : [];

        for (let i = 0; i < docs.length; i++) {
            if (dbResults[i].success) {
                const doc = docs[i];
                const fullDoc = doc.objectOutput();
                await this._indexManager.updateIndexForDocument(doc._id, null, fullDoc);

                const sizeKB = doc._packedData.byteLength / 1024;
                this._metadata.addDocument(doc._id, sizeKB);
                this._docCache.set(doc._id, fullDoc);
            }
        }

        this.database.metadata.setCollection(this._metadata);
        this._cacheGeneration++;
        if (this._performanceMonitor) {
            this._performanceMonitor.recordOperation('batchAdd', performance.now() - startTime);
        }

        let k = 0;
        return outcome.map(o => o.doc
            ? { ...dbResults[k++], id: o.doc._id }
            : { success: false, id: o.id, error: o.error });
    }

    async batchUpdate(updates, options = {}) {
        await this._ready();

        const startTime = performance.now();
        const operations = [];
        const oldDocs = [];
        const oldSizes = [];
        const newDocs = [];
        const skipped = [];
        const useSync = !this.database.encryption && !(options.compressed);
        const batchSeen = new Map();

        // Phase 1: Fetch only the documents we need (not the entire collection)
        const storedMap = new Map();

        // Single read transaction: fetch all target docs at once via IDB getAll
        // with a bounded key set, falling back to individual gets for small batches
        if (updates.length <= 20) {
            // Small batch: individual gets (avoids loading/filtering entire store)
            const fetches = updates.map(u =>
                this._indexedDB.get(this._db, this._storeName, u.id)
                    .then(doc => doc && storedMap.set(u.id, doc))
                    .catch(() => {})
            );
            await Promise.all(fetches);
        } else {
            // Larger batch: use getAll + Set-based filter (still cheaper than N transactions)
            const updateIdSet = new Set(updates.map(u => u.id));
            const allStored = await this._indexedDB.getAll(this._db, this._storeName);
            for (const doc of allStored) {
                if (doc._id && updateIdSet.has(doc._id)) {
                    storedMap.set(doc._id, doc);
                }
            }
        }

        for (const update of updates) {
            const stored = storedMap.get(update.id);
            if (!stored) {
                skipped.push({ success: false, id: update.id, error: 'Document not found' });
                continue;
            }

            const existingDoc = new Document(stored, {
                encrypted: stored._encrypted,
                compressed: stored._compressed
            }, this._serializer);
            if (stored.packedData) {
                try {
                    await existingDoc.unpack(this.database.encryption);
                } catch (e) {
                    // Merging into {} would blank every field not in update.data.
                    skipped.push({ success: false, id: update.id, error: `Unpack failed: ${e.message}` });
                    continue;
                }
            }

            const updatedData = { ...existingDoc.data, ...Collection._splitInput(update.data || {}).data };
            const violation = await this._indexManager.checkUnique(update.id, updatedData, batchSeen);
            if (violation) {
                skipped.push({ success: false, id: update.id, error: violation });
                continue;
            }

            oldDocs.push(existingDoc.objectOutput());
            oldSizes.push(stored.packedData ? stored.packedData.byteLength / 1024 : 0);
            const doc = new Document({
                _id: update.id,
                _created: stored._created,
                data: updatedData
            }, {
                compressed: options.compressed !== undefined ? options.compressed : stored._compressed,
                permanent: options.permanent !== undefined ? options.permanent : stored._permanent
            }, this._serializer);
            doc._modified = Date.now();
            doc._attachments = stored._attachments;

            if (useSync) {
                doc.packSync();
            } else {
                await doc.pack(this.database.encryption);
            }
            newDocs.push(doc);

            operations.push({
                type: 'put',
                data: doc.databaseOutput()
            });
        }

        if (operations.length === 0) return skipped;

        // Phase 2: Single-transaction write
        const dbResults = await this._indexedDB.batchOperation(this._db, operations, this._storeName);

        // Phase 3: Update indexes, metadata, and doc cache post-transaction
        for (let i = 0; i < newDocs.length; i++) {
            if (dbResults[i].success) {
                const doc = newDocs[i];
                const newOutput = doc.objectOutput();
                await this._indexManager.updateIndexForDocument(doc._id, oldDocs[i], newOutput);

                const sizeKB = doc._packedData.byteLength / 1024;
                this._metadata.updateDocument(doc._id, oldSizes[i], sizeKB);
                this._docCache.set(doc._id, newOutput);
            }
        }

        this.database.metadata.setCollection(this._metadata);
        this._cacheGeneration++;

        if (this._performanceMonitor) {
            this._performanceMonitor.recordOperation('batchUpdate', performance.now() - startTime);
        }

        return [
            ...dbResults.map((r, i) => ({ ...r, id: newDocs[i]._id })),
            ...skipped
        ];
    }

    async batchDelete(items) {
        await this._ready();

        const startTime = performance.now();
        const normalizedItems = items.map(item => {
            if (typeof item === 'string') {
                return { id: item, options: {} };
            }
            return { id: item.id, options: item.options || {} };
        });

        const operations = [];
        const docsToRemove = [];
        const skipped = [];

        // Phase 1: Bulk-fetch all target docs, validate, and unpack in-place
        const storedMap = new Map();

        if (normalizedItems.length <= 20) {
            // Small batch: parallel individual gets
            const fetches = normalizedItems.map(({ id }) =>
                this._indexedDB.get(this._db, this._storeName, id)
                    .then(doc => doc && storedMap.set(id, doc))
                    .catch(() => {})
            );
            await Promise.all(fetches);
        } else {
            // Large batch: single getAll + Set-filter
            const idSet = new Set(normalizedItems.map(({ id }) => id));
            const allStored = await this._indexedDB.getAll(this._db, this._storeName);
            for (const doc of allStored) {
                if (doc._id && idSet.has(doc._id)) {
                    storedMap.set(doc._id, doc);
                }
            }
        }

        for (const { id, options } of normalizedItems) {
            const stored = storedMap.get(id);
            if (!stored) {
                skipped.push({ success: false, id, error: 'Document not found' });
                continue;
            }

            if (stored._permanent && !options.force) {
                skipped.push({ success: false, id, error: 'Cannot delete permanent document without force flag' });
                continue;
            }

            // Unpack directly from the raw doc — no second IDB fetch
            const existingDoc = new Document(stored, {
                encrypted: stored._encrypted,
                compressed: stored._compressed
            }, this._serializer);
            if (stored.packedData) {
                try {
                    await existingDoc.unpack(this.database.encryption);
                } catch (e) {
                    console.warn(`Unpack failed for '${id}' during batchDelete; deleting anyway.`, e.message);
                }
            }
            const fullDoc = existingDoc.objectOutput();

            docsToRemove.push({ id, fullDoc, stored });

            operations.push({
                type: 'delete',
                key: id
            });
        }

        if (operations.length === 0) return skipped;

        // Phase 2: Single-transaction delete
        const dbResults = await this._indexedDB.batchOperation(this._db, operations, this._storeName);

        // Phase 3: Update indexes, OPFS cleanup, and metadata post-transaction
        for (let i = 0; i < docsToRemove.length; i++) {
            if (dbResults[i].success) {
                const { id, fullDoc, stored } = docsToRemove[i];
                await this._indexManager.updateIndexForDocument(id, fullDoc, null);

                if (stored._attachments && stored._attachments.length > 0) {
                    await this._opfs.deleteAttachments(this.database.name, this.name, id);
                }

                this._metadata.removeDocument(id, stored.packedData ? stored.packedData.byteLength / 1024 : 0);
                this._docCache.delete(id);
            }
        }

        this.database.metadata.setCollection(this._metadata);
        this._cacheGeneration++;

        if (this._performanceMonitor) {
            this._performanceMonitor.recordOperation('batchDelete', performance.now() - startTime);
        }

        return [
            ...dbResults.map((r, i) => ({ ...r, id: docsToRemove[i].id })),
            ...skipped
        ];
    }

    async _checkSpaceLimit() {
        if (this._settings.sizeLimitKB !== Infinity && this._metadata.sizeKB > this._settings.bufferLimitKB) {
            await this._freeSpace();
        }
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
            const targetSize = this._settings.bufferLimitKB * 0.8;
            while (this._metadata.sizeKB > targetSize) {
                const oldestDocs = await this._oldestNonPermanentIds(10);
                if (oldestDocs.length === 0) break;
                const outcome = await this.batchDelete(oldestDocs);
                if (!outcome.some(r => r.success)) break; // nothing deletable — stop rather than loop
            }
        })().finally(() => { this._freeing = null; });
        return this._freeing;
    }

    /**
     * Oldest non-permanent document ids, ascending by _modified, via the IDB
     * 'modified' index cursor (falls back to a full read when the index is
     * missing on a store created by an older version).
     * @param {number} count
     * @returns {Promise<Array<string>>}
     */
    _oldestNonPermanentIds(count) {
        return this._indexedDB.performTransaction(this._db, [this._storeName], 'readonly', tx => new Promise((resolve, reject) => {
            const store = tx.objectStore(this._storeName);
            const useIndex = store.indexNames.contains('modified');
            const source = useIndex ? store.index('modified') : store;
            const ids = [];
            const fallback = [];
            const request = source.openCursor();
            request.onerror = () => reject(request.error);
            request.onsuccess = () => {
                const cursor = request.result;
                if (!cursor) {
                    if (useIndex) return resolve(ids);
                    fallback.sort((a, b) => a.m - b.m);
                    return resolve(fallback.slice(0, count).map(x => x.id));
                }
                const value = cursor.value;
                const id = value && value._id;
                const isLegacyIndexRecord = typeof id === 'string' && id.startsWith(IndexManager.IDX_PREFIX);
                if (id !== undefined && !isLegacyIndexRecord && !value._permanent) {
                    if (useIndex) {
                        ids.push(id);
                        if (ids.length >= count) return resolve(ids);
                    } else {
                        fallback.push({ id, m: value._modified || 0 });
                    }
                }
                cursor.continue();
            };
        }));
    }

    on(event, callback) {
        if (!this._events.has(event)) this._events.set(event, []);
        this._events.get(event).push(callback);
    }

    off(event, callback) {
        if (!this._events.has(event)) return;
        const listeners = this._events.get(event).filter(cb => cb !== callback);
        this._events.set(event, listeners);
    }

    async _trigger(event, data) {
        const listeners = this._events.get(event);
        if (!listeners || listeners.length === 0) return;
        const afterCommit = event.startsWith('after');
        for (const callback of listeners) {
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
    }

    clearCache() {
        this._cacheStrategy.clear();
        this._docCache.clear();
    }

    async clear(options = {}) {
        await this._ready();

        if (options.force) {
            // Clear documents first
            await this._indexedDB.clear(this._db, this._storeName);

            // Reset metadata
            this._metadata.reset();
            await this._metadata.flush().catch(() => {});
            this.database.metadata.setCollection(this._metadata);

            // Clear cache
            this._cacheStrategy.clear();
            this._docCache.clear();
            this._cacheGeneration++;

            // Rebuild indexes after clearing (store is empty — instant)
            await this._indexManager.rebuildAll();
        } else {
            const allDocs = await this.getAll();
            const nonPermanentDocs = allDocs.filter(doc => !doc._permanent);
            await this.batchDelete(nonPermanentDocs.map(doc => doc._id));
        }

        // Reset cleanup interval if needed
        if (this._cleanupInterval) {
            clearInterval(this._cleanupInterval);
            this._cleanupInterval = null;

            if (this._settings.freeSpaceEvery > 0 && this._settings.sizeLimitKB !== Infinity) {
                this._cleanupInterval = setInterval(() => this._freeSpace().catch(() => {}), this._settings.freeSpaceEvery);
            }
        }
    }

    /**
     * Force every pending write (metadata, index data) to storage.
     * @returns {Promise<void>}
     */
    async flush() {
        if (!this._initialized) return;
        await Promise.all([
            this._metadata ? this._metadata.flush() : Promise.resolve(),
            this._indexManager.flushPersistence()
        ]);
    }

    /**
     * Tear down timers and caches, flushing what is still pending. Never
     * deletes data.
     * @returns {Promise<void>}
     */
    destroy() {
        const flushes = [];

        if (this._metadata) {
            flushes.push(this._metadata.flush().catch(() => {}));
            this._metadata.destroy();
        }

        // Flush dirty index data to IDB before teardown. IndexManager.destroy()
        // snapshots payloads synchronously and returns the write promise, so the
        // flush survives its own teardown.
        if (this._indexManager) {
            flushes.push(this._indexManager.destroy().catch(() => {}));
        }

        // Clear the cleanup interval
        if (this._cleanupInterval) {
            clearInterval(this._cleanupInterval);
            this._cleanupInterval = null;
        }

        // Destroy cache strategy
        if (this._cacheStrategy) {
            this._cacheStrategy.destroy();
        }

        // Clear document cache
        if (this._docCache) {
            this._docCache.clear();
        }

        // NOTE: _db is a getter onto the parent Database, so there is nothing to
        // release here.

        // Clear event listeners
        this._events.clear();
        this._initialized = false;
        this._initPromise = null;

        return Promise.all(flushes).then(() => undefined);
    }
}

// ========================
// Database Class (Optimized with QuickStore)
// ========================

class Database {
    /**
     * @param {string} name
     * @param {PerformanceMonitor} performanceMonitor
     * @param {TurboSerial} serializer
     * @param {TurboBase64} base64
     * @param {object} [options]
     * @param {Array<string>} [options.collections] collections to declare up front so
     *        their object stores are created by the first open instead of one
     *        version bump each
     */
    constructor(name, performanceMonitor, serializer, base64, options = {}) {
        this.name = name;
        this._collections = new Map();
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
        this._declaredCollections = Array.isArray(options.collections) ? options.collections.slice() : [];
        for (const name of this._declaredCollections) this._knownStores.add(name);
        this._cloneResults = options.cloneResults !== false;
        this._ensureStorePromise = null;
        this._openPromise = null;
        this._idbVersionKey = `lacertadb_${name}_idb_version`;
        this._idbStoresKey = `lacertadb_${name}_idb_stores`;

        // Lifecycle
        this._initialized = false;
        this._initPromise = null;
        this._closed = false;

        // Database-level encryption
        this._encryption = null;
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
                for (const name of list) this._knownStores.add(name);
            }
        } catch (_) {
            this._idbVersion = this._idbVersion || 1;
        }

        this._db = await this._openIDB(this._idbVersion);
        return this._db;
    }

    /** Reopen after a versionchange-triggered close. Throws once the database is closed for good. */
    _ensureOpen() {
        if (this._db) return Promise.resolve(this._db);
        if (this._closed) {
            return Promise.reject(new LacertaDBError(`Database '${this.name}' is closed`, 'DATABASE_CLOSED'));
        }
        if (!this._openPromise) {
            this._openPromise = this._openIDB(this._idbVersion).then(db => {
                this._db = db;
                this._refreshIDBRefs();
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
     * @private Open IDB at a specific version (or at its current version when
     * `version` is undefined). Creates __meta and every known store on upgrade.
     */
    _openIDB(version) {
        const knownStores = this._knownStores;
        const dbName = `lacertadb_${this.name}`;

        const attempt = (v) => new Promise((resolve, reject) => {
            const request = v === undefined ? indexedDB.open(dbName) : indexedDB.open(dbName, v);
            let blockedTimer = null;
            let settled = false;

            request.onerror = () => {
                if (blockedTimer) clearTimeout(blockedTimer);
                if (settled) return;
                settled = true;
                reject(request.error || new Error('Failed to open database'));
            };
            request.onsuccess = () => {
                if (blockedTimer) clearTimeout(blockedTimer);
                if (settled) { request.result.close(); return; } // we already gave up
                settled = true;
                resolve(request.result);
            };
            request.onblocked = () => {
                // Another tab holds an older version. Tabs running this version
                // close on versionchange within milliseconds; give them a moment
                // instead of hanging forever.
                if (blockedTimer) return;
                blockedTimer = setTimeout(() => {
                    if (settled) return;
                    settled = true;
                    reject(new LacertaDBError(
                        'Database open blocked: another tab holds an older version of this database',
                        'DATABASE_OPEN_BLOCKED'
                    ));
                }, 5000);
            };
            request.onupgradeneeded = event => {
                const db = event.target.result;
                // Always ensure __meta store exists for metadata persistence
                if (!db.objectStoreNames.contains('__meta')) {
                    db.createObjectStore('__meta', { keyPath: '_id' });
                }
                for (const storeName of knownStores) {
                    if (!db.objectStoreNames.contains(storeName)) {
                        const store = db.createObjectStore(storeName, { keyPath: '_id' });
                        store.createIndex('modified', '_modified', { unique: false });
                    }
                }
            };
        });

        return attempt(version).catch(err => {
            if (err && err.name === 'VersionError') {
                // Our recorded version is stale (localStorage lost, or another tab
                // upgraded). Open at whatever version IDB has and adopt it.
                return attempt(undefined);
            }
            throw err;
        }).then(db => {
            this._adoptConnection(db);
            return db;
        }, err => {
            throw err instanceof LacertaDBError ? err : new LacertaDBError(
                'Failed to open database', 'DATABASE_OPEN_FAILED', err
            );
        });
    }

    /** @private Record the real schema state and install close/versionchange handlers */
    _adoptConnection(db) {
        this._idbVersion = db.version;
        for (const storeName of db.objectStoreNames) {
            if (storeName !== '__meta') this._knownStores.add(storeName);
        }
        this._persistSchemaHint();

        db.onversionchange = () => {
            // Another tab (or dropDatabase) needs a version bump/delete. Release
            // the connection so it isn't blocked; the next operation reopens.
            db.close();
            if (this._db === db) this._db = null;
            _emit('lacertadb:versionchange', { db: this.name });
        };
        db.onclose = () => {
            if (this._db === db) this._db = null;
        };
    }

    /** @private localStorage copy of version + store list (a fast-path hint for the next open) */
    _persistSchemaHint() {
        _lsSet(this._idbVersionKey, String(this._idbVersion));
        try {
            const serialized = this._serializer.serialize(Array.from(this._knownStores));
            _lsSet(this._idbStoresKey, this._base64.encode(serialized));
        } catch (_) { /* best effort */ }
    }

    /**
     * Ensure an object store exists for a collection.
     * Batches multiple new stores into a single IDB version bump.
     * Dedup-guarded so concurrent init() calls don't race.
     * @param {string} storeName
     * @returns {Promise<void>}
     */
    async _ensureStore(storeName) {
        await this._ensureOpen();

        // Already exists in current IDB — nothing to do
        if (this._db && this._db.objectStoreNames.contains(storeName)) {
            this._knownStores.add(storeName);
            return;
        }

        this._knownStores.add(storeName);

        // Dedup: if a version bump is already in flight, piggyback on it
        if (this._ensureStorePromise) {
            await this._ensureStorePromise;
            // After the in-flight bump, our store should now exist
            if (this._db && this._db.objectStoreNames.contains(storeName)) return;
        }

        // Collect ALL known stores that are missing from current IDB
        const missingStores = [];
        for (const name of this._knownStores) {
            if (!this._db || !this._db.objectStoreNames.contains(name)) {
                missingStores.push(name);
            }
        }

        if (missingStores.length === 0) return;

        this._ensureStorePromise = (async () => {
            // Close current connection and reopen with new version (creates all
            // missing stores). If another tab bumped the version meanwhile, the
            // open adopts its version and we bump again from there.
            for (let attempt = 0; attempt < 3; attempt++) {
                const nextVersion = this._idbVersion + 1;
                if (this._db) {
                    this._db.close();
                    this._db = null;
                }
                this._db = await this._openIDB(nextVersion);
                this._refreshIDBRefs();

                const db = this._db;
                const stillMissing = Array.from(this._knownStores).some(n => !db.objectStoreNames.contains(n));
                if (!stillMissing) return;
            }
            throw new LacertaDBError('Could not create object stores', 'STORE_CREATE_FAILED');
        })();

        try {
            await this._ensureStorePromise;
        } finally {
            this._ensureStorePromise = null;
        }
    }

    /**
     * Re-point every object holding a snapshot of the IDB connection at the
     * current one. _ensureStore() closes and reopens the connection to create
     * object stores; Collection reads the connection through a getter and is
     * unaffected, but DatabaseMetadata, Settings, QuickStore and each
     * CollectionMetadata receive it by value at construction.
     * @private
     */
    _refreshIDBRefs() {
        const db = this._db;
        if (this._metadata && this._metadata.setIDB) this._metadata.setIDB(db);
        if (this._settings && this._settings.setIDB) this._settings.setIDB(db);
        if (this._quickStore && this._quickStore.setIDB) this._quickStore.setIDB(db);
        for (const collection of this._collections.values()) {
            if (collection._metadata && collection._metadata.setIDB) {
                collection._metadata.setIDB(db);
            }
        }
    }

    /**
     * Initialize once. Concurrent callers share the in-flight promise.
     * @param {object} [options]
     * @param {string} [options.pin] enable database-level encryption
     * @param {Array<string>} [options.collections] collections to declare
     * @returns {Promise<Database>}
     */
    init(options = {}) {
        if (this._initialized) return Promise.resolve(this);
        if (this._closed) {
            return Promise.reject(new LacertaDBError(`Database '${this.name}' is closed`, 'DATABASE_CLOSED'));
        }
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
        if (Array.isArray(options.collections)) {
            for (const name of options.collections) {
                if (!this._declaredCollections.includes(name)) this._declaredCollections.push(name);
                this._knownStores.add(name);
            }
        }

        let encryptionPromise = null;
        try {
            // Open the consolidated IDB connection first (needed for metadata IDB persistence)
            await this._getConnection();

            // Ensure __meta store exists
            if (!this._db.objectStoreNames.contains('__meta')) {
                await this._ensureStore('__meta');
            }

            // One transaction for every database-level record
            const [dbmetaRecord, settingsRecord, quickRecord, encRecord] = await Database._metaRead(this._db, [
                { key: `dbmeta_${this.name}` },
                { key: `settings_${this.name}` },
                { key: `quickstore_${this.name}` },
                { key: `encmeta_${this.name}` }
            ]);

            // Key derivation (PBKDF2, hundreds of ms) only needs the salt: start it
            // now so it overlaps the rest of init instead of following it.
            if (options.pin) {
                encryptionPromise = this._initializeEncryption(options.pin, options.salt, options.encryptionConfig, encRecord);
                encryptionPromise.catch(() => {}); // observed below; avoid an unhandled rejection meanwhile
            }

            this._metadata = DatabaseMetadata.fromRecord(this.name, dbmetaRecord, this._serializer, this._base64, this._db);
            this._settings = Settings.fromRecord(this.name, settingsRecord, this._serializer, this._base64, this._db);
            this._quickStore = new QuickStore(this.name, this._serializer, this._base64, this._db);
            this._quickStore.hydrate(quickRecord);

            // Migrate old per-collection databases if they exist
            await this._migrateOldDatabases();

            // Declared collections: registered now (lazy init). A fresh database
            // created their stores in the first open; an existing one gets a
            // single batched version bump for whatever is missing.
            for (const name of this._declaredCollections) {
                if (!this._collections.has(name)) this._registerCollection(name);
            }
            const missingDeclared = this._declaredCollections.find(n => !this._db.objectStoreNames.contains(n));
            if (missingDeclared !== undefined) {
                await this._ensureStore(missingDeclared);
            }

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
     * @param {Array<{key?: string, range?: [string, string]}>} requests
     * @returns {Promise<Array<object|Array<object>|null>>} one entry per request:
     *          the record (or null) for `key`, the array of records for `range`
     */
    static _metaRead(db, requests) {
        return new Promise((resolve, reject) => {
            if (!db || !db.objectStoreNames.contains('__meta')) {
                return resolve(requests.map(r => (r.range ? [] : null)));
            }
            let tx;
            try {
                tx = db.transaction('__meta', 'readonly');
            } catch (e) {
                return reject(new LacertaDBError('Metadata read failed', 'META_READ_FAILED', e));
            }
            const store = tx.objectStore('__meta');
            const results = requests.map(r => (r.range ? [] : null));
            requests.forEach((r, i) => {
                const req = r.range
                    ? store.getAll(IDBKeyRange.bound(r.range[0], r.range[1]))
                    : store.get(r.key);
                req.onsuccess = () => {
                    results[i] = req.result === undefined ? (r.range ? [] : null) : req.result;
                };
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

    /** Delete one __meta record. */
    static _deleteMeta(db, key) {
        return Database._deleteMetaRange(db, key, key);
    }

    /** Delete every __meta record whose key lies in [lower, upper]. */
    static _deleteMetaRange(db, lower, upper) {
        return new Promise((resolve, reject) => {
            if (!db || !db.objectStoreNames.contains('__meta')) return resolve();
            let tx;
            try {
                tx = db.transaction('__meta', 'readwrite');
                tx.objectStore('__meta').delete(IDBKeyRange.bound(lower, upper));
            } catch (e) {
                return reject(new LacertaDBError('Metadata delete failed', 'META_WRITE_FAILED', e));
            }
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(new LacertaDBError('Metadata delete failed', 'META_WRITE_FAILED', tx.error));
            tx.onabort = () => reject(new LacertaDBError('Metadata delete aborted', 'META_WRITE_ABORTED', tx.error));
        });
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
        const serialized = _ownBytes(this._serializer.serialize(meta));
        await Database._writeMeta(this._db, `encmeta_${this.name}`, { bytes: serialized });
        _lsSet(`lacertadb_${this.name}_encryption`, this._base64.encode(serialized));
    }

    async changePin(oldPin, newPin) {
        if (!this._encryption) {
            throw new LacertaDBError('Database is not encrypted', 'DATABASE_NOT_ENCRYPTED');
        }

        const newMeta = await this._encryption.changePin(oldPin, newPin);
        await this._ensureOpen();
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
    _registerCollection(name) {
        const collection = new Collection(name, this);
        this._collections.set(name, collection);
        if (!this._metadata.collections[name]) {
            this._metadata.setCollection(new CollectionMetadata(
                name, {}, this._serializer, this._base64, this.name, this._db
            ));
        }
        return collection;
    }

    async createCollection(name, options) {
        if (this._collections.has(name)) {
            throw new LacertaDBError(`Collection '${name}' already exists.`, 'COLLECTION_EXISTS');
        }

        // Register first so a concurrent getCollection() shares this handle
        const collection = this._registerCollection(name);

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
    getCollection(name) {
        let collection = this._collections.get(name);
        if (!collection) {
            if (!this._metadata.collections[name]) {
                return Promise.reject(new LacertaDBError(`Collection '${name}' not found.`, 'COLLECTION_NOT_FOUND'));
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
     * @returns {Collection}
     */
    ensureCollection(name) {
        if (this._collections.has(name)) {
            return this._collections.get(name);
        }
        // Mark store as known — persisted so a warm start creates all stores in one shot
        if (!this._knownStores.has(name)) {
            this._knownStores.add(name);
            this._persistSchemaHint();
        }
        return this._registerCollection(name);
    }

    async dropCollection(name) {
        if (this._collections.has(name)) {
            const collection = this._collections.get(name);
            if (collection.initialized) {
                await collection.clear({ force: true });
            }
            await collection.destroy();
            this._collections.delete(name);
        }

        this._metadata.removeCollection(name);

        // Clean up collection-level metadata: legacy localStorage keys and the
        // __meta records (collmeta, index definitions, index blobs). Leaving
        // them behind resurrects stale stats and indexes when the collection
        // is re-created.
        _lsRemove(`lacertadb_${this.name}_${name}_collmeta`);
        _lsRemove(`lacertadb_${this.name}_${name}_indexes`);
        if (this._db) {
            const [lower, upper] = IndexManager.blobRange(this.name, name);
            await Promise.all([
                Database._deleteMeta(this._db, `collmeta_${this.name}_${name}`),
                Database._deleteMeta(this._db, `idxmeta_${this.name}_${name}`),
                Database._deleteMetaRange(this._db, lower, upper)
            ]).catch(e => console.warn('[LacertaDB] Could not remove collection metadata:', e.message));
        }

        // Clear the store contents (can't delete an object store without version bump,
        // but clearing it is equivalent for our purposes — the empty store costs nothing)
        if (this._db && this._knownStores.has(name) && this._db.objectStoreNames.contains(name)) {
            try {
                const idbUtil = new IndexedDBUtility();
                await idbUtil.clear(this._db, name);
            } catch (e) {
                // Store may not exist yet if collection was never initialized
            }
        }

        // Also clean up old per-collection database if it exists (migration residue)
        const legacyDbName = `${this.name}_${name}`;
        try {
            await new Promise((resolve) => {
                const deleteReq = indexedDB.deleteDatabase(legacyDbName);
                deleteReq.onsuccess = resolve;
                deleteReq.onerror = resolve; // don't fail if it doesn't exist
                deleteReq.onblocked = resolve;
            });
        } catch (e) {}
    }

    /**
     * Migrate data from old per-collection databases to the consolidated database.
     * Runs once on first load with the new schema. Safe to call multiple times.
     * @private
     */
    async _migrateOldDatabases() {
        const migrationKey = `lacertadb_${this.name}_consolidated`;
        if (_lsGet(migrationKey)) return; // already migrated

        const collectionNames = Object.keys(this._metadata.collections || {});
        if (collectionNames.length === 0) {
            _lsSet(migrationKey, '1');
            return;
        }

        // Where supported, ask IDB which databases exist instead of probing each
        // legacy name with an open/abort/delete cycle.
        let existing = null;
        if (typeof indexedDB.databases === 'function') {
            try {
                existing = new Set((await indexedDB.databases()).map(d => d.name));
            } catch (_) {
                existing = null;
            }
        }

        let migrated = 0;
        for (const collName of collectionNames) {
            const legacyDbName = `${this.name}_${collName}`;
            if (existing && !existing.has(legacyDbName)) continue;

            try {
                // Try to open the old per-collection database
                const oldDb = await new Promise((resolve, reject) => {
                    const request = indexedDB.open(legacyDbName, 1);
                    request.onerror = () => resolve(null);
                    request.onsuccess = () => resolve(request.result);
                    request.onupgradeneeded = (event) => {
                        // If version was 0, it's a brand new DB — nothing to migrate
                        if (event.oldVersion === 0) {
                            event.target.transaction.abort();
                            resolve(null);
                        }
                    };
                });

                if (!oldDb) {
                    // Clean up ghost database created by the probe
                    indexedDB.deleteDatabase(legacyDbName);
                    continue;
                }

                // Check if the old DB has a 'documents' store
                if (!oldDb.objectStoreNames.contains('documents')) {
                    oldDb.close();
                    continue;
                }

                // Read all documents from the old database
                const oldDocs = await new Promise((resolve, reject) => {
                    const tx = oldDb.transaction('documents', 'readonly');
                    const store = tx.objectStore('documents');
                    const request = store.getAll();
                    request.onsuccess = () => resolve(request.result || []);
                    request.onerror = () => resolve([]);
                });

                oldDb.close();

                if (oldDocs.length === 0) continue;

                // Ensure the new consolidated store exists
                await this._ensureStore(collName);

                // Write all documents to the new consolidated store
                const idbUtil = new IndexedDBUtility();
                const ops = oldDocs.map(doc => ({ type: 'put', data: doc }));
                // Use performTransaction directly since batchOperation hardcodes 'documents'
                await idbUtil.performTransaction(this._db, [collName], 'readwrite', tx => {
                    const store = tx.objectStore(collName);
                    const promises = ops.map(op => {
                        return new Promise((resolve, reject) => {
                            const req = store.put(op.data);
                            req.onsuccess = () => resolve();
                            req.onerror = () => resolve(); // skip individual failures
                        });
                    });
                    return Promise.all(promises);
                });

                // Delete the old database
                await new Promise((resolve) => {
                    const deleteReq = indexedDB.deleteDatabase(legacyDbName);
                    deleteReq.onsuccess = resolve;
                    deleteReq.onerror = resolve;
                    deleteReq.onblocked = resolve;
                });

                migrated++;
            } catch (e) {
                console.warn(`[LacertaDB] Migration of '${collName}' failed:`, e.message);
            }
        }

        if (migrated > 0) {
            console.log(`[LacertaDB] Migrated ${migrated} collections to consolidated database`);
        }

        _lsSet(migrationKey, '1');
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
    updateSettings(newSettings) {
        return this._settings.updateSettings(newSettings);
    }

    async export(format = 'json', password = null) {
        const data = {
            version: '0.15.0',
            database: this.name,
            timestamp: Date.now(),
            collections: {}
        };

        for (const collName of this.listCollections()) {
            const collection = await this.getCollection(collName);
            data.collections[collName] = await collection.getAll();
        }

        if (format === 'json') {
            const serialized = this._serializer.serialize(data);
            return this._base64.encode(serialized);
        }
        if (format === 'encrypted' && password) {
            const encryption = new BrowserEncryptionUtility();
            const serializedData = this._serializer.serialize(data);
            const encrypted = await encryption.encrypt(serializedData, password);
            return this._base64.encode(encrypted);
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

    async clearAll() {
        await Promise.all([...this._collections.keys()].map(name => this.dropCollection(name)));
        this._collections.clear();
        if (this._metadata) this._metadata.destroy();
        this._metadata = new DatabaseMetadata(this.name, {}, this._serializer, this._base64, this._db);
        await this._metadata.save();
        await this._quickStore.clear();
    }

    /**
     * Force every pending write to storage: collection metadata, index data,
     * database metadata and the QuickStore.
     * @returns {Promise<void>}
     */
    async flush() {
        if (!this._initialized || this._closed) return;
        await this._ensureOpen();
        await Promise.all([
            ...Array.from(this._collections.values(), c => c.flush()),
            this._metadata ? this._metadata.flush() : Promise.resolve(),
            this._quickStore ? this._quickStore.flush() : Promise.resolve()
        ]);
    }

    /**
     * Flush pending writes, stop timers and close the IDB connection. The data
     * is untouched; reopen with LacertaDB.getDatabase(). To delete a database
     * use LacertaDB.dropDatabase().
     * @param {object} [options]
     * @param {boolean} [options.flush=true]
     * @returns {Promise<void>}
     */
    async close(options = {}) {
        if (this._closed) return;
        try {
            if (options.flush !== false) await this.flush();
        } finally {
            this._closed = true;
            for (const collection of this._collections.values()) {
                await collection.destroy().catch(() => {});
            }
            this._collections.clear();

            if (this._quickStore) this._quickStore.destroy();
            if (this._metadata) this._metadata.destroy();
            if (this._settings) this._settings.destroy();
            if (this._encryption) this._encryption.destroy();

            if (this._db) {
                this._db.close();
                this._db = null;
            }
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
        this._performanceMonitor = new PerformanceMonitor();

        // Instantiate serializer with user-overridable config merged over defaults
        const serialConfig = { ...TURBO_SERIAL_DEFAULTS, ...(config.turboSerial || {}) };
        this._serializer = new TurboSerial(serialConfig);
        this._base64 = new TurboBase64();

        // Reads return copies of cached documents unless disabled (see Collection._out)
        this._cloneResults = config.cloneResults !== false;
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
     * @param {Array<string>} [options.collections] declare collections so their
     *        stores are created by the first open
     * @returns {Promise<Database>}
     */
    getDatabase(name, options = {}) {
        const existing = this._databases.get(name);
        if (existing && !existing.closed) {
            return existing.init(options);
        }

        const dbOptions = { cloneResults: this._cloneResults, ...options };
        const db = new Database(name, this._performanceMonitor, this._serializer, this._base64, dbOptions);
        this._databases.set(name, db);
        return db.init(dbOptions).catch(async e => {
            if (this._databases.get(name) === db) this._databases.delete(name);
            await db.close({ flush: false }).catch(() => {});
            throw e;
        });
    }

    async getSecureDatabase(name, pin, salt = null, encryptionConfig = {}, options = {}) {
        return this.getDatabase(name, { ...options, pin, salt, encryptionConfig });
    }

    /**
     * Delete a database and everything it holds (IDB database, localStorage keys).
     * @param {string} name
     */
    async dropDatabase(name) {
        if (this._databases.has(name)) {
            const db = this._databases.get(name);
            await db.close({ flush: false }).catch(() => {});
            this._databases.delete(name);
        }

        ['metadata', 'settings', 'version', 'encryption', 'idb_version', 'idb_stores', 'consolidated'].forEach(suffix => {
            _lsRemove(`lacertadb_${name}_${suffix}`);
        });

        // Clean up legacy quickstore localStorage keys
        const quickStore = new QuickStore(name, this._serializer, this._base64);
        await quickStore.clear();

        // Clean up all collection-level localStorage keys
        if (typeof localStorage !== 'undefined') {
            const keysToRemove = [];
            for (let i = 0; i < localStorage.length; i++) {
                const key = localStorage.key(i);
                if (key && key.startsWith(`lacertadb_${name}_`)) {
                    keysToRemove.push(key);
                }
            }
            keysToRemove.forEach(_lsRemove);
        }

        // Delete the consolidated IDB database. Open connections in other tabs
        // receive versionchange and close themselves; a still-blocked delete
        // completes as soon as they do.
        await new Promise((resolve) => {
            const deleteReq = indexedDB.deleteDatabase(`lacertadb_${name}`);
            deleteReq.onsuccess = resolve;
            deleteReq.onerror = resolve;
            deleteReq.onblocked = resolve;
        });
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
            const suffixes = ['metadata', 'settings', 'version', 'encryption', 'quickstore', 'idb_version', 'idb_stores', 'consolidated'];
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

        for (const name of this._databases.keys()) dbNames.add(name);
        return [...dbNames];
    }

    async createBackup(password = null) {
        const backup = {
            version: '0.15.0',
            timestamp: Date.now(),
            databases: {}
        };

        for (const dbName of await this.listDatabases()) {
            const db = await this.getDatabase(dbName);
            const exported = await db.export('json');
            const decoded = this._base64.decode(exported);
            backup.databases[dbName] = this._serializer.deserialize(decoded);
        }

        const serializedBackup = this._serializer.serialize(backup);
        if (password) {
            const encryption = new BrowserEncryptionUtility();
            const encrypted = await encryption.encrypt(serializedBackup, password);
            return this._base64.encode(encrypted);
        }
        return this._base64.encode(serializedBackup);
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
            const encodedDbData = this._base64.encode(this._serializer.serialize(dbData));
            const importResult = await db.import(encodedDbData);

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
        const dbs = Array.from(this._databases.values());
        this._databases.clear();
        const outcomes = await Promise.allSettled(dbs.map(db => db.close()));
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
