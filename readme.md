<p align="center">
  <img src="https://raw.githubusercontent.com/pixagram-blockchain/LacertaDB/main/logo.webp?raw=true" alt="LacertaDB Logo" width="800"/>
</p>

<h1 align="center">LacertaDB 0.18.0</h1>

<p align="center">
  <strong>A high-performance, browser-native document database with encryption, indexing, and MongoDB-like queries.</strong>
</p>

<p align="center">
  <a href="#installation">Installation</a> •
  <a href="#quick-start">Quick Start</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#api-reference">API Reference</a> •
  <a href="#examples">Examples</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.18.0-blue.svg" alt="Version"/>
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License"/>
  <img src="https://img.shields.io/badge/platform-browser-orange.svg" alt="Browser Only"/>
  <img src="https://img.shields.io/badge/encryption-AES--GCM--256-red.svg" alt="Encryption"/>
</p>

---

> *"Store your data like a lizard stores heat — efficiently, locally, and securely."*

LacertaDB is a **browser-native** document database built for Web3 applications, offline-first PWAs, and any browser application requiring robust local storage with encryption. It combines IndexedDB and OPFS into a unified API with MongoDB-style queries, four index types, and military-grade encryption via the Web Crypto API.

**Dependencies:** [@pixagram/turboserial](https://www.npmjs.com/package/@pixagram/turboserial) (binary serialization) and [@pixagram/turbobase64](https://www.npmjs.com/package/@pixagram/turbobase64) (base64 encoding) — both installed automatically.

> **What documents can hold:** trees of objects, arrays, strings, numbers, booleans, `null`, `undefined`, `BigInt`, `Date`, `RegExp`, `Map`, `Set`, typed arrays and `ArrayBuffer`. Circular references, shared references, functions and property descriptors are left out by default. If you need one of them, turn it on in the TurboSerial configuration, for example `new LacertaDB({ turboSerial: { deduplication: true } })` for cycles. These options only decide how data is written: everything that was stored before stays readable.

---

## Table of Contents

| Section | Description |
|---------|-------------|
| [Features](#features) | What LacertaDB offers |
| [Installation](#installation) | How to install and bundle |
| [Quick Start](#quick-start) | Get running in 2 minutes |
| [Architecture](#architecture) | System design overview |
| [API Reference](#api-reference) | Complete method documentation |
| [Query Operators](#query-operators) | MongoDB-style query syntax |
| [Aggregation Pipeline](#aggregation-pipeline) | Data transformation stages |
| [Indexing](#indexing) | B-Tree, Hash, Text, Geo indexes |
| [Encryption](#encryption) | AES-GCM-256 + Master Key Wrapping |
| [Caching](#caching) | LRU, LFU, TTL strategies |
| [QuickStore](#quickstore) | Synchronous key-value access |
| [Binary Attachments](#binary-attachments) | File storage via OPFS |
| [Migrations](#migrations) | Schema version management |
| [Performance](#performance-monitoring) | Metrics and optimization |
| [Error Handling](#error-handling) | Error codes and patterns |
| [Examples](#examples) | Real-world usage patterns |
| [Exports](#exports) | All exported classes |
| [Browser Compatibility](#browser-compatibility) | Supported browsers |

---

## Features

<table>
<tr>
<td width="50%">

### Storage
- **IndexedDB** backend: one connection per database, concurrent operations share transactions
- **Packed collections** with many documents in each IndexedDB record, for a lot of small documents
- **OPFS** (Origin Private File System) for binary attachments
- **QuickStore** for synchronous access to small data, kept in memory and persisted to IndexedDB
- Automatic space management with configurable limits
- Batch operations with atomic transactions

</td>
<td width="50%">

### Security
- **AES-GCM-256** encryption via Web Crypto API
- **PBKDF2** key derivation (600,000 iterations, OWASP standard)
- **Master Key Wrapping** — PIN changes don't re-encrypt data
- **HMAC-SHA-256** integrity verification on every document
- Dedicated private key vault with additional authentication data
- Constant-time comparison to prevent timing attacks

</td>
</tr>
<tr>
<td>

### Querying
- **MongoDB-style** query syntax with 20+ operators
- **Aggregation pipeline** with 7 stages including `$lookup` joins
- **B-Tree** indexes for range queries and sorting
- **Hash** indexes for O(1) exact-match lookups
- **Full-text search** with CJK support via `Intl.Segmenter`
- **Geospatial queries** with grid-backed `$near` and `$within`
</td>
</tr>
</table>


### Performance

| Operation | LacertaDB | PouchDB 7.3 | Speedup |
|-----------|-----------|-------------|---------|
| **Bulk Write** | 532 ms | 2,664 ms | **5×** |
| **Read All** | 146 ms | 356 ms | **2.4×** |
| **Query** | 124 ms | 399 ms | **3.2×** |
| **Bulk Update** | 101 ms | 2,708 ms | **26.8×** |
| **Delete All** | 239 ms | 2,573 ms | **10.8×** |

#### 0.17.0 compared with 0.16.0

Median times in Chrome 159 on a virtual machine with 4 cores, with 10,000 documents of about 750 bytes stored on disk. Run them in your browser with `bench/index.html`.

| Operation | 0.16.0 | 0.17.0 | Speedup |
|-----------|-------:|-------:|--------:|
| Update 100 documents, `batchUpdate()` | 134 ms | 12 ms | **11×** |
| Delete 100 documents, `batchDelete()` | 135 ms | 15 ms | **8.7×** |
| 1,000 concurrent `add()` | 352 ms | 72 ms | **4.9×** |
| 200 `update()`, one after the other | 203 ms | 116 ms | **1.7×** |
| Add 2,000 documents, `batchAdd()` | 152 ms | 138 ms | **1.1×** |
| The same with 3 indexes | 148 ms | 152 ms | **1.0×** |
| 1,000 concurrent `get()`, uncached | 71 ms | 34 ms | **2.1×** |
| 300 `get()`, one after the other, uncached | 64 ms | 41 ms | **1.6×** |
| Read all | 161 ms | 118 ms | **1.4×** |
| Query without an index, 50% match | 246 ms | 123 ms | **2.0×** |
| Query without an index, `sort` and `limit: 20` | 226 ms | 122 ms | **1.8×** |
| Indexed range, about 2,000 documents | 85 ms | 60 ms | **1.4×** |
| Indexed range, `sort` and `limit: 20` | 285 ms | 1.9 ms | **150×** |
| 50 indexed lookups of about 20 documents | 57 ms | 41 ms | **1.4×** |
| Text search | 5.3 ms | 5.0 ms | **1.1×** |
| Aggregation, `$match` and `$group` | 285 ms | 125 ms | **2.3×** |
| Create a B-tree index | 259 ms | 137 ms | **1.9×** |
| Create a text index | 244 ms | 158 ms | **1.5×** |
| Add 1,000 encrypted documents | 84 ms | 94 ms | **0.9×** |
| Read 5,000 encrypted documents | 158 ms | 98 ms | **1.6×** |
| Add 1,000 compressed documents | 163 ms | 134 ms | **1.2×** |
| Read 3,000 compressed documents | 402 ms | 147 ms | **2.7×** |

#### Packed collections compared with others

[Packed collections](#api-reference) are made for reading and adding a lot of small documents at once. Measured in the same way, but in another run, so don't compare the numbers with those above:

| Operation | Default | Packed | Speedup |
|-----------|--------:|-------:|--------:|
| Add 2,000 documents, `batchAdd()` | 135 ms | 25 ms | **5.3×** |
| The same with 3 indexes | 142 ms | 32 ms | **4.4×** |
| 1,000 concurrent `add()` | 67 ms | 14 ms | **4.7×** |
| Add 1,000 encrypted documents | 89 ms | 25 ms | **3.5×** |
| Indexed range, about 2,000 documents | 56 ms | 21 ms | **2.7×** |
| Read all | 119 ms | 45 ms | **2.6×** |
| Query without an index, `sort` and `limit: 20` | 122 ms | 48 ms | **2.5×** |
| Aggregation, `$match` and `$group` | 124 ms | 50 ms | **2.5×** |
| Query without an index, 50% match | 125 ms | 55 ms | **2.3×** |
| Create a B-tree index | 129 ms | 59 ms | **2.2×** |
| Update 100 documents next to each other, `batchUpdate()` | 10 ms | 4.9 ms | **2.0×** |
| 1,000 concurrent `get()`, uncached | 34 ms | 19 ms | **1.8×** |
| 300 `get()`, one after the other, uncached | 43 ms | 55 ms | **0.8×** |
| 50 indexed lookups of about 20 documents | 40 ms | 52 ms | **0.8×** |
| 200 `update()`, one after the other | 127 ms | 200 ms | **0.6×** |
| Add 100 documents with random ids, `batchAdd()` | 12 ms | 24 ms | **0.5×** |
| Update 100 scattered documents, `batchUpdate()` | 12 ms | 24 ms | **0.5×** |
| 300 `add()`, one after the other | 92 ms | 311 ms | **0.3×** |

**Why the Gap? It's the Serializer.** LacertaDB uses [TurboSerial](https://www.npmjs.com/package/@pixagram/turboserial).

### TurboSerial vs MessagePack vs CBOR

| Test Case | MessagePack | CBOR | TurboSerial |
|-----------|:-----------:|:----:|:-----------:|
| **Small Data** (API response) | 20,101 ops/s · 34B | 112,360 ops/s · 36B | **176,991 ops/s** · 62B |
| **Medium Data** (array of objects) | 334 ops/s · 4,093B | 3,460 ops/s · 4,168B | **5,587 ops/s** · 4,809B |
| **Large Data** (TypedArray 0.2MB) | 711 ops/s · 200,005B | 341 ops/s · 200,005B | **2,703 ops/s** · 200,023B |


---

## Installation

```bash
npm install @pixagram/lacerta-db
```

Both required dependencies are installed automatically:

```
@pixagram/lacerta-db
├── @pixagram/turboserial   # Binary serialization with compression
└── @pixagram/turbobase64   # High-performance base64 encoding
```

### Bundler Setup

LacertaDB is an ES module. It works out of the box with Webpack, Vite, Rollup, or any modern bundler.

```javascript
// ES module import (recommended)
import { LacertaDB } from '@pixagram/lacerta-db';

// Named imports for specific components
import { LacertaDB, Database, Collection, LacertaDBError } from '@pixagram/lacerta-db';
```

### Build from Source

```bash
git clone https://github.com/pixagram-blockchain/LacertaDB.git
cd LacertaDB
npm install
npm run build
```

This writes `dist/browser.min.js`, which defines `window.LACERTA`, and `dist/index.min.js`, an ES module that includes both dependencies. Node.js 18 or later is required for building; the output runs in browsers.

`npm test` runs the test suite in Node on [fake-indexeddb](https://www.npmjs.com/package/fake-indexeddb). To run it in a browser on the real thing, serve the repository and open `/test/`.

---

## Quick Start

```javascript
import { LacertaDB } from '@pixagram/lacerta-db';

// 1. Initialize LacertaDB
const lacerta = new LacertaDB();

// 2. Get or create a database
const db = await lacerta.getDatabase('myapp');

// 3. Create a collection
const users = await db.createCollection('users');

// 4. Add a document
const userId = await users.add({
  name: 'Alice',
  email: 'alice@example.com',
  age: 28
});

// 5. Query with MongoDB-style operators
const results = await users.query({ age: { $gte: 18 } });

// 6. Update
await users.update(userId, { age: 29 });

// 7. Delete
await users.delete(userId);
```

<details>
<summary><strong>With Encryption</strong></summary>

```javascript
// Create an encrypted database — all documents are encrypted at rest
const secureDb = await lacerta.getSecureDatabase('vault', '123456');

const secrets = await secureDb.createCollection('secrets');
await secrets.add({ apiKey: 'sk-xxx-secret', privateData: 'sensitive' });

// Change PIN without re-encrypting documents (Master Key Wrapping)
await secureDb.changePin('123456', 'newSecurePin!');

// Store blockchain private keys with additional authentication
await secureDb.storePrivateKey('wallet-main', privateKeyString, 'optionalAuthData');
const key = await secureDb.getPrivateKey('wallet-main', 'optionalAuthData');
```

</details>

<details>
<summary><strong>With Indexes and Aggregation</strong></summary>

```javascript
const orders = await db.createCollection('orders');

// Create indexes for performance
await orders.createIndex('customerId', { type: 'hash' });
await orders.createIndex('amount', { type: 'btree' });
await orders.createIndex('description', { type: 'text' });

// Indexed queries run in O(log N) instead of full scans
const bigOrders = await orders.query({ amount: { $gte: 1000 } });

// Aggregation pipeline
const report = await orders.aggregate([
  { $match: { status: 'completed' } },
  { $group: {
      _id: '$customerId',
      totalSpent: { $sum: '$amount' },
      orderCount: { $count: 1 }
  }},
  { $sort: { totalSpent: -1 } },
  { $limit: 10 }
]);
```

</details>

---

## Architecture

LacertaDB follows a **layered architecture** where each component encapsulates complexity while exposing a simple interface.

```
┌──────────────────────────────────────────────────────────────────────┐
│                            LacertaDB                                 │
│  ┌────────────────────────────────────────────────────────────────┐  │
│  │                          Database                              │  │
│  │  ┌──────────────────────────────────────────────────────────┐  │  │
│  │  │                     Collection                            │  │  │
│  │  │  ┌────────────────────────────────────────────────────┐  │  │  │
│  │  │  │                    Document                        │  │  │  │
│  │  │  │  • Data (serialized via TurboSerial)               │  │  │  │
│  │  │  │  • Metadata (_id, _created, _modified, _permanent) │  │  │  │
│  │  │  │  • Attachments (OPFS file references)              │  │  │  │
│  │  │  └────────────────────────────────────────────────────┘  │  │  │
│  │  │  ┌──────────────┐ ┌──────────────┐ ┌──────────────┐     │  │  │
│  │  │  │ IndexManager │ │CacheStrategy │ │  Event Bus   │     │  │  │
│  │  │  │  B-Tree      │ │  LRU / LFU   │ │  before/after│     │  │  │
│  │  │  │  Hash        │ │  TTL / None  │ │  CRUD hooks  │     │  │  │
│  │  │  │  Text        │ │              │ │              │     │  │  │
│  │  │  │  Geo         │ │              │ │              │     │  │  │
│  │  │  └──────────────┘ └──────────────┘ └──────────────┘     │  │  │
│  │  └──────────────────────────────────────────────────────────┘  │  │
│  │  ┌──────────────┐ ┌────────────────────┐ ┌─────────────────┐  │  │
│  │  │  QuickStore   │ │SecureDatabaseEncr. │ │MigrationManager │  │  │
│  │  │  (in memory)  │ │ (Master Key Wrap) │ │ (versioned)     │  │  │
│  │  └──────────────┘ └────────────────────┘ └─────────────────┘  │  │
│  └────────────────────────────────────────────────────────────────┘  │
│  ┌──────────────────────────────────────────────────────────────────┐│
│  │                    Shared Infrastructure                          ││
│  │  DocumentStore  │ QueryEngine │ AggregationPipeline              ││
│  │  Compression    │ Serializer │ Base64      │ OPFS Utility        ││
│  └──────────────────────────────────────────────────────────────────┘│
└──────────────────────────────────────────────────────────────────────┘
```

### Component Responsibilities

| Component | Responsibility | Storage Backend |
|-----------|---------------|-----------------|
| `LacertaDB` | Top-level manager, backup/restore, database lifecycle | Memory |
| `Database` | Collection manager, encryption, settings, QuickStore | IndexedDB (`__meta` store) |
| `Collection` | CRUD, queries, indexes, caching, events | IndexedDB |
| `Document` | Data container, serialize/compress/encrypt pipeline | IndexedDB |
| `QuickStore` | Synchronous fast key-value access | Memory, persisted to IndexedDB |
| `OPFSUtility` | Binary file attachments | OPFS |
| `SecureDatabaseEncryption` | Master key wrapping, PBKDF2, AES-GCM, HMAC | IndexedDB (metadata), copy in localStorage |

### Data Flow

When a document is stored, it passes through a multi-stage pipeline. Each stage is optional and configurable:

```
Write Path:
  User Data → TurboSerial.serialize() → CompressionStream (deflate) → AES-GCM-256 encrypt → IndexedDB

Read Path:
  IndexedDB → AES-GCM-256 decrypt → DecompressionStream (inflate) → TurboSerial.deserialize() → User Data
```

| Stage | Technology | Optional | Default |
|-------|------------|----------|---------|
| Serialize | TurboSerial (binary) | No | Always |
| Compress | CompressionStream (deflate) with magic byte | Yes | Off |
| Encrypt | AES-GCM-256 + HMAC-SHA-256 | Yes | Off |
| Store | IndexedDB (documents) / OPFS (attachments) | No | Always |

---

### How Writes and Reads Are Carried Out

- **Reads** issued in the same tick, such as `Promise.all(ids.map(id => posts.get(id)))`, go into one IndexedDB transaction.
- **Writes** issued while another one is being committed go into the next transaction together. Every operation still succeeds or fails on its own.
- **Updates** read, merge and write a document inside one transaction, so concurrent updates of a document, also from another tab, all take effect. Compressed and encrypted documents take more than one transaction; they are only replaced if nobody else changed them in the meantime.
- **Indexes** change when a write has been committed and are saved to IndexedDB a few seconds later. If the browser or the tab dies before that, the next start notices and rebuilds them from the documents in the background.
- **Closing and dropping:** `db.close()`, `collection.destroy()` and `db.dropCollection()` wait for the operations that were called before them. Operations called after `close()` fail with `DATABASE_CLOSED`; after the other two they run on the collection as it is then.
- **Several tabs:** each tab keeps its own indexes and caches in memory. A document that was written in another tab is found by `get()` of an uncached document, by `getAll()` and by queries without an index, but conditions on an indexed field do not find it until this tab is reopened, except in queries with `sort` and `limit` on that field. What a query does find is always checked against the filter. After several tabs have written to a collection, the next start rebuilds its indexes. A database that is deleted in one tab is closed in the others: their operations fail with `DATABASE_CLOSED`.

---

## API Reference

### LacertaDB (Entry Point)

The top-level class manages databases and provides global operations.

```javascript
const lacerta = new LacertaDB({
  cloneResults: true,   // default: reads return copies; false returns the cached objects, which you must not change
  turboSerial: {}       // options of TurboSerial, see above
});
```

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `getDatabase` | `name`, `options?` | `Promise<Database>` | Get or create a database |
| `getSecureDatabase` | `name`, `pin`, `salt?`, `config?`, `options?` | `Promise<Database>` | Get or create an encrypted database. The options are those of `getDatabase()` |
| `dropDatabase` | `name` | `Promise<void>` | Permanently delete a database and all its data |
| `listDatabases` | — | `Promise<string[]>` | Names of the databases of this origin |
| `createBackup` | `password?` | `Promise<string>` | Export all databases as a base64 string |
| `restoreBackup` | `data`, `password?` | `Promise<Object>` | Import backup data, returns `{ databases, collections, documents }` |
| `close` | — | `Promise<void>` | Write what is pending and close all databases |
| `destroy` | — | `Promise<void>` | Same as `close()`; never deletes data |

| Property | Type | Description |
|----------|------|-------------|
| `performanceMonitor` | `PerformanceMonitor` | Global performance metrics collector |

---

### Database

Each database manages its own collections, encryption, settings, and QuickStore.

<details>
<summary><strong>Collection Management</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `createCollection` | `name`, `{ packed? }` | `Promise<Collection>` | Create a collection, or open an existing one (throws if something in this tab has already asked for it) |
| `getCollection` | `name` | `Promise<Collection>` | Get existing collection (auto-initializes) |
| `ensureCollection` | `name`, `{ packed? }` | `Collection` | Get a collection at once, whether it exists or not. The first operation opens it |
| `dropCollection` | `name` | `Promise<void>` | Delete a collection with its documents and indexes |
| `listCollections` | — | `string[]` | List collection names |

```javascript
const users = await db.createCollection('users');
const posts = await db.createCollection('posts');

console.log(db.listCollections()); // ['users', 'posts']

await db.dropCollection('posts');
```

To have the collections of your app created together when the database is opened, name them in the options: `lacerta.getDatabase('app', { collections: ['users', { name: 'events', packed: true }] })`.

</details>

<details>
<summary><strong>Packed Collections</strong></summary>

IndexedDB takes longer for a request than for the data in it. A packed collection therefore stores many documents in each record, up to 24 KB of them. Larger ones get a record of their own.

- **Faster:** what goes through a large part of the collection, and batches of documents whose ids are next to each other, such as new ones with generated ids.
- **Slower:** what concerns a single document, and reads or writes of some hundred documents that are scattered over a large collection. Adding documents one after the other takes about 3 times as long, the rest up to about 2.5 times. Random ids of your own, such as UUIDs, are therefore a poor fit for a large collection that you keep adding to.

See [Performance](#performance) for numbers. Packing is meant for collections of thousands of small documents that are added in the order of their ids, in batches, and read by queries that find many of them. With documents of more than 10 KB there is little to gain.

```javascript
const events = await db.createCollection('events', { packed: true });
console.log(events.packed); // true
```

Everything else works as in any other collection: ids, indexes, encryption, compression, attachments and events.

- **An existing collection** is packed when you ask for it in one of three ways: `ensureCollection('events', { packed: true })` at any time, `createCollection('events', { packed: true })` before anything else in this tab has asked for the collection, or the `collections` option of the `getDatabase()` or `getSecureDatabase()` call that opens the database. That option has no effect if the database is already open in this tab.
- **Its documents are moved** in one transaction, together with those of other collections you ask for at the same time. Its indexes are built again at the next start. If moving fails, there is a warning in the console, the documents stay where they were, and the next start that asks for it tries again.
- **Moving takes space**, about twice as much as the collection has already. Don't do it when the browser's quota or the disk is nearly full: Chrome can keep the space of an attempt that has failed, and then nothing can be written or deleted until there is more.
- **Tabs with version 0.14 or before** never give up their connection, which moving documents or creating a collection needs. In the tab that has tried it, operations fail with `DATABASE_OPEN_BLOCKED` after 5 seconds until the old tab is closed, and `ensureCollection()` leaves a warning in the console. Other tabs get no error, their operations wait.
- **There is no way back.** A packed collection stays packed, also when you open it without the option or drop it and create it again.
- **Older versions** cannot read it. 0.17 refuses to with `UNSUPPORTED_STORAGE`, unless the collection is still empty. 0.16 and before see an empty collection. What they add to it is taken over the next time this version opens it, **and replaces a packed document with the same id**. An app that creates its default documents when it finds a collection empty would overwrite the real ones, so have older tabs closed or reloaded before you pack.
  - A tab with 0.16 that uses the collection while it is being packed can't read or write it any more, except for what it has in its cache, until it is reloaded.
  - If 0.16 clears the collection, its documents stay. If it drops the collection, they stay as well, but it is no longer listed or backed up until you call `createCollection()` or `ensureCollection()`.
  - If you delete the database while a tab with 0.16 is open, that tab may create it again, and collections that were packed are packed in the new one, too.
- **Backups** do not say which collections were packed. Declare them before you restore one into an empty database.

</details>

<details>
<summary><strong>Encryption & Key Management</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `changePin` | `oldPin`, `newPin` | `Promise<boolean>` | Change encryption PIN (verifies old PIN first) |
| `storePrivateKey` | `keyName`, `privateKey`, `additionalAuth?` | `Promise<boolean>` | Store an encrypted private key |
| `getPrivateKey` | `keyName`, `additionalAuth?` | `Promise<string>` | Retrieve and decrypt a private key |

```javascript
// PIN change — re-wraps master key, does NOT re-encrypt documents
await db.changePin('oldPin', 'newPin');

// Private key vault with optional additional authentication data
await db.storePrivateKey('eth-wallet', '0xabc...', 'user@example.com');
const key = await db.getPrivateKey('eth-wallet', 'user@example.com');
```

> **How it works:** LacertaDB uses a Master Key Wrapping architecture. Your PIN derives a Key Encryption Key (KEK) via PBKDF2 which wraps/unwraps a random master key. Changing the PIN only re-wraps the master key — existing encrypted documents remain untouched.

</details>

<details>
<summary><strong>Data Management</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `getStats` | — | `Object` | Returns `{ name, totalSizeKB, totalDocuments, collections[] }` |
| `updateSettings` | `settings` | `Promise<void>` | Update `{ sizeLimitKB, bufferLimitKB, freeSpaceEvery }` |
| `export` | `format?`, `password?` | `Promise<string>` | Export as `'json'` or `'encrypted'` (base64 string) |
| `import` | `data`, `format?`, `password?` | `Promise<Object>` | Import data, returns `{ collections, documents }` |
| `clearAll` | — | `Promise<void>` | Clear all collections and reset metadata |
| `flush` | — | `Promise<void>` | Write pending metadata, index data and QuickStore now |
| `close` | — | `Promise<void>` | Flush and close the database |
| `destroy` | — | `Promise<void>` | Same as `close()`; never deletes data |

</details>

<details>
<summary><strong>Properties</strong></summary>

| Property | Type | Description |
|----------|------|-------------|
| `name` | `string` | Database name |
| `isEncrypted` | `boolean` | Whether encryption is active |
| `encryption` | `SecureDatabaseEncryption \| null` | Encryption utility (null if unencrypted) |
| `metadata` | `DatabaseMetadata` | Size and document counts |
| `settings` | `Settings` | Configuration (size limits, cleanup interval) |
| `quickStore` | `QuickStore` | Synchronous access to small data |
| `performanceMonitor` | `PerformanceMonitor` | Metrics collector |
| `collections` | `Map<string, Collection>` | Loaded collections |

</details>

---

### Collection

Collections are the primary interface for storing, querying, and managing documents.

<details>
<summary><strong>CRUD Operations</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `add` | `data`, `options?` | `Promise<string>` | Add a document, returns its ID |
| `get` | `docId`, `options?` | `Promise<Object>` | Get document by ID |
| `getAll` | `options?` | `Promise<Array>` | Get all documents |
| `update` | `docId`, `updates`, `options?` | `Promise<string>` | Merge updates into document |
| `upsert` | `docId`, `data`, `options?` | `Promise<string>` | Update the document, or add it if there is none |
| `delete` | `docId`, `options?` | `Promise<void>` | Delete a document |

**`add` Options:**

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `id` | `string` | auto-generated | Custom document ID |
| `compressed` | `boolean` | `false` | Enable deflate compression. Saves space for documents of several KB, costs time |
| `permanent` | `boolean` | `false` | Protect from automatic cleanup |
| `encrypted` | `boolean` | `false` | Requires database-level encryption |
| `attachments` | `Array<File\|Blob\|Object>` | `[]` | Binary attachments stored via OPFS |

**`get` Options:**

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `includeAttachments` | `boolean` | `false` | Load binary attachments from OPFS |

**`delete` Options:**

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `force` | `boolean` | `false` | Required to delete permanent documents |

```javascript
// Add with options
const id = await users.add(
  { name: 'Alice', email: 'alice@example.com' },
  { compressed: true, permanent: true, id: 'user_alice' }
);

// Get with attachments
const doc = await users.get('user_alice', { includeAttachments: true });
// → { _id: 'user_alice', _created: 1702..., _modified: 1702..., name: 'Alice', ... }

// Update (shallow merge)
await users.update('user_alice', { age: 29, status: 'active' });

// Delete permanent document
await users.delete('user_alice', { force: true });
```

</details>

<details>
<summary><strong>Batch Operations</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `batchAdd` | `documents[]`, `options?` | `Promise<Array>` | Add multiple documents in one transaction |
| `batchUpdate` | `updates[]`, `options?` | `Promise<Array>` | Update multiple documents |
| `batchDelete` | `items[]` | `Promise<Array>` | Delete multiple documents |

Each method returns an array of `{ success: boolean, id: string, error?: string }`. A document that is refused, for example because its id is taken, does not keep the others from being written. The array of `batchAdd` is in the order of the documents; those of the other two begin with the documents that were written.

```javascript
// Batch add — all documents in a single IndexedDB transaction
const results = await collection.batchAdd([
  { name: 'Alice', role: 'admin' },
  { name: 'Bob', role: 'user' },
  { name: 'Charlie', role: 'user' }
]);

// Batch update
await collection.batchUpdate([
  { id: 'doc_1', data: { status: 'active' } },
  { id: 'doc_2', data: { status: 'suspended' } }
]);

// Batch delete — strings or objects with options
await collection.batchDelete(['doc_1', 'doc_2']);
await collection.batchDelete([
  { id: 'permanent_doc', options: { force: true } }
]);
```

</details>

<details>
<summary><strong>Querying</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `query` | `filter`, `options?` | `Promise<Array>` | Query documents with filter and options |
| `aggregate` | `pipeline[]` | `Promise<Array>` | Run an aggregation pipeline |

**Query Options:**

| Option | Type | Description |
|--------|------|-------------|
| `sort` | `Object` | Sort specification: `{ field: 1 }` (asc) or `{ field: -1 }` (desc) |
| `skip` | `number` | Skip N documents |
| `limit` | `number` | Limit result count |
| `projection` | `Object` | Field selection: `{ name: 1 }` (include) or `{ password: 0 }` (exclude) |

```javascript
const results = await collection.query(
  { status: 'active', age: { $gte: 18 } },
  {
    sort: { createdAt: -1 },
    skip: 10,
    limit: 20,
    projection: { name: 1, email: 1 }
  }
);
```

> **Index hint:** If a filter field matches an existing index, LacertaDB automatically uses it instead of scanning all documents. Several indexes are combined. With `limit`, a B-tree index on the only `sort` field delivers the documents in order, so only those that are needed are read.

</details>

<details>
<summary><strong>Index Management</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `createIndex` | `fieldPath`, `options?` | `Promise<string>` | Create an index, returns its name |
| `dropIndex` | `indexName` | `Promise<void>` | Remove an index |
| `getIndexes` | — | `Promise<Object>` | Get index stats (size, memory, type) |
| `verifyIndexes` | — | `Promise<Object>` | Check index integrity, auto-rebuild if needed |

See the [Indexing](#indexing) section for full details and options.

</details>

<details>
<summary><strong>Cache Configuration</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `configureCacheStrategy` | `config` | `void` | Update cache type/size/TTL |
| `clearCache` | — | `void` | Forget all cached queries and documents |

See the [Caching](#caching) section for strategies and configuration.

</details>

<details>
<summary><strong>Lifecycle Events</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `on` | `event`, `callback` | `void` | Subscribe to a collection event |
| `off` | `event`, `callback` | `void` | Unsubscribe from an event |

**Available Events:**

| Event | Callback Argument | Description |
|-------|-------------------|-------------|
| `beforeAdd` | `documentData` | Before a document is inserted |
| `afterAdd` | `Document` | After successful insert |
| `beforeUpdate` | `{ docId, updates }` | Before a document is updated |
| `afterUpdate` | `Document` | After successful update |
| `beforeDelete` | `docId` | Before a document is deleted |
| `afterDelete` | `docId` | After successful deletion |
| `afterGet` | `Document` | After a document was read from storage by `get()` or through an index |

```javascript
// Audit logging
collection.on('afterAdd', async (doc) => {
  console.log(`Created: ${doc._id} at ${new Date(doc._created).toISOString()}`);
});

// Validation hook
collection.on('beforeAdd', async (data) => {
  if (!data.email) throw new Error('Email is required');
});
```

> **Note:** Throwing an error in a `before*` hook aborts the operation.

</details>

<details>
<summary><strong>Other Methods</strong></summary>

| Method | Parameters | Returns | Description |
|--------|------------|---------|-------------|
| `clear` | `options?` | `Promise<void>` | Clear documents (`{ force: true }` to include permanent) |
| `flush` | — | `Promise<void>` | Write pending metadata and index data now |
| `destroy` | — | `Promise<void>` | Flush, then clear timers and caches; never deletes data |

</details>

---

## Query Operators

LacertaDB supports **MongoDB-compatible** query operators. They can be used in `collection.query()`, `quickStore.query()`, event hooks, and aggregation `$match` stages.

### Comparison

| Operator | Description | Example |
|----------|-------------|---------|
| `$eq` | Equal to | `{ status: { $eq: 'active' } }` |
| `$ne` | Not equal to | `{ status: { $ne: 'deleted' } }` |
| `$gt` | Greater than | `{ age: { $gt: 18 } }` |
| `$gte` | Greater than or equal | `{ score: { $gte: 90 } }` |
| `$lt` | Less than | `{ price: { $lt: 100 } }` |
| `$lte` | Less than or equal | `{ qty: { $lte: 10 } }` |
| `$in` | Value in array | `{ status: { $in: ['active', 'pending'] } }` |
| `$nin` | Value not in array | `{ role: { $nin: ['guest'] } }` |

> **Shorthand:** `{ status: 'active' }` is equivalent to `{ status: { $eq: 'active' } }`.

### Logical

| Operator | Description | Example |
|----------|-------------|---------|
| `$and` | All conditions must match | `{ $and: [{ a: 1 }, { b: 2 }] }` |
| `$or` | At least one condition must match | `{ $or: [{ a: 1 }, { b: 2 }] }` |
| `$not` | Inverts a condition | `{ $not: { status: 'deleted' } }` |
| `$nor` | None of the conditions must match | `{ $nor: [{ a: 1 }, { b: 2 }] }` |

### Element

| Operator | Description | Example |
|----------|-------------|---------|
| `$exists` | Field exists (or not) | `{ email: { $exists: true } }` |
| `$type` | JavaScript `typeof` check | `{ age: { $type: 'number' } }` |

### Array

| Operator | Description | Example |
|----------|-------------|---------|
| `$all` | Array contains all values | `{ tags: { $all: ['js', 'db'] } }` |
| `$elemMatch` | At least one element matches | `{ items: { $elemMatch: { qty: { $gt: 5 } } } }` |
| `$size` | Array has exact length | `{ tags: { $size: 3 } }` |

### String

| Operator | Description | Example |
|----------|-------------|---------|
| `$regex` | Regular expression match | `{ name: { $regex: '^Alice' } }` |
| `$text` | Case-insensitive substring search | `{ bio: { $text: 'developer' } }` |
| `$search` | Contains all words, with or without a text index | `{ bio: { $search: 'web developer' } }` |

### Geospatial

| Operator | Description | Example |
|----------|-------------|---------|
| `$near` | Find points within `maxDistance` meters, nearest first | `{ location: { $near: { coordinates: { lat, lng }, maxDistance: 10000 } } }` |
| `$within` | Find points within bounds | `{ location: { $within: { minLat, maxLat, minLng, maxLng } } }` |

> A geo index on the field makes these fast but is not required. See [Indexing](#indexing).

<details>
<summary><strong>Complex Query Examples</strong></summary>

```javascript
// Active users over 18 with verified email
const users = await collection.query({
  $and: [
    { status: 'active' },
    { age: { $gte: 18 } },
    { emailVerified: { $exists: true } }
  ]
});

// Products in price range with specific tags
const products = await collection.query({
  $and: [
    { price: { $gte: 10, $lte: 100 } },
    { tags: { $all: ['sale', 'featured'] } },
    { category: { $in: ['electronics', 'accessories'] } }
  ]
});

// Dot notation for nested fields
const docs = await collection.query({
  'address.city': 'Zurich',
  'metadata.version': { $gte: 2 }
});

// Combined text and regex search
const articles = await collection.query({
  $or: [
    { title: { $regex: 'blockchain' } },
    { content: { $text: 'cryptocurrency' } }
  ]
});
```

</details>

---

## Aggregation Pipeline

Transform and analyze data using a sequence of pipeline stages. Each stage receives the output of the previous stage.

```javascript
const results = await collection.aggregate([
  { $match: { ... } },     // Filter
  { $group: { ... } },     // Group & accumulate
  { $sort: { ... } },      // Order
  { $limit: 10 }           // Trim
]);
```

### Stages

| Stage | Description | Example |
|-------|-------------|---------|
| `$match` | Filter documents (same syntax as `query`) | `{ $match: { status: 'active' } }` |
| `$project` | Include/exclude fields | `{ $project: { name: 1, email: 1 } }` |
| `$sort` | Order results (1 = asc, -1 = desc) | `{ $sort: { date: -1 } }` |
| `$limit` | Take first N results | `{ $limit: 10 }` |
| `$skip` | Skip first N results | `{ $skip: 20 }` |
| `$group` | Group by field and accumulate | See below |
| `$lookup` | Join with another collection | See below |

### Group Accumulators

| Accumulator | Description | Example |
|-------------|-------------|---------|
| `$sum` | Sum of field values | `{ total: { $sum: '$amount' } }` |
| `$avg` | Average of field values | `{ avgPrice: { $avg: '$price' } }` |
| `$min` | Minimum value | `{ cheapest: { $min: '$price' } }` |
| `$max` | Maximum value | `{ mostExpensive: { $max: '$price' } }` |
| `$count` | Count of documents in group | `{ orderCount: { $count: 1 } }` |
| `$first` / `$last` | Value of the first or last document | `{ latest: { $last: '$price' } }` |
| `$push` | Array of all values | `{ prices: { $push: '$price' } }` |
| `$addToSet` | Array of the distinct values | `{ cities: { $addToSet: '$city' } }` |

<details>
<summary><strong>Aggregation Examples</strong></summary>

```javascript
// Sales report by category
const report = await orders.aggregate([
  { $match: { status: 'completed' } },
  { $group: {
      _id: '$category',
      totalSales: { $sum: '$amount' },
      avgOrder: { $avg: '$amount' },
      orderCount: { $count: 1 }
  }},
  { $sort: { totalSales: -1 } },
  { $limit: 10 }
]);

// Join users with their orders ($lookup)
const usersWithOrders = await users.aggregate([
  { $lookup: {
      from: 'orders',          // Foreign collection name
      localField: '_id',        // Field in current collection
      foreignField: 'userId',   // Field in foreign collection
      as: 'orders'             // Output array field name
  }},
  { $project: { name: 1, email: 1, orders: 1 } }
]);

// Top customers this month
const topCustomers = await orders.aggregate([
  { $match: { date: { $gte: startOfMonth } } },
  { $group: {
      _id: '$customerId',
      total: { $sum: '$amount' },
      orders: { $count: 1 }
  }},
  { $sort: { total: -1 } },
  { $limit: 5 }
]);
```

</details>

---

## Indexing

Indexes dramatically improve query performance by avoiding full collection scans. LacertaDB supports four index types, each optimized for different query patterns.

### Index Types

| Type | Complexity | Best For | Query Operators |
|------|-----------|----------|-----------------|
| `btree` | O(log N) | Range queries, sorting with a limit, equality | `$eq`, `$in`, `$gt`, `$gte`, `$lt`, `$lte` |
| `hash` | O(1) | Exact match, `$in` lookups | `$eq`, `$in` |
| `text` | O(tokens) | Full-text search (CJK-aware) | `$search` |
| `geo` | O(cells) | Location queries (grid) | `$near`, `$within` |

### Creating Indexes

```javascript
// B-Tree index (default) — best for range queries
await collection.createIndex('email', { unique: true });
await collection.createIndex('createdAt');

// Hash index — fastest for exact-match lookups
await collection.createIndex('userId', { type: 'hash' });

// Text index — full-text search with Intl.Segmenter for CJK support
await collection.createIndex('content', { type: 'text' });

// Geo index — fields that hold { lat, lng }
await collection.createIndex('location', { type: 'geo' });

// Sparse index — skip documents where field is null/undefined
await collection.createIndex('optionalField', { sparse: true });

// Hashed B-Tree — hash values before inserting into B-Tree
await collection.createIndex('sensitiveField', { hashed: true });
```

### Index Options

| Option | Type | Default | Description |
|--------|------|---------|-------------|
| `name` | `string` | `fieldPath` | Custom index name |
| `type` | `'btree' \| 'hash' \| 'text' \| 'geo'` | `'btree'` | Index structure |
| `unique` | `boolean` | `false` | Reject duplicate values |
| `sparse` | `boolean` | `false` | Kept for compatibility: `null` and `undefined` are never indexed |
| `hashed` | `boolean` | `false` | Store SHA-256 hashes instead of the values. Finds exact matches only. For `btree` and `hash` indexes |
| `collation` | `Object \| null` | `null` | Reserved for future locale-aware sorting |

### Index Management

`createIndex()` resolves when the index has been built. Documents can be written meanwhile, and queries scan until it is ready. Indexes that are created together are built in one pass over the collection. `collection.indexesReady()` resolves when all indexes of a reopened collection are loaded.

```javascript
// Get index statistics
const stats = await collection.getIndexes();
// { email: { fieldPath: 'email', type: 'btree', unique: true, size: 1500, memoryUsage: 180000 } }

// Verify integrity (auto-rebuilds if corrupted)
const report = await collection.verifyIndexes();
// { email: { healthy: true, issues: [], requiresRebuild: false } }

// Drop an index
await collection.dropIndex('email');
```

<details>
<summary><strong>Geospatial Queries</strong></summary>

```javascript
await places.createIndex('coordinates', { type: 'geo' });

// Find places within 10km of Zurich
const nearby = await places.query({
  coordinates: {
    $near: {
      coordinates: { lat: 47.3769, lng: 8.5417 },
      maxDistance: 10000 // meters (Haversine distance)
    }
  }
});

// Find places within a bounding box
const inArea = await places.query({
  coordinates: {
    $within: {
      minLat: 47.0,
      maxLat: 48.0,
      minLng: 8.0,
      maxLng: 9.0
    }
  }
});
```

</details>

---

## Encryption

LacertaDB provides **AES-GCM-256** encryption with a **Master Key Wrapping** architecture powered entirely by the [Web Crypto API](https://developer.mozilla.org/en-US/docs/Web/API/Web_Crypto_API).

### Security Specifications

| Parameter | Value |
|-----------|-------|
| **Encryption Algorithm** | AES-GCM-256 |
| **Key Derivation** | PBKDF2 |
| **PBKDF2 Iterations** | 600,000 (OWASP 2024 recommendation) |
| **Hash Function** | SHA-256 |
| **Salt Length** | 32 bytes (256 bits) |
| **IV Length** | 12 bytes (96 bits, NIST SP 800-38D) |
| **HMAC** | HMAC-SHA-256 (32 bytes) on every encrypted document |
| **PIN Verification** | Constant-time comparison (timing-attack resistant) |

### How Master Key Wrapping Works

Unlike simple password-derived encryption, LacertaDB separates the *data encryption key* from the *user's PIN*:

```
User PIN  →  PBKDF2 (600k iterations)  →  KEK (Key Encryption Key)
                                              │
Random Master Key (256-bit)  ←── unwrap ──────┘
Random HMAC Key (256-bit)    ←── unwrap ──────┘
       │                            │
       ├── encrypts documents       ├── signs encrypted documents
       └── encrypts private keys    └── verifies on read
```

**Benefits:**
- **PIN change is instant** — only re-wraps the master key, no document re-encryption needed
- **Master key is cryptographically random** — not derived from a potentially weak PIN
- **Separate HMAC key** — tamper detection is independent of encryption

### Usage

```javascript
// Create encrypted database
const db = await lacerta.getSecureDatabase('vault', 'mySecretPin123');

// All documents in all collections are automatically encrypted
const secrets = await db.createCollection('secrets');
await secrets.add({
  apiKey: 'sk-live-xxx',
  privateData: 'sensitive information'
});

// Change PIN (instant — only re-wraps master key)
await db.changePin('mySecretPin123', 'newStrongerPin!');
```

> **Indexes are not encrypted.** An index stores the values of its field in IndexedDB, also in an encrypted database. Leave sensitive fields without an index, or use `hashed: true`, which stores SHA-256 hashes and finds exact matches only.

### Private Key Vault

Store blockchain private keys, mnemonics, or other secrets with an additional authentication data layer:

```javascript
// Store with optional additional authentication data (AAD)
await db.storePrivateKey('wallet-main', privateKeyString, 'user@example.com');

// Retrieve — AAD must match exactly
const key = await db.getPrivateKey('wallet-main', 'user@example.com');
```

> **AAD** (Additional Authentication Data) is bound to the ciphertext via AES-GCM. If the AAD doesn't match on decryption, the operation fails even with the correct master key. Use it to bind keys to a specific context (user email, device ID, etc.).

### Secure PIN Generation

```javascript
import { SecureDatabaseEncryption } from '@pixagram/lacerta-db';

// Generate a cryptographically random, unbiased 6-digit PIN
const pin = SecureDatabaseEncryption.generateSecurePIN(6); // e.g., '839201'
const longPin = SecureDatabaseEncryption.generateSecurePIN(12); // e.g., '483920173856'
```

---

## Caching

Each collection has an independent, configurable query cache that avoids redundant IndexedDB reads. The cache is automatically invalidated after any write operation (add, update, delete). In addition, the 200 documents used last are kept for `get()`.

### Strategies

| Strategy | Eviction Policy | Best For |
|----------|----------------|----------|
| `lru` | Evicts least recently accessed item | General purpose, read-heavy workloads |
| `lfu` | Evicts least frequently accessed item | Hot/cold data with stable access patterns |
| `ttl` | Evicts after fixed time-to-live expires | Data that becomes stale after a known period |
| `none` | Caching disabled | Write-heavy workloads, memory-constrained |

### Configuration

```javascript
collection.configureCacheStrategy({
  type: 'lru',        // 'lru' | 'lfu' | 'ttl' | 'none'
  maxSize: 200,       // Maximum number of cached query results
  ttl: 120000,        // Time-to-live in milliseconds (applies to LRU, LFU, and TTL)
  enabled: true       // Set to false to disable
});

// Manually clear cache
collection.clearCache();
```

> **Default:** Every collection starts with an LRU cache of 100 entries and a 60-second TTL.

---

## QuickStore

QuickStore provides **synchronous** key-value access, ideal for user preferences, session tokens, feature flags, and other small data that needs to be available immediately without `await`.

```javascript
const quick = db.quickStore;

// Synchronous CRUD
quick.add('user-pref', { theme: 'dark', language: 'en' });
const prefs = quick.get('user-pref');     // null if not found
quick.update('user-pref', { theme: 'light', language: 'en' });
quick.delete('user-pref');

// Query (same MongoDB-style operators as Collection)
const darkThemePrefs = quick.query({ theme: 'dark' });

// Get all documents
const all = quick.getAll(); // [{ _id: 'user-pref', theme: 'light', ... }, ...]

// Size and cleanup
console.log(quick.size);   // number of stored items
quick.clear();             // remove all QuickStore data
```

**Implementation details:**
- All data is kept in memory and persisted to IndexedDB as one record, a moment after a change
- Pending changes are written when the page is hidden, by `db.flush()` and by `db.close()`. After that, changes throw `DATABASE_CLOSED`
- `get()` and `getAll()` return the stored objects, not copies: call `update()` after changing one

> **Capacity:** the whole store is written each time, so keep it to a few hundred KB. Use Collections for larger datasets.

---

## Binary Attachments

LacertaDB stores binary files (images, PDFs, videos, etc.) in the **Origin Private File System** (OPFS), separate from document data in IndexedDB.

```javascript
// Add document with file attachments
const fileInput = document.querySelector('input[type="file"]');
const docId = await collection.add(
  { title: 'Report Q4', author: 'Alice' },
  { attachments: Array.from(fileInput.files) }
);

// Retrieve document with attachments
const doc = await collection.get(docId, { includeAttachments: true });
doc._attachments.forEach(att => {
  console.log(att.name, att.type, att.size);
  // att.data is a Uint8Array
});

// Prepare attachments programmatically
import { OPFSUtility } from '@pixagram/lacerta-db';

const attachment = await OPFSUtility.prepareAttachment(
  new Blob(['Hello'], { type: 'text/plain' }),
  'greeting.txt'
);
await collection.add({ title: 'Test' }, { attachments: [attachment] });
```

> **Note:** OPFS support varies by browser. Safari has partial support. See [Browser Compatibility](#browser-compatibility).

---

## Migrations

Manage schema changes across application versions. Migrations run per-document across all collections, with support for rollback.

```javascript
import { MigrationManager } from '@pixagram/lacerta-db';

const migration = new MigrationManager(db);

// Define forward and backward migrations
migration.addMigration({
  version: '1.1.0',
  name: 'Add user roles',
  up: async (doc) => ({
    ...doc,
    role: doc.role || 'user',
    permissions: doc.permissions || []
  }),
  down: async (doc) => {
    const { role, permissions, ...rest } = doc;
    return rest;
  }
});

migration.addMigration({
  version: '1.2.0',
  name: 'Normalize emails',
  up: async (doc) => ({
    ...doc,
    email: doc.email?.toLowerCase()
  }),
  down: async (doc) => doc
});

// Run all migrations up to target version
await migration.runMigrations('1.2.0');

// Rollback to a previous version
await migration.rollback('1.0.0');

// Check current version
console.log(migration.currentVersion); // '1.2.0'
```

> **How it works:** Migrations are applied in semver order. Each migration's `up` function receives a document and returns the transformed document (or `null` to skip). The current version is persisted in localStorage.

---

## Performance Monitoring

Built-in performance tracking with real-time metrics and optimization suggestions.

```javascript
const monitor = lacerta.performanceMonitor;

// Start collecting metrics
monitor.startMonitoring();

// ... perform operations ...

// Get real-time statistics
const stats = monitor.getStats();
// {
//   opsPerSec: 150,         // Operations in the last second
//   avgLatency: '2.34',     // Average operation latency in ms
//   cacheHitRate: '87.5',   // Cache hit rate percentage
//   memoryUsageMB: '45.20'  // JS heap usage (Chrome only)
// }

// Get automated optimization tips
const tips = monitor.getOptimizationTips();
// ['Performance is optimal. No issues detected.']
// or: ['High average latency detected. Consider enabling compression and indexing...']
// or: ['Low cache hit rate. Consider increasing cache size or optimizing query patterns.']

// Stop monitoring
monitor.stopMonitoring();
```

> **Note:** `memoryUsageMB` relies on `performance.memory` which is only available in Chromium-based browsers.

---

## Error Handling

All LacertaDB errors are instances of `LacertaDBError` with a machine-readable `code`, human-readable `message`, and ISO `timestamp`.

```javascript
import { LacertaDBError } from '@pixagram/lacerta-db';

try {
  await collection.get('nonexistent');
} catch (error) {
  if (error instanceof LacertaDBError) {
    console.log(error.code);           // 'DOCUMENT_NOT_FOUND'
    console.log(error.message);        // 'Document with id ...'
    console.log(error.timestamp);      // '2025-01-15T12:00:00.000Z'
    console.log(error.originalError);  // Underlying error (if any)
  }
}
```

### Error Codes

| Code | Description | Common Cause |
|------|-------------|--------------|
| `DOCUMENT_NOT_FOUND` | Document does not exist | Invalid or deleted document ID |
| `COLLECTION_NOT_FOUND` | Collection does not exist | Typo in collection name, or not yet created |
| `COLLECTION_EXISTS` | Collection already exists | Use `getCollection` instead of `createCollection` |
| `ENCRYPTION_NOT_INITIALIZED` | Document encryption requested without database encryption | Use `getSecureDatabase()` |
| `PERMANENT_DOCUMENT_PROTECTION` | Cannot delete a permanent document | Pass `{ force: true }` to `delete()` |
| `UNIQUE_CONSTRAINT_VIOLATION` | A unique index already has the value | Another document has it, or two are written at once |
| `TRANSACTION_FAILED` | IndexedDB refused a write | The id is taken (`originalError.name` is `ConstraintError`) or the storage is full (`QuotaExceededError`) |
| `DATABASE_OPEN_FAILED` | Failed to open IndexedDB connection | Browser may be in private mode or storage disabled |
| `PACK_FAILED` | Document serialization/compression/encryption failed | Check data types, cycles and encryption state |
| `UNPACK_FAILED` | A stored document is unreadable | Encrypted document in a database that was opened without a PIN |
| `DATABASE_OPEN_BLOCKED` | Another tab does not give up its connection, which creating or packing a collection needs | A tab with version 0.14 or before is open: have it closed or reloaded |
| `DATABASE_CLOSED` | The database was closed, or deleted in another tab | Get it again with `getDatabase()` |
| `INVALID_NAME` | A collection can't have this name | It ends in the characters that mark packed collections: a null character and `packed` |
| `INVALID_INDEX` | The options of an index contradict each other | `hashed` is for `btree` and `hash` indexes only |
| `UNSUPPORTED_STORAGE` | In 0.17 only: the collection was packed by a later version | Update LacertaDB |
| `MIGRATION_FAILED` | Some documents could not be migrated | The message names one and says why; the version stays, so the migration can run again |
| `IMPORT_PARSE_FAILED` | Import data could not be parsed | Corrupted or incompatible backup data |
| `INVALID_FORMAT` | Unsupported export format | Use `'json'` or `'encrypted'` |
| `ATTACHMENT_SAVE_FAILED` | OPFS write failed | OPFS not supported or storage full |
| `SYNC_DECRYPT_NOT_SUPPORTED` | Called `unpackSync()` on encrypted document | Use async `unpack()` instead |

---

## Examples

<details>
<summary><strong>User Management System</strong></summary>

```javascript
const lacerta = new LacertaDB();
const db = await lacerta.getSecureDatabase('app', 'adminPin123');

// Create collections with indexes
const users = await db.createCollection('users');
const sessions = await db.createCollection('sessions');

await users.createIndex('email', { unique: true });
await sessions.createIndex('userId', { type: 'hash' });
await sessions.createIndex('expiresAt');

// Register user
async function registerUser(data) {
  return await users.add({
    ...data,
    email: data.email.toLowerCase(),
    createdAt: Date.now(),
    status: 'pending'
  });
}

// Login — create session
async function login(email, passwordHash) {
  const [user] = await users.query({
    email: email.toLowerCase(),
    status: 'active'
  });

  if (!user || user.passwordHash !== passwordHash) {
    throw new Error('Invalid credentials');
  }

  const sessionId = await sessions.add({
    userId: user._id,
    createdAt: Date.now(),
    expiresAt: Date.now() + 24 * 60 * 60 * 1000
  });

  return { user, sessionId };
}

// Cleanup expired sessions
async function cleanupSessions() {
  const expired = await sessions.query({
    expiresAt: { $lt: Date.now() }
  });
  await sessions.batchDelete(expired.map(s => s._id));
}
```

</details>

<details>
<summary><strong>E-Commerce Cart</strong></summary>

```javascript
const db = await lacerta.getDatabase('shop');
const carts = await db.createCollection('carts');
const products = await db.createCollection('products');

await carts.createIndex('userId', { type: 'hash' });

// Add to cart (upsert pattern)
async function addToCart(userId, productId, quantity) {
  const [existing] = await carts.query({ userId, productId });

  if (existing) {
    await carts.update(existing._id, {
      quantity: existing.quantity + quantity,
      updatedAt: Date.now()
    });
  } else {
    await carts.add({ userId, productId, quantity, addedAt: Date.now() });
  }
}

// Cart with product details
async function getCart(userId) {
  const items = await carts.query({ userId });

  const enriched = await Promise.all(
    items.map(async (item) => {
      const product = await products.get(item.productId);
      return { ...item, product, subtotal: product.price * item.quantity };
    })
  );

  return {
    items: enriched,
    total: enriched.reduce((sum, i) => sum + i.subtotal, 0)
  };
}

// Cart analytics with aggregation
async function getTopProducts() {
  return await carts.aggregate([
    { $group: {
        _id: '$productId',
        totalQuantity: { $sum: '$quantity' },
        cartCount: { $count: 1 }
    }},
    { $sort: { totalQuantity: -1 } },
    { $limit: 10 }
  ]);
}
```

</details>

<details>
<summary><strong>Location-Based Service</strong></summary>

```javascript
const db = await lacerta.getDatabase('geo');
const places = await db.createCollection('places');

// Create geo and text indexes
await places.createIndex('location', { type: 'geo' });
await places.createIndex('name', { type: 'text' });

// Add a place
async function addPlace(data) {
  return await places.add({
    name: data.name,
    location: { lat: data.lat, lng: data.lng },
    category: data.category,
    rating: data.rating || 0,
    createdAt: Date.now()
  });
}

// Find nearby restaurants within 5km
async function findNearbyRestaurants(lat, lng, radiusKm = 5) {
  return await places.query({
    location: {
      $near: {
        coordinates: { lat, lng },
        maxDistance: radiusKm
      }
    },
    category: 'restaurant'
  }, {
    sort: { rating: -1 }
  });
}

// Search places by name within a bounding box
async function searchPlaces(query, bounds) {
  return await places.query({
    $and: [
      { name: { $text: query } },
      { location: { $within: bounds } }
    ]
  });
}
```

</details>

<details>
<summary><strong>Blockchain Wallet Key Management</strong></summary>

```javascript
const db = await lacerta.getSecureDatabase('wallet', userPin);

// Store wallet keys with additional authentication
async function storeWallet(walletName, privateKey, mnemonic) {
  await db.storePrivateKey(`${walletName}-key`, privateKey, walletName);
  await db.storePrivateKey(`${walletName}-mnemonic`, mnemonic, walletName);

  // Store public metadata (not the actual keys)
  const wallets = await db.createCollection('wallets').catch(() => db.getCollection('wallets'));
  await wallets.add({
    name: walletName,
    address: deriveAddress(privateKey),
    createdAt: Date.now()
  }, { id: walletName, permanent: true });
}

// Sign a transaction
async function signTransaction(walletName, tx) {
  const privateKey = await db.getPrivateKey(`${walletName}-key`, walletName);
  return signWithKey(tx, privateKey);
}

// Export encrypted backup
async function exportWallet(exportPassword) {
  return await db.export('encrypted', exportPassword);
}

// Import wallet from backup
async function importWallet(backupData, exportPassword) {
  return await db.import(backupData, 'encrypted', exportPassword);
}
```

</details>

<details>
<summary><strong>Backup and Restore</strong></summary>

```javascript
const lacerta = new LacertaDB();

// Full backup of all databases (optionally encrypted)
const backup = await lacerta.createBackup('backupPassword123');

// Save backup string (e.g., download as file or send to server)
downloadAsFile(backup, 'lacertadb-backup.dat');

// Restore from backup
const result = await lacerta.restoreBackup(backupString, 'backupPassword123');
console.log(`Restored ${result.databases} databases, ${result.collections} collections, ${result.documents} documents`);
```

</details>

---

## Exports

All public classes are available as named exports:

```javascript
import {
  // Core
  LacertaDB,               // Top-level manager
  Database,                 // Database instance
  Collection,               // Collection with CRUD, queries, indexes
  Document,                 // Document container

  // Storage
  QuickStore,               // Synchronous key-value store
  OPFSUtility,              // Binary attachment storage (OPFS)
  IndexedDBConnectionPool,  // Connection pooling for IndexedDB

  // Indexing
  IndexManager,             // Index lifecycle manager
  BTreeIndex,               // Ordered index implementation
  TextIndex,                // Full-text inverted index
  GeoIndex,                 // Grid-backed spatial index
  HashIndex,                // Hash index implementation

  // Caching
  CacheStrategy,            // Cache factory and wrapper
  LRUCache,                 // Least Recently Used cache
  LFUCache,                 // Least Frequently Used cache
  TTLCache,                 // Time-To-Live cache

  // Security
  SecureDatabaseEncryption, // Master key wrapping + AES-GCM + HMAC
  BrowserEncryptionUtility, // Standalone password-based AES-GCM encryption
  BrowserCompressionUtility,// CompressionStream wrapper with magic bytes

  // Utilities
  AsyncMutex,               // Promise-based mutual exclusion lock
  MigrationManager,         // Schema version management
  PerformanceMonitor,       // Metrics collection and optimization tips
  LacertaDBError            // Custom error class with codes
} from '@pixagram/lacerta-db';
```

---

## Browser Compatibility

LacertaDB requires a modern browser with IndexedDB, Web Crypto API, and CompressionStream support.

| Feature | Chrome | Firefox | Safari | Edge |
|---------|--------|---------|--------|------|
| IndexedDB | 24+ | 16+ | 10+ | 12+ |
| Web Crypto API | 37+ | 34+ | 11+ | 12+ |
| CompressionStream | 80+ | 113+ | 16.4+ | 80+ |
| OPFS | 86+ | 111+ | 15.2+ (partial) | 86+ |
| `Intl.Segmenter` (CJK text) | 87+ | ❌ (fallback used) | 15.4+ | 87+ |
| `requestIdleCallback` | 47+ | 55+ | ❌ (polyfilled) | 12+ |

> **Minimum recommended:** Chrome/Edge 86+, Firefox 113+, Safari 16.4+

> **Graceful degradation:** When `CompressionStream` is unavailable, data is stored uncompressed with a raw marker byte. When `Intl.Segmenter` is unavailable, text tokenization falls back to regex-based word splitting. When `requestIdleCallback` is unavailable, `setTimeout(fn, 0)` is used.

---

## License

MIT © [Pixagram SA](https://pixagram.io)

---

<p align="center">
  Made with 🦎 in Zug, Switzerland
</p>
