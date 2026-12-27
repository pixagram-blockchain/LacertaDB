# Changelog

## 0.18.0

Packed collections, for a lot of small documents. Nothing changes for collections you don't ask it for.

- `createCollection(name, { packed: true })` stores many documents in each IndexedDB record. `batchAdd()` of 2,000 documents takes 25 ms instead of 135 ms, and reading 10,000 takes 45 ms instead of 119 ms. Writing documents one after the other gets slower: 300 `add()` take 311 ms instead of 92 ms. The readme says when it pays.
- `ensureCollection(name, { packed: true })` and `getDatabase(name, { collections: [{ name, packed: true }] })` do the same. All three move the documents of an existing collection over.
- `collection.packed` tells whether a collection is packed.
- A packed collection stays packed. 0.17.0 refuses to open one that has documents, with `UNSUPPORTED_STORAGE`. 0.16 and before see an empty collection, and what they add replaces packed documents with the same id. So have older tabs closed or reloaded first.
- If a tab with 0.14 or before keeps the database from being changed, every operation in the tab that has tried it fails with `DATABASE_OPEN_BLOCKED` after 5 seconds, also `getDatabase()`. So far only the first one did, and the others never came back.

## 0.17.0

Faster, on [TurboSerial 0.6.0](https://www.npmjs.com/package/@pixagram/turboserial). Databases written by 0.15 and 0.16 open unchanged, and 0.16.0 can still read what this version writes. The first start rebuilds the indexes once, in the background.

Close or reload tabs that still run an older version when you deploy this one. The saved indexes can miss a write of such a tab if it is killed within two seconds, or if it knows none of the collection's indexes. Dropping the index and creating it again repairs that.

### Faster

- Concurrent `add()`, `update()`, `delete()` share transactions, and so do concurrent `get()` calls.
- `update()`, `batchUpdate()` and `batchDelete()` read and write in one transaction. The batches no longer read the whole collection.
- Scans load the next page while they decode the current one, and keep only what a `limit` needs.
- `sort` with `limit` reads the documents it needs in the order of a B-tree index.
- Several indexes are combined in memory before a document is read. `_id` conditions use the primary key.
- B-tree, hash and text indexes are built about 2 to 3 times faster; indexes created together are built in one pass.
- Results are copied by a purpose-built function instead of `structuredClone()`.
- Aggregation stages are compiled, and `$match`, `$sort`, `$skip` and `$limit` at the start of a pipeline use indexes.
- Files of deleted documents are removed several at a time: `batchDelete()` of 200 documents with attachments takes 70 ms instead of 340 ms.
- Compression handles a buffer in one step rather than through nested streams.
- Records leave out flags that are not set, and TurboSerial writes repeated strings once.

### Fixed

- Queries missed documents, or found deleted ones, after a tab was closed or crashed within seconds of a write, or after two tabs had written to a collection.
- Concurrent updates of one document overwrote each other, also from two tabs.
- Changing an object after `add()`, or a filter after `query()`, changed cached documents and later results.
- A unique index could be violated by concurrent writes.
- Different queries shared a cache entry: a `Date` and its ISO string, or two orders of the same sort fields.
- `$near` with a `limit` did not return the nearest documents without an index, and missed points across the 180th meridian and over long distances with one.
- `$search`, and ranges with two bounds, found different documents in array fields with and without an index.
- `close()` abandoned the writes that were under way. It now completes them.
- Dropping, clearing, closing or reopening something while it was in use could leave wrong counts, bring back dropped documents, or lose documents and QuickStore entries. These operations now wait for each other.
- Opening a database could delete an unrelated IndexedDB database named `<database>_<collection>`.
- A tab that had missed that its database was deleted and created again wrote its old QuickStore into the new one.
- `clear()`, `batchDelete()` and size limits did not delete documents whose id is not a string.
- An update or a deletion could leave old words in a text index when another tab had changed the document before, which made searches fail or find other documents.
- An index created right after the first use of a collection was sometimes not created.
- Deleting a document also deleted the files that another tab had just saved for a new document with the same id.
- A write that was cut off, or an update that failed, could leave a document with attachments that no longer existed.
- `getAll()` and exports could mix states from before and after a concurrent write.
- A migration counted as done although some of its updates had failed. It now throws `MIGRATION_FAILED`, and runs again.
- Deleting or updating an invalid id failed with `TRANSACTION_FAILED` after retries instead of `DOCUMENT_NOT_FOUND`.
- Creating a collection made writes to other collections fail that were under way.
- A duplicate id was reported only after about 300 ms of retries, and could fail writes that ran at the same time.
- `batchUpdate()` lost all but the last change to a document that was listed twice; `batchDelete()` miscounted.
- `clearAll()` left the documents of collections that had not been opened.
- With two tabs open, a collection created in one of them could disappear from `listCollections()`, `getCollection()` and backups. Its documents were still stored: it is listed again when the database is opened.
- `listDatabases()` and `createBackup()` included databases that do not exist, named `<name>_idb`.
- `dropDatabase('a')` removed the localStorage copies of `a_b`.
- An idle TTL cache kept the processor busy.
- The migration from 0.14 is tried again if it fails.

### Changed

- A database that is deleted in another tab stays deleted: operations on it fail with `DATABASE_CLOSED`. It used to come back, empty, with the next write. `getDatabase()` starts a new one.
- On a closed database, changes to the QuickStore throw `DATABASE_CLOSED` and `updateSettings()` rejects. They used to be lost without a sign.
- `hashed` is refused for text and geo indexes with `INVALID_INDEX`. Searches through such an index never found anything. Existing ones are ignored.
- A range query with a `limit` and no `sort` may return other documents of the range than before: the first by `_id`, not by the indexed value. Add a `sort` where the order matters.
- The default is now `deduplication: 'strings'`. As before, circular references are refused unless you set `turboSerial: { deduplication: true }`.
- Pending metadata, index data and QuickStore changes are written when the page is hidden.
- The package is marked as an ES module (`"type": "module"`), as its code always was. `dist/index.min.js` is now an ES module with the exports of `index.js`; it used to export nothing.
- The build uses esbuild instead of webpack 4, and there is a test suite: `npm test`.
