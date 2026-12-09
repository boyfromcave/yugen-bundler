# The arrival path: blob store, intake and planner, binary and reserved uploads

Status: stage 1, built behind settings that are off by default. A deploy with unchanged settings
behaves exactly as before. Design and rationale: the lead architect's decision record
"Transfer arrival path at 20 per second and beyond" (2026-12-08, approved for stage 1 on
2026-12-09).

## 1. Why

A Yugen transfer is about 1.42 MB, and 99.86 % of it is its two wallet proofs (System A about
650 KB, System B about 760 KB). The rest, about 1.9 KB, is the record that every later stage needs:
nullifiers, fee, anchor, commitments and the note package. Only two readers ever look at the
proofs: the intake check (the node's `yugen_checktransfer`) and the level-0 provers. The target is
1,500 transfers per 75 s block, 20 a second, with headroom.

Stage 1 makes the proofs travel and rest once, as raw bytes, and lets every other stage work from
the small record.

## 2. The blob store (`bundler-core/src/blob.rs`)

Proof bytes are held under the SHA-256 of their content, behind the trait `BlobStore`
(`put`, `get`, `contains`, `remove`, `list`, `usage`). Every implementation keeps four rules:

1. `put` is idempotent and atomic: a reader never sees part of a blob; a crash leaves the whole
   blob or nothing.
2. `get` returns bytes whose SHA-256 is the key, or nothing; never other bytes.
3. The store is bounded: a `put` past its capacity fails (`Full`) and stores nothing.
4. Removing an absent key is not an error.

The default, `DiskBlobStore`, keeps one file per blob, `<dir>/<first two hex digits>/<64 hex>`. A
write goes to a temporary file in the same directory, is synced, renamed into place, and the
directory is synced. Opening a directory removes temporary files a crash left and adopts the blobs
it finds. A read hashes the file; a file that does not match its key is removed and reported
(`Corrupt`), never served. `MemBlobStore` is the in-memory store for tests and the simulation.

Eviction is by reference, not by age alone: `blob::sweep` removes every blob that no held transfer
(and no entry of the reorg proof cache) points to, once it is older than a grace period that covers
a blob written by an intake and not yet handed to the planner. A transfer that is mined (and leaves
the reorg cache), expires, is replaced or is refused stops pointing at its blobs, so the next sweep
removes them. A crash between writing a blob and handing its record on leaves an orphan that the
same sweep removes.

Another implementation (a network store shared by several intakes) only has to keep the four rules;
nothing in the bundler names one.
