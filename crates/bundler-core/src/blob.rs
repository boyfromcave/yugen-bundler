//! A store of wallet-proof bytes keyed by their SHA-256 (the arrival-path study, option b: "proof
//! bytes written once to a content-addressed blob store").
//!
//! A transfer is about 1.42 MB, of which 99.86 % is its two wallet proofs; only the intake check and
//! the level-0 provers read them. The store holds those bytes once, under the digest of their
//! content, so every later stage carries a 32-byte key instead.
//!
//! [`BlobStore`] is the seam: the default is [`DiskBlobStore`] (a directory on local disk); an
//! operator may supply any other implementation (a shared network store) without a change here.
//! The contract every implementation keeps:
//!
//! - `put` is idempotent and atomic: a reader never sees a partial blob, a crash leaves either the
//!   whole blob or none of it.
//! - `get` returns bytes whose SHA-256 is the key, or `None`; never other bytes.
//! - the store is bounded: `put` beyond its capacity fails with [`BlobError::Full`] and stores nothing.
//! - `remove` of an absent key is not an error.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

/// A blob's key: the SHA-256 of its bytes.
pub type BlobKey = [u8; 32];

/// The SHA-256 of `bytes`.
pub fn blob_key(bytes: &[u8]) -> BlobKey {
    Sha256::digest(bytes).into()
}

/// Lower-case hex of a key (file names, URLs, logs).
pub fn key_hex(k: &BlobKey) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

/// A key from 64 hex characters.
pub fn key_parse(s: &str) -> Option<BlobKey> {
    if s.len() != 64 {
        return None;
    }
    if !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    let mut k = [0u8; 32];
    for (i, out) in k.iter_mut().enumerate() {
        *out = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(k)
}

#[derive(Debug)]
pub enum BlobError {
    /// Storing the blob would exceed the store's capacity: nothing was stored.
    Full,
    /// The stored bytes do not hash to their key (a damaged file); the blob was removed.
    Corrupt,
    Io(std::io::Error),
}

impl std::fmt::Display for BlobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlobError::Full => write!(f, "blob store full"),
            BlobError::Corrupt => write!(f, "blob content does not match its key"),
            BlobError::Io(e) => write!(f, "blob store: {e}"),
        }
    }
}

impl From<std::io::Error> for BlobError {
    fn from(e: std::io::Error) -> Self {
        BlobError::Io(e)
    }
}

/// The store's occupancy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlobUsage {
    pub blobs: usize,
    pub bytes: u64,
    pub capacity: u64,
}

/// A content-addressed store of proof bytes. Implementations are shared between threads.
pub trait BlobStore: Send + Sync {
    /// Stores `bytes` under their SHA-256 and returns it. Storing a key already held is a no-op.
    fn put(&self, bytes: &[u8]) -> Result<BlobKey, BlobError>;
    /// The bytes under `key`, checked against it; `Ok(None)` when absent.
    fn get(&self, key: &BlobKey) -> Result<Option<Vec<u8>>, BlobError>;
    fn contains(&self, key: &BlobKey) -> bool;
    fn remove(&self, key: &BlobKey) -> Result<(), BlobError>;
    /// Every key held, with the time since it was stored (garbage collection reads this).
    fn list(&self) -> Vec<(BlobKey, Duration)>;
    fn usage(&self) -> BlobUsage;
}

/// The default store: one file per blob in a directory, `<dir>/<first two hex>/<hex key>`.
///
/// Writes go to a temporary file in the same directory, are synced, and are renamed into place, so
/// a crash leaves a whole blob or a stray temporary file (removed on the next open), never a short
/// blob under its key. Reads hash the file and refuse (and remove) one that does not match.
/// Opening an existing directory adopts the blobs in it; a file whose name is not a key is ignored.
pub struct DiskBlobStore {
    dir: PathBuf,
    capacity: u64,
    index: Mutex<Index>,
}

#[derive(Default)]
struct Index {
    /// Key -> (size, stored at).
    sizes: HashMap<BlobKey, (u64, SystemTime)>,
    bytes: u64,
    /// Bytes promised to writes in progress (counted against the capacity before they land).
    pending: u64,
}

const TMP_SUFFIX: &str = ".tmp";

impl DiskBlobStore {
    /// Opens (creating it if needed) a store in `dir` holding at most `capacity` bytes.
    pub fn open(dir: impl AsRef<Path>, capacity: u64) -> std::io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        let mut ix = Index::default();
        for shard in std::fs::read_dir(&dir)? {
            let shard = shard?;
            if !shard.file_type()?.is_dir() {
                continue;
            }
            for f in std::fs::read_dir(shard.path())? {
                let f = f?;
                let name = f.file_name().to_string_lossy().to_string();
                if name.ends_with(TMP_SUFFIX) {
                    // A write a crash interrupted: never renamed, so never a blob.
                    let _ = std::fs::remove_file(f.path());
                    continue;
                }
                if let Some(k) = key_parse(&name) {
                    let md = f.metadata()?;
                    ix.bytes += md.len();
                    ix.sizes.insert(k, (md.len(), md.modified().unwrap_or_else(|_| SystemTime::now())));
                }
            }
        }
        Ok(Self { dir, capacity, index: Mutex::new(ix) })
    }

    fn path(&self, k: &BlobKey) -> PathBuf {
        let h = key_hex(k);
        self.dir.join(&h[..2]).join(h)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Index> {
        self.index.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn forget(&self, k: &BlobKey) {
        let mut ix = self.lock();
        if let Some((n, _)) = ix.sizes.remove(k) {
            ix.bytes -= n;
        }
    }
}

impl BlobStore for DiskBlobStore {
    fn put(&self, bytes: &[u8]) -> Result<BlobKey, BlobError> {
        let k = blob_key(bytes);
        let n = bytes.len() as u64;
        {
            let mut ix = self.lock();
            if let Some(e) = ix.sizes.get_mut(&k) {
                // Held already: stored again now, so a sweep's grace counts from this put.
                e.1 = SystemTime::now();
                return Ok(k);
            }
            if ix.bytes + ix.pending + n > self.capacity {
                return Err(BlobError::Full);
            }
            ix.pending += n;
        }
        let path = self.path(&k);
        let res = (|| -> std::io::Result<()> {
            let shard = path.parent().expect("sharded path");
            std::fs::create_dir_all(shard)?;
            // A unique temporary name: two threads storing the same key never share a file.
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let tmp = shard.join(format!("{}.{}.{}{TMP_SUFFIX}", key_hex(&k), std::process::id(), seq));
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            // Renamed under the index lock: a reader removing a damaged copy never races it.
            let _ix = self.lock();
            std::fs::rename(&tmp, &path).inspect_err(|_| {
                let _ = std::fs::remove_file(&tmp);
            })?;
            drop(_ix);
            // The rename itself is durable once the directory is synced.
            if let Ok(d) = std::fs::File::open(shard) {
                let _ = d.sync_all();
            }
            Ok(())
        })();
        let mut ix = self.lock();
        ix.pending -= n;
        res?;
        if ix.sizes.insert(k, (n, SystemTime::now())).is_none() {
            ix.bytes += n;
        }
        Ok(k)
    }

    fn get(&self, key: &BlobKey) -> Result<Option<Vec<u8>>, BlobError> {
        let path = self.path(key);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.forget(key);
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        if &blob_key(&bytes) != key {
            // Removed only if the file is still the damaged one (a put may have replaced it since).
            let mut ix = self.lock();
            if std::fs::read(&path).is_ok_and(|b| &blob_key(&b) != key) {
                let _ = std::fs::remove_file(&path);
                if let Some((n, _)) = ix.sizes.remove(key) {
                    ix.bytes -= n;
                }
            }
            return Err(BlobError::Corrupt);
        }
        Ok(Some(bytes))
    }

    fn contains(&self, key: &BlobKey) -> bool {
        self.lock().sizes.contains_key(key)
    }

    fn remove(&self, key: &BlobKey) -> Result<(), BlobError> {
        match std::fs::remove_file(self.path(key)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.forget(key);
        Ok(())
    }

    fn list(&self) -> Vec<(BlobKey, Duration)> {
        let now = SystemTime::now();
        self.lock().sizes.iter().map(|(k, (_, at))| (*k, now.duration_since(*at).unwrap_or_default())).collect()
    }

    fn usage(&self) -> BlobUsage {
        let ix = self.lock();
        BlobUsage { blobs: ix.sizes.len(), bytes: ix.bytes, capacity: self.capacity }
    }
}

type MemMap = HashMap<BlobKey, (Vec<u8>, std::time::Instant)>;

/// A store in memory: tests and the simulation.
pub struct MemBlobStore {
    capacity: u64,
    inner: Mutex<(MemMap, u64)>,
}

impl MemBlobStore {
    pub fn new(capacity: u64) -> Self {
        Self { capacity, inner: Mutex::new((HashMap::new(), 0)) }
    }
}

impl BlobStore for MemBlobStore {
    fn put(&self, bytes: &[u8]) -> Result<BlobKey, BlobError> {
        let k = blob_key(bytes);
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.0.get_mut(&k) {
            e.1 = std::time::Instant::now();
            return Ok(k);
        }
        if g.1 + bytes.len() as u64 > self.capacity {
            return Err(BlobError::Full);
        }
        g.1 += bytes.len() as u64;
        g.0.insert(k, (bytes.to_vec(), std::time::Instant::now()));
        Ok(k)
    }
    fn get(&self, key: &BlobKey) -> Result<Option<Vec<u8>>, BlobError> {
        Ok(self.inner.lock().unwrap_or_else(|e| e.into_inner()).0.get(key).map(|x| x.0.clone()))
    }
    fn contains(&self, key: &BlobKey) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).0.contains_key(key)
    }
    fn remove(&self, key: &BlobKey) -> Result<(), BlobError> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((b, _)) = g.0.remove(key) {
            g.1 -= b.len() as u64;
        }
        Ok(())
    }
    fn list(&self) -> Vec<(BlobKey, Duration)> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).0.iter().map(|(k, (_, at))| (*k, at.elapsed())).collect()
    }
    fn usage(&self) -> BlobUsage {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        BlobUsage { blobs: g.0.len(), bytes: g.1, capacity: self.capacity }
    }
}

/// Removes every blob not in `live` that is older than `grace` (a blob an intake has just written
/// and not yet handed to the planner is younger than the grace). Returns how many were removed.
pub fn sweep(store: &dyn BlobStore, live: &std::collections::HashSet<BlobKey>, grace: Duration) -> usize {
    let mut n = 0;
    for (k, age) in store.list() {
        if age >= grace && !live.contains(&k) && store.remove(&k).is_ok() {
            n += 1;
        }
    }
    n
}
