//! The event log between the arrival path's stages (docs/arrival-path.md §3).
//!
//! A durable, ordered, replayable log of small, immutable, versioned events. Proof bytes never go in
//! it: a transfer's event carries its record and the keys of its proofs in the blob store.
//! Consumers read from an offset and commit the next offset they need; delivery is at least once,
//! so every consumer is idempotent (docs/arrival-path.md §3.3 says how each is).
//!
//! [`EventLog`] is the seam: ordered append, read from an offset, commit per consumer, retention.
//! The default is [`DiskLog`], an append-only file inside the bundler's own directory (no external
//! service); [`MemLog`] is for tests and the simulation. An adapter to an external broker keeps the
//! same four operations.

use crate::blob::BlobKey;
use crate::mempool::{StoredProofs, TransferRecord};
use crate::types::{Nf, Source, B32};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use yugen_ref::bundle::{DepositInput, Outpoint};

/// The encoding version written in every event; a reader refuses versions it does not know.
pub const EVENT_VERSION: u8 = 1;

/// The events of the arrival path and the planner. Only the first two are written in stage 1;
/// the rest are defined (and encoded) for the planner's replay (docs/arrival-path.md §3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogEvent {
    /// An intake took a transfer: its record, its proofs by key. `b_unchecked`: its System B
    /// wallet proof is still being checked (deferred System B, §4).
    TransferAdmitted { record: TransferRecord, b_unchecked: bool, from: Source },
    /// The deferred System B check's verdict on `nf1`. A timeout is `pass: false`.
    BVerdict { nf1: Nf, proof_b: B32, pass: bool },
    /// A held transfer left (mined, expired, replaced, refused, failed its System B check).
    TransferDropped { nf1: Nf, reason: u8 },
    JobLeased { task: u64, miner: u32, deadline_ms: u64 },
    ProofReceived { task: u64, miner: u32, sha256: B32 },
    ProofVerdict { task: u64, miner: u32, ok: bool },
    CapPlanned { node: u64 },
    BundleDelivered { root: B32 },
    BundleAnswered { root: B32, accepted: bool },
    BlockConnected { height: u32, hash: B32 },
    BlockDisconnected { height: u32 },
}

impl LogEvent {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = W(vec![EVENT_VERSION]);
        match self {
            LogEvent::TransferAdmitted { record: r, b_unchecked, from } => {
                w.u8(1);
                w.bytes(&r.transfer);
                match &r.vout {
                    Some(v) => {
                        w.u8(1);
                        w.bytes(v);
                    }
                    None => w.u8(0),
                }
                w.u32(r.vin.len() as u32);
                for i in &r.vin {
                    w.raw(&i.prevout.txid);
                    w.u32(i.prevout.index);
                    w.bytes(&i.script_sig);
                }
                w.raw(&r.proof_hash[0]);
                w.raw(&r.proof_hash[1]);
                w.raw(&r.stored.a);
                w.raw(&r.stored.b);
                w.u64(r.stored.len[0]);
                w.u64(r.stored.len[1]);
                w.u8(*b_unchecked as u8);
                w.u64(from.0);
            }
            LogEvent::BVerdict { nf1, proof_b, pass } => {
                w.u8(2);
                w.raw(nf1);
                w.raw(proof_b);
                w.u8(*pass as u8);
            }
            LogEvent::TransferDropped { nf1, reason } => {
                w.u8(3);
                w.raw(nf1);
                w.u8(*reason);
            }
            LogEvent::JobLeased { task, miner, deadline_ms } => {
                w.u8(4);
                w.u64(*task);
                w.u32(*miner);
                w.u64(*deadline_ms);
            }
            LogEvent::ProofReceived { task, miner, sha256 } => {
                w.u8(5);
                w.u64(*task);
                w.u32(*miner);
                w.raw(sha256);
            }
            LogEvent::ProofVerdict { task, miner, ok } => {
                w.u8(6);
                w.u64(*task);
                w.u32(*miner);
                w.u8(*ok as u8);
            }
            LogEvent::CapPlanned { node } => {
                w.u8(7);
                w.u64(*node);
            }
            LogEvent::BundleDelivered { root } => {
                w.u8(8);
                w.raw(root);
            }
            LogEvent::BundleAnswered { root, accepted } => {
                w.u8(9);
                w.raw(root);
                w.u8(*accepted as u8);
            }
            LogEvent::BlockConnected { height, hash } => {
                w.u8(10);
                w.u32(*height);
                w.raw(hash);
            }
            LogEvent::BlockDisconnected { height } => {
                w.u8(11);
                w.u32(*height);
            }
        }
        w.0
    }

    pub fn decode(b: &[u8]) -> Option<LogEvent> {
        let mut r = R(b);
        if r.u8()? != EVENT_VERSION {
            return None;
        }
        let e = match r.u8()? {
            1 => {
                let transfer = r.bytes()?;
                let vout = if r.u8()? == 1 { Some(r.bytes()?) } else { None };
                let n = r.u32()? as usize;
                let mut vin = Vec::with_capacity(n.min(1024));
                for _ in 0..n {
                    let txid = r.b32()?;
                    let index = r.u32()?;
                    vin.push(DepositInput { prevout: Outpoint { txid, index }, script_sig: r.bytes()? });
                }
                let proof_hash = [r.b32()?, r.b32()?];
                let (a, bk): (BlobKey, BlobKey) = (r.b32()?, r.b32()?);
                let len = [r.u64()?, r.u64()?];
                let b_unchecked = r.u8()? != 0;
                let from = Source(r.u64()?);
                LogEvent::TransferAdmitted { record: TransferRecord { transfer, vout, vin, proof_hash, stored: StoredProofs { a, b: bk, len } }, b_unchecked, from }
            }
            2 => LogEvent::BVerdict { nf1: r.b32()?, proof_b: r.b32()?, pass: r.u8()? != 0 },
            3 => LogEvent::TransferDropped { nf1: r.b32()?, reason: r.u8()? },
            4 => LogEvent::JobLeased { task: r.u64()?, miner: r.u32()?, deadline_ms: r.u64()? },
            5 => LogEvent::ProofReceived { task: r.u64()?, miner: r.u32()?, sha256: r.b32()? },
            6 => LogEvent::ProofVerdict { task: r.u64()?, miner: r.u32()?, ok: r.u8()? != 0 },
            7 => LogEvent::CapPlanned { node: r.u64()? },
            8 => LogEvent::BundleDelivered { root: r.b32()? },
            9 => LogEvent::BundleAnswered { root: r.b32()?, accepted: r.u8()? != 0 },
            10 => LogEvent::BlockConnected { height: r.u32()?, hash: r.b32()? },
            11 => LogEvent::BlockDisconnected { height: r.u32()? },
            _ => return None,
        };
        r.0.is_empty().then_some(e)
    }
}

struct W(Vec<u8>);
impl W {
    fn u8(&mut self, x: u8) {
        self.0.push(x);
    }
    fn u32(&mut self, x: u32) {
        self.0.extend_from_slice(&x.to_le_bytes());
    }
    fn u64(&mut self, x: u64) {
        self.0.extend_from_slice(&x.to_le_bytes());
    }
    fn raw(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.raw(b);
    }
}

struct R<'a>(&'a [u8]);
impl R<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn b32(&mut self) -> Option<[u8; 32]> {
        self.take(32)?.try_into().ok()
    }
    fn bytes(&mut self) -> Option<Vec<u8>> {
        let n = self.u32()? as usize;
        Some(self.take(n)?.to_vec())
    }
}

/// A durable, ordered log of events with committed offsets per consumer. Sequence numbers start at
/// 0 and grow by one per append; `head` is the next one to be written.
pub trait EventLog: Send + Sync {
    /// Appends `e`, durably; returns its sequence number.
    fn append(&self, e: &LogEvent) -> std::io::Result<u64>;
    /// Up to `max` events from `from` on, in order. Events dropped by retention are skipped.
    fn read(&self, from: u64, max: usize) -> std::io::Result<Vec<(u64, LogEvent)>>;
    /// Records that `consumer` needs events from `next` on (everything before is done).
    fn commit(&self, consumer: &str, next: u64) -> std::io::Result<()>;
    /// The offset `consumer` last committed (0 if never).
    fn committed(&self, consumer: &str) -> u64;
    fn head(&self) -> u64;
    /// Retention: events before `seq` may be dropped (a checkpoint has passed them).
    fn retain_from(&self, seq: u64) -> std::io::Result<()>;
    /// A consumer's lag: events written that it has not committed.
    fn lag(&self, consumer: &str) -> u64 {
        self.head().saturating_sub(self.committed(consumer))
    }
}

/// A log in memory.
#[derive(Default)]
pub struct MemLog {
    inner: Mutex<(BTreeMap<u64, LogEvent>, u64, BTreeMap<String, u64>)>,
}

impl EventLog for MemLog {
    fn append(&self, e: &LogEvent) -> std::io::Result<u64> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let s = g.1;
        g.0.insert(s, e.clone());
        g.1 += 1;
        Ok(s)
    }
    fn read(&self, from: u64, max: usize) -> std::io::Result<Vec<(u64, LogEvent)>> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Ok(g.0.range(from..).take(max).map(|(s, e)| (*s, e.clone())).collect())
    }
    fn commit(&self, consumer: &str, next: u64) -> std::io::Result<()> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).2.insert(consumer.into(), next);
        Ok(())
    }
    fn committed(&self, consumer: &str) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).2.get(consumer).copied().unwrap_or(0)
    }
    fn head(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).1
    }
    fn retain_from(&self, seq: u64) -> std::io::Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = g.0.split_off(&seq);
        Ok(())
    }
}

/// The embedded log: `<dir>/events` (frames), `<dir>/offsets` (committed offsets).
///
/// A frame is `seq u64 | len u32 | first 4 bytes of SHA-256(payload) | payload`, appended and synced
/// before `append` returns. Opening scans the file: a torn or damaged last frame (a crash during a
/// write) is cut off; nothing after it was acknowledged. Offsets are rewritten whole through a
/// temporary file and a rename. Retention rewrites the file from the first kept frame the same way.
pub struct DiskLog {
    dir: PathBuf,
    inner: Mutex<DiskInner>,
}

struct DiskInner {
    file: std::fs::File,
    /// seq -> byte offset of its frame.
    index: BTreeMap<u64, u64>,
    end: u64,
    head: u64,
    offsets: BTreeMap<String, u64>,
}

const FRAME_HEAD: u64 = 16;
/// The largest event (a record is about 2 KB; a deposit's inputs add a little).
const EVENT_MAX: u32 = 1 << 20;

fn frame(seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(payload.len() + FRAME_HEAD as usize);
    f.extend_from_slice(&seq.to_le_bytes());
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.extend_from_slice(&Sha256::digest(payload)[..4]);
    f.extend_from_slice(payload);
    f
}

impl DiskLog {
    pub fn open(dir: impl AsRef<Path>) -> std::io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("events");
        let mut file = std::fs::OpenOptions::new().read(true).append(true).create(true).open(&path)?;
        let mut all = Vec::new();
        file.read_to_end(&mut all)?;
        let (mut index, mut pos, mut head) = (BTreeMap::new(), 0usize, 0u64);
        while all.len() - pos >= FRAME_HEAD as usize {
            let seq = u64::from_le_bytes(all[pos..pos + 8].try_into().unwrap());
            let len = u32::from_le_bytes(all[pos + 8..pos + 12].try_into().unwrap());
            let end = pos + FRAME_HEAD as usize + len as usize;
            if len > EVENT_MAX || end > all.len() || Sha256::digest(&all[pos + 16..end])[..4] != all[pos + 12..pos + 16] || (!index.is_empty() && seq != head) {
                break;
            }
            index.insert(seq, pos as u64);
            head = seq + 1;
            pos = end;
        }
        if pos < all.len() {
            // A torn tail: never acknowledged, cut off.
            file.set_len(pos as u64)?;
            file.sync_all()?;
        }
        let mut offsets = BTreeMap::new();
        if let Ok(s) = std::fs::read_to_string(dir.join("offsets")) {
            for l in s.lines() {
                if let Some((k, v)) = l.split_once(' ') {
                    if let Ok(v) = v.parse() {
                        offsets.insert(k.to_string(), v);
                    }
                }
            }
        }
        // An empty file after retention keeps its head in the offsets file.
        if index.is_empty() {
            head = head.max(offsets.get("@head").copied().unwrap_or(0));
        }
        Ok(Self { dir, inner: Mutex::new(DiskInner { file, index, end: pos as u64, head, offsets }) })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DiskInner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn write_offsets(&self, g: &DiskInner) -> std::io::Result<()> {
        let mut s = String::new();
        for (k, v) in &g.offsets {
            s.push_str(&format!("{k} {v}\n"));
        }
        s.push_str(&format!("@head {}\n", g.head));
        let tmp = self.dir.join("offsets.tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(s.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, self.dir.join("offsets"))
    }
}

impl EventLog for DiskLog {
    fn append(&self, e: &LogEvent) -> std::io::Result<u64> {
        let mut g = self.lock();
        let seq = g.head;
        let f = frame(seq, &e.encode());
        if let Err(err) = g.file.write_all(&f).and_then(|_| g.file.sync_data()) {
            // Never leave part of a frame behind: the next append would land after it.
            let end = g.end;
            let _ = g.file.set_len(end);
            return Err(err);
        }
        let at = g.end;
        g.index.insert(seq, at);
        g.end += f.len() as u64;
        g.head += 1;
        Ok(seq)
    }

    fn read(&self, from: u64, max: usize) -> std::io::Result<Vec<(u64, LogEvent)>> {
        let mut g = self.lock();
        let at: Vec<(u64, u64)> = g.index.range(from..).take(max).map(|(s, o)| (*s, *o)).collect();
        let mut out = Vec::with_capacity(at.len());
        for (seq, off) in at {
            let mut h = [0u8; FRAME_HEAD as usize];
            g.file.seek(SeekFrom::Start(off))?;
            g.file.read_exact(&mut h)?;
            let len = u32::from_le_bytes(h[8..12].try_into().unwrap()) as usize;
            let mut p = vec![0u8; len];
            g.file.read_exact(&mut p)?;
            // An event this build cannot read (a later version) is skipped, never a stop.
            match LogEvent::decode(&p) {
                Some(e) => out.push((seq, e)),
                None => eprintln!("event log: event {seq} has an unknown version or kind; skipped"),
            }
        }
        Ok(out)
    }

    fn commit(&self, consumer: &str, next: u64) -> std::io::Result<()> {
        let mut g = self.lock();
        g.offsets.insert(consumer.to_string(), next);
        self.write_offsets(&g)
    }

    fn committed(&self, consumer: &str) -> u64 {
        self.lock().offsets.get(consumer).copied().unwrap_or(0)
    }

    fn head(&self) -> u64 {
        self.lock().head
    }

    fn retain_from(&self, seq: u64) -> std::io::Result<()> {
        let mut g = self.lock();
        let Some((_, &off)) = g.index.range(seq..).next() else {
            // Everything goes. The head is saved first: a crash between the two never reuses a
            // sequence number.
            self.write_offsets(&g)?;
            g.file.set_len(0)?;
            g.file.sync_all()?;
            g.index.clear();
            g.end = 0;
            return Ok(());
        };
        if off == 0 {
            return Ok(());
        }
        let mut tail = Vec::new();
        g.file.seek(SeekFrom::Start(off))?;
        g.file.read_to_end(&mut tail)?;
        let tmp = self.dir.join("events.tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&tail)?;
        f.sync_all()?;
        std::fs::rename(&tmp, self.dir.join("events"))?;
        g.file = std::fs::OpenOptions::new().read(true).append(true).open(self.dir.join("events"))?;
        g.index = g.index.split_off(&seq).into_iter().map(|(s, o)| (s, o - off)).collect();
        g.end -= off;
        self.write_offsets(&g)
    }
}
