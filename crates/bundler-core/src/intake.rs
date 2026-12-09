//! The intake side of the arrival path (docs/arrival-path.md §3).
//!
//! An intake takes a transfer whose checks have passed, writes its two wallet proofs once to the
//! blob store, and appends a small [`TransferRecord`] to the event log ([`crate::log`]). The
//! planner (the core, behind `CoreApi`) consumes the log, admits records, plans and leases from
//! them, and never holds proof bytes; a prover's input download reads them from the store.
//!
//! Backpressure: the planner's lag (events appended and not yet committed by it). An intake checks
//! it *before* it stores anything and answers `busy` past `max_lag`. An event once appended is
//! durable (the embedded log syncs it), so a transfer the intake accepted is never dropped.

use crate::blob::{BlobError, BlobStore};
use crate::mempool::{StoredProofs, Submission, SubmitResult, TransferRecord};
use crate::statement;
use crate::types::Source;
use crate::log::{EventLog, LogEvent};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Why an intake did not take a transfer: the submitter is answered `busy` and nothing was kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntakeBusy {
    /// The planner's lag is at `max_lag`.
    Lagging,
    StoreFull,
    StoreError,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IntakeStats {
    pub staged: u64,
    pub busy: u64,
    /// Proof bytes written to the store (each transfer's once).
    pub proof_bytes_stored: u64,
    /// Proof bytes read back from the store for provers.
    pub proof_bytes_read: u64,
    /// Records the planner took, and the summed time from staging to the planner, in microseconds.
    pub planned: u64,
    pub to_planner_us: u64,
    pub to_planner_max_us: u64,
    pub swept: u64,
}

/// Answers the planner gave, kept for their submitters at most this many.
const RESULTS_MAX: usize = 65_536;

/// The planner's consumer name in the log.
pub const PLANNER: &str = "planner";

/// Retention: the planner's log is cut to its committed offset every this many events.
pub const RETAIN: u64 = 4096;

/// An intake: the blob store, the log to the planner, and the planner's answers by sequence number.
pub struct Intake {
    pub store: Arc<dyn BlobStore>,
    pub log: Arc<dyn EventLog>,
    /// New uploads are `busy` while the planner lags this many events or more.
    pub max_lag: u64,
    /// A blob younger than this is never swept (written, its record not yet with the planner).
    pub gc_grace: Duration,
    /// Sweeps run at most this often.
    pub gc_every: Duration,
    /// When each event of this process was appended (the time-to-planner figure).
    pub(crate) appended: Mutex<BTreeMap<u64, Instant>>,
    /// One planner step at a time: read, apply, commit.
    pub(crate) planner: Mutex<()>,
    /// The offset the log was last cut to (retention).
    pub(crate) retained: Mutex<u64>,
    results: Mutex<BTreeMap<u64, SubmitResult>>,
    pub(crate) last_gc: Mutex<Option<Instant>>,
    pub(crate) stats: Mutex<IntakeStats>,
}

impl Intake {
    pub fn new(store: Arc<dyn BlobStore>, log: Arc<dyn EventLog>) -> Self {
        Self { store, log, max_lag: 4096, gc_grace: Duration::from_secs(120), gc_every: Duration::from_secs(10), appended: Mutex::default(), planner: Mutex::default(), retained: Mutex::default(), results: Mutex::default(), last_gc: Mutex::new(None), stats: Mutex::default() }
    }

    pub fn stats(&self) -> IntakeStats {
        *self.stats.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn note(&self, f: impl FnOnce(&mut IntakeStats)) {
        f(&mut self.stats.lock().unwrap_or_else(|e| e.into_inner()));
    }

    /// Stores a checked transfer's proofs and queues its record. Returns the record's `seq`.
    /// The submission's proof bytes are dropped here: from now on the transfer is its record.
    pub fn stage(&self, s: Submission, from: Source) -> Result<u64, IntakeBusy> {
        self.stage_with(s, from, false)
    }

    /// [`Self::stage`]; `b_unchecked`: the System B wallet proof is still being checked (§4).
    pub fn stage_with(&self, s: Submission, from: Source, b_unchecked: bool) -> Result<u64, IntakeBusy> {
        if self.log.lag(PLANNER) >= self.max_lag {
            self.note(|st| st.busy += 1);
            return Err(IntakeBusy::Lagging);
        }
        let put = |b: &[u8]| {
            self.store.put(b).map_err(|e| match e {
                BlobError::Full => IntakeBusy::StoreFull,
                _ => IntakeBusy::StoreError,
            })
        };
        // A blob stored before a failure is unreferenced: the next sweep removes it.
        let keys = put(&s.proofs.a).and_then(|a| put(&s.proofs.b).map(|b| (a, b)));
        let (ka, kb) = match keys {
            Ok(k) => k,
            Err(e) => {
                self.note(|st| st.busy += 1);
                return Err(e);
            }
        };
        let len = [s.proofs.a.len() as u64, s.proofs.b.len() as u64];
        let proof_hash = [statement::proof_hash(1, &s.proofs.a), statement::proof_hash(2, &s.proofs.b)];
        drop(s.proofs);
        let record = TransferRecord { transfer: s.transfer, vout: s.vout, vin: s.vin, proof_hash, stored: StoredProofs { a: ka, b: kb, len } };
        // Held across the append: the planner never sees this record before it is known as ours.
        let mut mine = self.appended.lock().unwrap_or_else(|e| e.into_inner());
        let seq = self.log.append(&LogEvent::TransferAdmitted { record, b_unchecked, from }).map_err(|_| {
            self.note(|st| st.busy += 1);
            IntakeBusy::StoreError
        })?;
        mine.insert(seq, Instant::now());
        drop(mine);
        self.note(|st| {
            st.staged += 1;
            st.proof_bytes_stored += len[0] + len[1];
        });
        Ok(seq)
    }

    pub(crate) fn answer(&self, seq: u64, r: SubmitResult) {
        let mut g = self.results.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(seq, r);
        while g.len() > RESULTS_MAX {
            g.pop_first();
        }
    }

    /// The planner's answer for `seq`, once (None if not planned yet).
    pub fn take_answer(&self, seq: u64) -> Option<SubmitResult> {
        self.results.lock().unwrap_or_else(|e| e.into_inner()).remove(&seq)
    }
}
