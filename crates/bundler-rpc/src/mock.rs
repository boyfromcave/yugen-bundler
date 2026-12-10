//! An in-memory [`BundlerApi`] for tests: transfers keyed by `nf_1`, a queue of ready tasks, a
//! long-poll counter. It verifies nothing; a proof is "valid" unless its first byte is `0xff`.

use bundler_proto::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
struct State {
    transfers: HashMap<Hash32, TransferStatus>,
    stages: HashMap<Hash32, TransferStage>,
    ready: VecDeque<BundleTask>,
    leased: HashMap<String, BundleTask>,
    done: HashSet<String>,
    dead: HashSet<String>,
    inputs: HashMap<String, BundleInputs>,
    generation: u64,
    candidate: Option<CandidateBundle>,
    /// Every accepted submit, with its latency fields, for assertions.
    pub submits: Vec<SubmitWork>,
}

#[derive(Default)]
pub struct MockApi {
    state: Mutex<State>,
    changed: Condvar,
}

/// The `nf_1` the mock derives from a transfer: its bytes 0..32 (the real offset is spec §7.1's).
pub fn mock_nf1(transfer: &[u8]) -> Hash32 {
    let mut h = [0u8; 32];
    h.copy_from_slice(&transfer[..32]);
    Hash32(h)
}

impl MockApi {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add_task(&self, task: BundleTask, inputs: Vec<InputBlob>) {
        let mut s = self.state.lock().unwrap();
        s.inputs.insert(task.task_id.clone(), BundleInputs { task_id: task.task_id.clone(), inputs });
        s.ready.push_back(task);
        s.generation += 1;
        self.changed.notify_all();
    }
    pub fn kill(&self, task_id: &str) {
        self.state.lock().unwrap().dead.insert(task_id.to_string());
    }
    pub fn set_status(&self, nf1: Hash32, st: TransferStatus) {
        self.state.lock().unwrap().transfers.insert(nf1, st);
    }
    pub fn set_stage(&self, nf1: Hash32, st: TransferStage) {
        self.state.lock().unwrap().stages.insert(nf1, st);
    }
    pub fn set_candidate(&self, c: CandidateBundle) {
        self.state.lock().unwrap().candidate = Some(c);
    }
    pub fn submits(&self) -> Vec<SubmitWork> {
        self.state.lock().unwrap().submits.clone()
    }
}

impl BundlerApi for MockApi {
    fn submit_transfer(&self, req: SubmitTransfer) -> Result<SubmitTransferReply, ApiError> {
        let (nf1, route) = match &req {
            SubmitTransfer::Leaf { tx } if tx.0.len() >= 32 => (mock_nf1(&tx.0), Route::Leaf),
            SubmitTransfer::Deposit { tx } if tx.0.len() >= 32 => (mock_nf1(&tx.0), Route::Deposit),
            SubmitTransfer::Leaf { tx } | SubmitTransfer::Deposit { tx } => {
                let mut h = [0u8; 32];
                h[..tx.0.len()].copy_from_slice(&tx.0);
                return Ok(SubmitTransferReply { nf1: Hash32(h), route: Route::Leaf, accepted: false, reason: Some(TransferRefusal::Malformed) });
            }
            SubmitTransfer::Bundle { transfer, proof_a, .. } => {
                let nf1 = mock_nf1(&transfer.0);
                if proof_a.0[0] == 0xff {
                    return Ok(SubmitTransferReply { nf1, route: Route::Bundle, accepted: false, reason: Some(TransferRefusal::BadProof) });
                }
                (nf1, Route::Bundle)
            }
        };
        let mut s = self.state.lock().unwrap();
        let dup = s.transfers.contains_key(&nf1);
        s.transfers.entry(nf1).or_insert(TransferStatus::Pending { verifying: false });
        Ok(SubmitTransferReply { nf1, route, accepted: true, reason: dup.then_some(TransferRefusal::Duplicate) })
    }

    fn transfer_status(&self, nf1: &Hash32) -> Result<TransferStatus, ApiError> {
        Ok(self.state.lock().unwrap().transfers.get(nf1).cloned().unwrap_or(TransferStatus::Unknown))
    }
    fn transfer_stage(&self, nf1: &Hash32) -> Option<TransferStage> {
        self.state.lock().unwrap().stages.get(nf1).copied()
    }

    /// The mock's cheap checks: a record of at least 32 bytes is the `nf_1` a transaction starting
    /// with it gets ([`mock_nf1`]); one first byte 0xfe pays too little; a held `nf_1` is a duplicate.
    fn reserve_check(&self, _route: Route, record: &[u8], _len: [u64; 2]) -> Result<Hash32, (Option<Hash32>, TransferRefusal)> {
        if record.len() < 32 {
            return Err((None, TransferRefusal::Malformed));
        }
        let nf1 = mock_nf1(record);
        if record[0] == 0xfe {
            return Err((Some(nf1), TransferRefusal::FeeTooLow));
        }
        if self.state.lock().unwrap().transfers.contains_key(&nf1) {
            return Err((Some(nf1), TransferRefusal::Duplicate));
        }
        Ok(nf1)
    }

    fn bundle_template(&self, req: &TemplateRequest) -> Result<BundleTemplate, ApiError> {
        if !matches!(req.payout.0.len(), 0 | 23 | 25 | 35) {
            return Err(ApiError::new(codes::BAD_PAYOUT, "payout script is not a record template"));
        }
        let mut s = self.state.lock().unwrap();
        let mut tasks = Vec::new();
        let want = req.max_tasks.unwrap_or(1) as usize;
        let mut keep = VecDeque::new();
        while let Some(mut t) = s.ready.pop_front() {
            let kind_ok = req.kinds.as_ref().is_none_or(|k| k.contains(&t.kind));
            let level_ok = req.max_level.is_none_or(|m| t.level <= m);
            if tasks.len() < want && kind_ok && level_ok {
                t.payout.script = req.payout.clone();
                s.leased.insert(t.task_id.clone(), t.clone());
                tasks.push(t);
            } else {
                keep.push_back(t);
            }
        }
        s.ready = keep;
        if !tasks.is_empty() {
            s.generation += 1;
        }
        Ok(BundleTemplate { longpollid: format!("lp-{}", s.generation), ready: s.ready.len() as u32, tasks })
    }

    fn longpoll_id(&self) -> String {
        format!("lp-{}", self.state.lock().unwrap().generation)
    }

    fn wait_tasks(&self, id: &str, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        let mut s = self.state.lock().unwrap();
        loop {
            if format!("lp-{}", s.generation) != id {
                return true;
            }
            let now = Instant::now();
            if now >= end {
                return false;
            }
            s = self.changed.wait_timeout(s, end - now).unwrap().0;
        }
    }

    fn submit_work(&self, req: SubmitWork) -> Result<SubmitWorkReply, ApiError> {
        let mut s = self.state.lock().unwrap();
        let refuse = |r| SubmitWorkReply { task_id: req.task_id.clone(), verdict: Verdict::Refused, reason: Some(r), unlocked: vec![] };
        if s.done.contains(&req.task_id) {
            return Ok(refuse(WorkRefusal::Duplicate));
        }
        if s.dead.contains(&req.task_id) {
            return Ok(refuse(WorkRefusal::Dead));
        }
        let Some(task) = s.leased.get(&req.task_id).cloned() else {
            return Ok(refuse(WorkRefusal::Unknown));
        };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        if now > task.lease.deadline_ms {
            return Ok(refuse(WorkRefusal::Late));
        }
        if req.proof.as_ref().is_some_and(|p| p.0.first() == Some(&0xff)) {
            return Ok(refuse(WorkRefusal::Invalid));
        }
        s.leased.remove(&req.task_id);
        s.done.insert(req.task_id.clone());
        s.submits.push(req.clone());
        Ok(SubmitWorkReply { task_id: req.task_id, verdict: Verdict::Accepted, reason: None, unlocked: vec![] })
    }

    fn bundle_inputs(&self, task_id: &str) -> Result<BundleInputs, ApiError> {
        self.state.lock().unwrap().inputs.get(task_id).cloned().ok_or_else(|| ApiError::new(codes::INVALID_PARAMS, "unknown task"))
    }

    fn candidate_bundle(&self) -> Result<Option<CandidateBundle>, ApiError> {
        Ok(self.state.lock().unwrap().candidate.clone())
    }
}
