//! The wire contract's `BundlerApi` served by the real core: a pull miner takes a 16-transfer tree
//! from submission to the candidate bundle through the trait alone.

use bundler_core::api::CoreApi;
use bundler_core::statement;
use bundler_core::testkit;
use bundler_core::*;
use bundler_proto::{self as wire, BundlerApi, Bytes, Hash32};
use std::time::Duration;
use yugen_ref::params;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

fn task_kind(t: &wire::BundleTask) -> TaskKind {
    match (t.kind, t.statement.half) {
        (wire::TaskKind::AJob, _) => TaskKind::A,
        (wire::TaskKind::BInternal, h) => TaskKind::BInternal(h.unwrap()),
        (wire::TaskKind::BTop, _) => TaskKind::BTop,
    }
}

#[test]
fn a_pull_miner_proves_a_tree_through_the_trait() {
    let mut b = Bundler::new(Config::one_shot(), MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let ts: Vec<_> = (0..16).map(|s| testkit::transfer(s, 1, TIP, false)).collect();
    let subs: Vec<_> = ts.iter().map(|t| testkit::submission(&b, t, 80)).collect();
    let api = CoreApi::new(b);
    // Wallet side.
    for (t, s) in ts.iter().zip(&subs) {
        let req = wire::SubmitTransfer::Bundle { transfer: Bytes(s.transfer.clone()), proof_a: Bytes(s.proofs.a.clone()), proof_b: Bytes(s.proofs.b.clone()) };
        let r = api.submit_transfer(req.clone()).unwrap();
        assert!(r.accepted && r.reason.is_none() && r.nf1 == Hash32(t.nf[0]));
        assert_eq!(api.submit_transfer(req).unwrap().reason, Some(wire::TransferRefusal::Duplicate));
        assert_eq!(api.transfer_status(&r.nf1).unwrap(), wire::TransferStatus::Pending { verifying: false });
    }
    let mut bad = subs[0].proofs.a.clone();
    bad[3] ^= 1;
    let u = testkit::transfer(99, 0, TIP, false);
    let r = api.submit_transfer(wire::SubmitTransfer::Bundle { transfer: Bytes(u.encode()), proof_a: Bytes(bad), proof_b: Bytes(subs[0].proofs.b.clone()) }).unwrap();
    assert_eq!((r.accepted, r.reason), (false, Some(wire::TransferRefusal::BadProof)));
    assert_eq!(api.submit_transfer(wire::SubmitTransfer::Bundle { transfer: Bytes(vec![1, 2, 3]), proof_a: Bytes(vec![]), proof_b: Bytes(vec![]) }).unwrap().reason, Some(wire::TransferRefusal::Malformed));
    let leaf = testkit::transfer(98, 0, TIP, true);
    assert_eq!(api.submit_transfer(wire::SubmitTransfer::Bundle { transfer: Bytes(leaf.encode()), proof_a: Bytes(vec![]), proof_b: Bytes(vec![]) }).unwrap().reason, Some(wire::TransferRefusal::WrongRoute));
    // Miner side: a payout that is no record template is an error; a good one leases tasks.
    assert_eq!(api.bundle_template(&wire::TemplateRequest { payout: Bytes(vec![1, 2]), ..Default::default() }).unwrap_err().code, wire::codes::BAD_PAYOUT);
    assert!(api.wait_tasks("no-such-id", Duration::from_millis(1)));
    // It declares its slots (no limit): a refused task is leased to it again in the next reply
    // whatever else it holds.
    let req = wire::TemplateRequest { payout: Bytes(testkit::script(7)), max_tasks: Some(4), slots: Some(u8::MAX), ..Default::default() };
    let mut done = 0;
    let mut seen_merge = false;
    loop {
        let t = api.bundle_template(&req).unwrap();
        if t.tasks.is_empty() {
            assert_eq!(t.ready, 0);
            break;
        }
        assert!(t.tasks.len() <= 4);
        for task in &t.tasks {
            // An A or Top statement is the node's digest, recomputable from the six cells, its `attr`
            // from the four record cells; an Internal statement binds this proof's own cell.
            let c = &task.statement.cells;
            let cells = statement::Cells { depth: c.depth, auth_mode: c.auth_mode, count: c.count, content: c.content.0, attr: c.attr.0, proofs: c.proofs };
            assert_eq!(task.node, task.statement.digest);
            assert_eq!(task.payout.script.0, testkit::script(7));
            assert_eq!(task.payout.rec.0, statement::rec_cell(&testkit::script(7)));
            match task.payout.records {
                Some(r) => {
                    assert_eq!(statement::cells_digest(&cells), task.statement.digest.0);
                    let attr = yugen_ref::hash::h(yugen_ref::hash::Dom::NodeRecs, &[&r[0].0, &r[1].0, &r[2].0, &r[3].0]);
                    assert_eq!(attr, c.attr.0);
                    let slot = if task.kind == wire::TaskKind::AJob { 0 } else { 3 };
                    assert_eq!(r[slot], task.payout.rec);
                    // An early A (C-22, a pull miner's own pair) goes out before its Top: no partner yet.
                    assert!(task.payout.partner.is_some() || task.kind == wire::TaskKind::AJob);
                    assert_eq!(task.payout.slot, if slot == 0 { wire::Slot::A } else { wire::Slot::T });
                }
                None => {
                    assert_eq!(task.kind, wire::TaskKind::BInternal);
                    assert_eq!(c.attr.0, [0; 32]);
                    let mut id = task.task_id.split('.');
                    let (tid, mid) = (TaskId(id.next().unwrap().parse().unwrap()), MinerId(id.next().unwrap().parse().unwrap()));
                    let want = api.with(|b, _| b.internal_statement(b.tasks[&tid].node, task.statement.half.unwrap(), &b.miners[&mid].info.payout));
                    assert_eq!(task.statement.digest.0, want);
                }
            }
            assert!(task.work > 0 && task.payout.est_pay > 0);
            assert_eq!(task.statement.children.len(), c.count as usize);
            // OD-20 (contract revision 4): every leaf child carries its 345-byte public input,
            // which hashes to its `lpi`.
            for ch in &task.statement.children {
                if let wire::Child::Leaf { lpi, public } = ch {
                    let p = public.as_ref().expect("a leaf child carries `public`");
                    assert_eq!(p.0.len(), 345);
                    assert_eq!(yugen_ref::hash::h(yugen_ref::hash::Dom::LeafPi, &[&p.0]), lpi.0);
                }
            }
            seen_merge |= task.level > 0;
            // Inputs are served, with the hashes the task named.
            let blobs = api.bundle_inputs(&task.task_id).unwrap();
            assert_eq!(blobs.inputs.len(), task.inputs.len());
            assert!(!blobs.inputs.is_empty());
            for (r, b) in task.inputs.iter().zip(&blobs.inputs) {
                assert_eq!((&r.name, &r.sha256, r.bytes), (&b.name, &b.sha256, b.data.0.len() as u64));
            }
            // One proof a submit. The mock proof is for the statement the core holds the task to.
            let kind = task_kind(task);
            let wrong = wire::SubmitWork { task_id: task.task_id.clone(), proof: Some(Bytes(vec![7; 50])), proof_url: None, proof_sha256: None, latency: None };
            match api.submit_work(wrong).unwrap().reason {
                Some(wire::WorkRefusal::Invalid) => {}
                // Proved already, as the partner of a pair taken in an earlier reply.
                Some(wire::WorkRefusal::Duplicate) => continue,
                x => panic!("{x:?}"),
            }
            let again = api.bundle_template(&wire::TemplateRequest { max_tasks: Some(64), ..req.clone() }).unwrap();
            // The same task, a new copy: its id names the new lease (`task.miner.copy`).
            let task_of = |id: &str| id.split('.').next().unwrap().to_string();
            let same = again.tasks.iter().find(|x| task_of(&x.task_id) == task_of(&task.task_id)).expect("a refused task goes out again");
            assert_ne!(same.task_id, task.task_id, "a new copy has an id of its own");
            let ok = wire::SubmitWork { task_id: same.task_id.clone(), proof: Some(Bytes(MockVerifier::task_proof(kind, &same.statement.digest.0, 70))), proof_url: None, proof_sha256: None, latency: None };
            let r = api.submit_work(ok.clone()).unwrap();
            assert_eq!(r.verdict, wire::Verdict::Accepted, "{:?}", r.reason);
            assert_eq!(api.submit_work(ok).unwrap().reason, Some(wire::WorkRefusal::Duplicate));
            done += 1;
            // Whatever else was leased in `again` is proved too, so the loop ends.
            for other in again.tasks.iter().filter(|x| x.task_id != same.task_id) {
                let k = task_kind(other);
                let w = wire::SubmitWork { task_id: other.task_id.clone(), proof: Some(Bytes(MockVerifier::task_proof(k, &other.statement.digest.0, 70))), proof_url: None, proof_sha256: None, latency: None };
                if api.submit_work(w).unwrap().verdict == wire::Verdict::Accepted {
                    done += 1;
                }
            }
        }
    }
    assert!(seen_merge);
    // Four sub-bundles and one merge, four proofs each (A, I1, I2, T); an invalid proof of an A or
    // Top task voids its pair (L2), so the partner's proof, if verified, is proved again.
    let (voided, unpaid) = api.with(|b, _| (b.stats.void_proofs, b.stats.tasks_done_unpaid_on_chain));
    assert_eq!(done, 4 * 5 + voided);
    assert_eq!(unpaid, 0);
    // Template side.
    let c = api.candidate_bundle().unwrap().expect("a proven root");
    assert_eq!((c.transfers, c.fees), (16, 16 * (params::BASE_FEE << 1)));
    assert!(c.w5.bundle_weight + c.w5.run_bytes <= c.w5.limit);
    assert_eq!(c.record_run.len(), 1, "one script proved everything");
    assert!(yugen_ref::bundle::Bundle::decode(&c.tx.0).is_ok());
    assert_eq!(api.transfer_status(&Hash32(ts[0].nf[0])).unwrap(), wire::TransferStatus::InBundleCandidate);
    assert_eq!(api.bundle_inputs("12345.1").unwrap_err().code, wire::codes::INVALID_PARAMS);
}
