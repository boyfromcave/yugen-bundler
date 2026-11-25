//! Acceptance: the node digests, record cells, `attr` and `bstmt` of the specification's vectors
//! (`bundle.json`, 0.5.1) come out of the bundler's statement module, and the payee table encodes
//! as the vectors do.

use bundler_core::statement::{self, AnchorInfo, Bound, Records};
use yugen_ref::bundle::Node;
use yugen_ref::transfer;

fn vectors() -> Vec<serde_json::Value> {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../yugen-spec/vectors/bundle.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    assert_eq!(v["spec_version"], "0.5.1", "the statement module is written against 0.5.1");
    v["vectors"].as_array().unwrap().clone()
}

fn b32(v: &serde_json::Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

/// Rebuilds a tree bottom-up through `bind_sub` and `bind_merge`, as the bundler does, and
/// collects every node's digest in preorder.
fn rebuild(n: &Node, lpis: &[[u8; 32]], mode: u8, out: &mut Vec<[u8; 32]>) -> Bound {
    let payouts = Records::of(n);
    match n {
        Node::Sub { count, .. } => {
            let b = statement::bind_sub(&lpis[..*count as usize], &payouts, mode);
            out.push(b.digest);
            b
        }
        Node::Merge { kids, .. } => {
            let at = out.len();
            out.push([0; 32]);
            let (mut used, mut built) = (0, Vec::new());
            for k in kids {
                built.push(rebuild(k, &lpis[used..], mode, out).tree);
                used += k.transfers();
            }
            let b = if kids.len() >= 2 {
                statement::bind_merge(built, &lpis[..used], &payouts, mode)
            } else {
                // A merge of one child carries no record; the bundler never builds one.
                let tree = Node::Merge { kids: built, recs: vec![] };
                let digest = statement::bstmt(&tree, &lpis[..used], mode);
                Bound { tree, digest }
            };
            out[at] = b.digest;
            b
        }
    }
}

#[test]
fn bundle_vectors_digests_and_bstmt() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v["kind"] == "bundle") {
        let b = statement::decode_bundle(&hex::decode(v["encoding"].as_str().unwrap()).unwrap()).unwrap();
        let (h, mode) = (v["height"].as_u64().unwrap() as u32, v["auth_mode"].as_u64().unwrap() as u8);
        let (branch, network) = (v["branch_id"].as_u64().unwrap() as u32, v["network"].as_u64().unwrap() as u8);
        let lpis: Vec<[u8; 32]> = b
            .records
            .iter()
            .map(|r| {
                let a = b.anchors.iter().find(|a| a.slot == r.transfer.anchor_slot).unwrap();
                let info = AnchorInfo { height: transfer::resolve_anchor(a.slot, h).unwrap(), anchor_root: a.anchor_root, reg_root: a.reg_root, block_hash: a.block_hash };
                statement::leaf_public(&r.transfer, r.vout.as_deref().unwrap_or(&[]), &info, branch, network, mode).1
            })
            .collect();
        let mut got = Vec::new();
        let root = rebuild(&b.tree, &lpis, mode, &mut got);
        assert_eq!(root.tree, b.tree, "{}", v["name"]);
        let want: Vec<[u8; 32]> = v["nodes_preorder"].as_array().unwrap().iter().map(|x| b32(&x["digest"])).collect();
        assert_eq!(got, want, "node digests of {}", v["name"]);
        assert_eq!(statement::digests_preorder(&b.tree, &lpis, mode), want);
        // Record cells and `attr` of every node, in preorder.
        let mut nodes = Vec::new();
        preorder(&b.tree, &mut nodes);
        for (n, w) in nodes.iter().zip(v["nodes_preorder"].as_array().unwrap()) {
            let cells: Vec<[u8; 32]> = w["cells"].as_array().unwrap().iter().map(b32).collect();
            assert_eq!(statement::record_cells(n).to_vec(), cells, "cells of {}", v["name"]);
            assert_eq!(yugen_ref::bundle::node_attr(n), b32(&w["attr"]), "attr of {}", v["name"]);
        }
        // The six cells the wire contract carries hash to the same digest (sub-bundles here; merges
        // are covered through the bundler in tests/api.rs).
        if let Node::Sub { .. } = &b.tree {
            assert_eq!(statement::cells_digest(&statement::node_cells(&b.tree, &lpis, mode)), want[0]);
        }
        // The payee table (SPEC-213): first-use order, and the tree field as encoded.
        let payees: Vec<Vec<u8>> = v["payees"].as_array().unwrap().iter().map(|x| hex::decode(x.as_str().unwrap()).unwrap()).collect();
        assert_eq!(b.tree.payees(), payees, "payees of {}", v["name"]);
        assert_eq!(hex::encode(b.encode()), v["encoding"].as_str().unwrap(), "encoding of {}", v["name"]);
        assert_eq!(root.digest, b32(&v["bstmt"]), "bstmt of {}", v["name"]);
        n += 1;
    }
    assert_eq!(n, 17);
}

fn preorder<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
    out.push(n);
    if let Node::Merge { kids, .. } = n {
        kids.iter().for_each(|k| preorder(k, out));
    }
}

fn tree_of(v: &serde_json::Value) -> Node {
    let recs = |x: &serde_json::Value| x.get("records").and_then(|r| r.as_array()).map_or(vec![], |r| r.iter().map(|s| hex::decode(s.as_str().unwrap()).unwrap()).collect());
    if let Some(s) = v.get("sub") {
        Node::Sub { count: s["count"].as_u64().unwrap() as u8, recs: recs(s) }
    } else {
        Node::Merge { kids: v["merge"].as_array().unwrap().iter().map(tree_of).collect(), recs: recs(v) }
    }
}

fn shapes_buildable(n: &Node) -> bool {
    match n {
        Node::Sub { count, recs } => (1..=4).contains(count) && recs.len() == yugen_ref::bundle::record_slots(*count as usize),
        Node::Merge { kids, recs } => kids.iter().all(shapes_buildable) && (kids.len() >= 2 && recs.len() == yugen_ref::bundle::record_slots(kids.len()) || kids.len() == 1 && recs.is_empty()),
    }
}

#[test]
fn statement_differs_vectors() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v["kind"] == "statement-differs") {
        let Some(t) = v.get("tree") else { continue };
        let tree = tree_of(t);
        let lpis: Vec<[u8; 32]> = v["lpis"].as_array().unwrap().iter().map(b32).collect();
        let mode = v["auth_mode"].as_u64().unwrap() as u8;
        if !shapes_buildable(&tree) {
            // A count outside 1 to 4, or a record list of another length, cannot be encoded; the
            // bundler never builds one, so these go to the reference directly.
            assert_eq!(statement::bstmt(&tree, &lpis, mode), b32(&v["bstmt"]));
        } else {
            let mut got = Vec::new();
            assert_eq!(rebuild(&tree, &lpis, mode, &mut got).digest, b32(&v["bstmt"]), "{}", v["name"]);
        }
        n += 1;
    }
    assert!(n >= 5, "{n} statement-differs vectors carry a tree");
}

#[test]
fn internal_halves_follow_the_slot_table() {
    // Spec §15.2 slot table: 1 or 2 inputs make one internal proof, 3 or 4 make two.
    assert_eq!(statement::half_range(1, 0), Some(0..1));
    assert_eq!(statement::half_range(1, 1), None);
    assert_eq!(statement::half_range(2, 0), Some(0..2));
    assert_eq!(statement::half_range(2, 1), None);
    assert_eq!(statement::half_range(3, 1), Some(2..3));
    assert_eq!(statement::half_range(4, 1), Some(2..4));
}
