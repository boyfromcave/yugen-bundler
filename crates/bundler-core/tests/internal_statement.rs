//! The Internal statement against System B's own definition: `yugen-proof-b2` branch `verifier-lib`
//! (`230d9fc`), `src/bvirt.rs` `native::commit_leaves` / `commit_cells` and `src/native.rs`
//! `framed`, restated here byte for byte (the proof crate is not linked into the core). The
//! Internal proof's first four public words are this `E` (`src/node.rs`, `Statement::Internal`:
//! `assert_eq("E[i]", digest[i], e[i])`; internal-0 the leaf form), and `b2proc` hands it to
//! b2verify as the digest to compare.

use bundler_core::statement::{internal_statement, Cells, Half};

// ---- yugen-proof-b2 verifier-lib, restated ----
const INTERNAL: u8 = 0xbf;
const OVER_CELLS: u8 = 1;
const OVER_LEAVES: u8 = 0;
fn framed(id: u8, body: &[u8]) -> [u8; 32] {
    let mut input = vec![0x59, 0x67, 0x00, id];
    input.extend_from_slice(body);
    let mut out = [0u8; 32];
    yugen_ref::hash::shake256(&[&input], &mut out);
    out
}
fn commit_cells(k_i: u16, cells: &[Cells], c: &[u8; 32]) -> [u8; 32] {
    let mut body = vec![OVER_CELLS];
    body.extend_from_slice(&k_i.to_le_bytes());
    for j in 0..2 {
        match cells.get(j).filter(|_| j < k_i as usize) {
            Some(c) => {
                body.push(c.depth);
                body.extend_from_slice(&c.count.to_le_bytes());
                body.extend_from_slice(&c.content);
                body.extend_from_slice(&c.attr);
                body.extend_from_slice(&c.proofs.to_le_bytes());
            }
            None => body.extend_from_slice(&[0u8; 71]),
        }
    }
    body.extend_from_slice(c);
    framed(INTERNAL, &body)
}
fn commit_leaves(n_i: u16, lpis: &[[u8; 32]], c: &[u8; 32]) -> [u8; 32] {
    let mut body = vec![OVER_LEAVES];
    body.extend_from_slice(&n_i.to_le_bytes());
    for j in 0..2 {
        body.extend_from_slice(lpis.get(j).filter(|_| j < n_i as usize).unwrap_or(&[0u8; 32]));
    }
    body.extend_from_slice(c);
    framed(INTERNAL, &body)
}
// ----

fn cells(s: u8) -> Cells {
    Cells { depth: s % 5, auth_mode: 0, count: 3 + s as u16, content: [s; 32], attr: [s ^ 0x5a; 32], proofs: 1000 + s as u32 }
}

#[test]
fn internal_statement_is_system_b_commitment() {
    let cell = [0xc3u8; 32];
    let (l1, l2) = ([0x11u8; 32], [0x22u8; 32]);
    for lp in [vec![l1], vec![l1, l2]] {
        assert_eq!(internal_statement(Half::Leaves(&lp), &cell), commit_leaves(lp.len() as u16, &lp, &cell));
    }
    for cs in [vec![cells(1)], vec![cells(1), cells(2)]] {
        assert_eq!(internal_statement(Half::Children(&cs), &cell), commit_cells(cs.len() as u16, &cs, &cell));
    }
    // The cell, each input and the count are bound.
    let base = internal_statement(Half::Leaves(&[l1, l2]), &cell);
    assert_ne!(base, internal_statement(Half::Leaves(&[l1, l2]), &[0; 32]));
    assert_ne!(base, internal_statement(Half::Leaves(&[l2, l1]), &cell));
    assert_ne!(internal_statement(Half::Leaves(&[l1]), &cell), internal_statement(Half::Leaves(&[l1, [0; 32]]), &cell));
    assert_ne!(internal_statement(Half::Children(&[cells(1)]), &cell), internal_statement(Half::Leaves(&[l1]), &cell));
}
