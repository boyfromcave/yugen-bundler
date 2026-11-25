//! The activation height is configuration (regtest activates Yugen low), not the reference's fixed
//! `params::ACTIVATION_HEIGHT`; at the reference value the bundler's anchor rule is the reference's.

use bundler_core::chain::{anchor_valid_at, resolve_anchor_at};
use bundler_core::{BlockInfo, Bundler, Config, MockVerifier};
use yugen_ref::{params, transfer};

#[test]
fn reference_value_matches_the_reference() {
    let a = params::ACTIVATION_HEIGHT;
    for h in (0..a + 400).step_by(7) {
        for slot in 0..=255u8 {
            assert_eq!(resolve_anchor_at(slot, h, a), transfer::resolve_anchor(slot, h), "h={h} slot={slot}");
        }
        for ha in (h.saturating_sub(120)..h + 2).filter(|x| x % 16 == 0) {
            assert_eq!(anchor_valid_at(ha, h, a), transfer::anchor_valid(ha, h));
        }
    }
}

fn block(height: u32) -> BlockInfo {
    BlockInfo { height, hash: [height as u8; 32], anchor_root: [1; 48], reg_root: [2; 48], auth_mode: 0, applied: vec![], spent_other: vec![], bundles: vec![] }
}

#[test]
fn a_low_activation_height_resolves_anchors_below_the_reference_value() {
    let act = 256;
    let mut low = Bundler::new(Config { activation_height: act, ..Config::default() }, MockVerifier);
    let mut dflt = Bundler::new(Config::default(), MockVerifier);
    for h in act..act + 40 {
        low.chain.record(&block(h));
        dflt.chain.record(&block(h));
    }
    let ha = 288; // on the grid, in the window of the next block (296)
    let slot = transfer::anchor_slot(ha);
    assert_eq!(low.chain.resolve(slot).map(|i| i.height), Some(ha));
    assert!(dflt.chain.resolve(slot).is_none(), "the reference value refuses an anchor below 4096");
    // Nothing below the configured height.
    assert!(!anchor_valid_at(240, 250, act) && anchor_valid_at(256, 260, act));
}
