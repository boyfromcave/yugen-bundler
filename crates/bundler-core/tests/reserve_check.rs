//! The core's cheap checks for a reservation (docs/arrival-path.md §6): no proof bytes needed.

use bundler_core::api::CoreApi;
use bundler_core::testkit;
use bundler_core::*;
use bundler_proto::{self as wire, BundlerApi, Hash32, TransferRefusal};
use yugen_ref::params;

const TIP: u32 = params::ACTIVATION_HEIGHT + 300;

#[test]
fn cheap_checks_from_the_record_alone() {
    let mut b = Bundler::new(Config::one_shot(), MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let leaf = testkit::transfer(1, 3, TIP, true);
    let bundle_only = testkit::transfer(2, 1, TIP, false);
    let sub = testkit::submission(&b, &bundle_only, 80);
    let api = CoreApi::new(b);
    let len = [650_000, 760_000];
    assert_eq!(api.reserve_check(wire::Route::Leaf, &leaf.encode(), len), Ok(Hash32(leaf.nf[0])));
    assert_eq!(api.reserve_check(wire::Route::Deposit, &leaf.encode(), len).map_err(|e| e.1), Err(TransferRefusal::WrongRoute));
    assert_eq!(api.reserve_check(wire::Route::Leaf, &bundle_only.encode(), len).map_err(|e| e.1), Err(TransferRefusal::WrongRoute));
    assert_eq!(api.reserve_check(wire::Route::Leaf, &[1, 2, 3], len).map_err(|e| e.1), Err(TransferRefusal::Malformed));
    assert_eq!(api.reserve_check(wire::Route::Leaf, &leaf.encode(), [params::LEAF_PROOF_MAX_A + 1, 1]).map_err(|e| e.1), Err(TransferRefusal::Malformed));
    // A held transfer: duplicate; nothing was changed by the checks.
    assert_eq!(api.reserve_check(wire::Route::Bundle, &bundle_only.encode(), [80, 80]), Ok(Hash32(bundle_only.nf[0])));
    assert!(api.with(|b, now| b.submit_transfer(now, sub, Source(0))).accepted());
    assert_eq!(api.reserve_check(wire::Route::Bundle, &bundle_only.encode(), [80, 80]).map_err(|e| e.1), Err(TransferRefusal::Duplicate));
    // A leaf's fee must pay for its proofs' weight at the relay rate.
    let mut b = Bundler::new(Config { relay_rate: 1_000_000, ..Config::one_shot() }, MockVerifier);
    testkit::seed_chain(&mut b, TIP);
    let api = CoreApi::new(b);
    let cheap = testkit::transfer(3, 0, TIP, true);
    assert_eq!(api.reserve_check(wire::Route::Leaf, &cheap.encode(), [params::LEAF_PROOF_MAX_A, params::LEAF_PROOF_MAX_B]).map_err(|e| e.1), Err(TransferRefusal::FeeTooLow));
}
