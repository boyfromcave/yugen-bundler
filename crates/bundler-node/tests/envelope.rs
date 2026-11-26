//! Spec 0.5.4: the envelope the sidecar writes (`tx::build` with `tx::bundle_expiry` or
//! `tx::leaf_expiry`) is the one the specification's `envelope` vectors accept (`bundle.json`), and
//! a bundle's expiry is fixed by its first anchor table entry at every height at which it can be mined.

use bundler_node::tx;

fn vectors() -> Vec<serde_json::Value> {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../yugen-spec/vectors/bundle.json");
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    v["vectors"].as_array().unwrap().clone()
}

#[test]
fn the_written_envelope_is_the_accepted_one() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v["kind"] == "envelope") {
        let enc = hex::decode(v["encoding"].as_str().unwrap()).unwrap();
        let h = v["height"].as_u64().unwrap() as u32;
        let f = &v["fields"];
        let expiry = if v["tx"] == "bundle" { tx::bundle_expiry(&enc, h) } else { tx::leaf_expiry(&enc, h) };
        let ours = f["vin"] == 0 && f["vout"] == 0 && f["shielded"] == false && f["lock_time"] == 0 && Some(f["expiry_height"].as_u64().unwrap() as u32) == expiry;
        match v["result"].as_str().unwrap() {
            // What the sidecar writes is accepted; an accepted envelope with no transparent part is what it writes.
            "ok" if f["vin"] == 0 && f["vout"] == 0 => assert!(ours, "{}", v["name"]),
            "ok" => {}
            "Anchor" => assert_eq!(expiry, None, "{}", v["name"]),
            _ => assert!(!ours, "{}", v["name"]),
        }
        if v["tx"] == "bundle" && expiry.is_some() {
            // The transaction the sidecar builds carries exactly lock time 0 and this expiry.
            let raw = tx::build(&enc, &[], &[], expiry.unwrap());
            assert_eq!(&raw[10..14], &[0; 4], "lock time");
            assert_eq!(u32::from_le_bytes(raw[14..18].try_into().unwrap()), expiry.unwrap(), "expiry");
        }
        n += 1;
    }
    assert!(n >= 30, "{n} envelope vectors");
}

/// A leaf deposit stays a leaf (its input signatures sign the leaf transaction, not `dep_sighash`),
/// and a leaf without VB with a transparent part is not taken (§7.9 rule 1a). A leaf without VB
/// as the sidecar writes it parses back, with its envelope.
#[test]
fn leaf_parse_takes_only_records_a_bundle_can_hold() {
    let tip = yugen_ref::params::ACTIVATION_HEIGHT + 300;
    let t = bundler_core::testkit::transfer(9, 1, tip, true);
    let enc = t.encode();
    let expiry = tx::leaf_expiry(&enc, tip + 1).unwrap();
    let raw = tx::build(&enc, &[1], &[2], expiry);
    assert_eq!(tx::parse(&raw).unwrap().transfer, t);
    assert_eq!(u32::from_le_bytes(raw[14..18].try_into().unwrap()), expiry);
    // One transparent input (outpoint, empty scriptSig, sequence) on a leaf without VB.
    let mut with_input = raw.clone();
    with_input[8] = 1;
    with_input.splice(9..9, [vec![7u8; 36], vec![0], vec![0xff; 4]].concat());
    assert_eq!(tx::parse(&with_input).unwrap_err(), tx::TxError::Transfer);
    let mut d = t.clone();
    d.value_balance = -5_000;
    let raw = tx::build(&d.encode(), &[1], &[2], expiry);
    assert_eq!(tx::parse(&raw).unwrap_err(), tx::TxError::LeafDeposit);
}

/// Devnet regression: with Yugen activated at 112, a bundle anchored at 128 submitted at tip 140 has
/// expiry 128 + ANCHOR_WINDOW. The reference's `resolve_anchor` fixes activation at the mainnet value
/// and called this anchor expired ("bundle field: first anchor expired" from `submit_bundle`).
#[test]
fn bundle_expiry_honours_the_configured_activation_height() {
    let field = [yugen_ref::params::BUNDLE_VERSION, 0, yugen_ref::transfer::anchor_slot(128)];
    assert_eq!(tx::bundle_expiry(&field, 141), None, "mainnet activation: anchor 128 is below it");
    assert_eq!(tx::bundle_expiry_at(&field, 141, 112), Some(128 + yugen_ref::params::ANCHOR_WINDOW));
    assert_eq!(tx::leaf_expiry_at(&[0, field[2]], 141, 112), Some(128 + yugen_ref::params::ANCHOR_WINDOW));
    // Below the configured activation the anchor is still refused, as the spec rule says.
    assert_eq!(tx::bundle_expiry_at(&field, 141, 129), None);
}
