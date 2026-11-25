//! Conformance vectors of the RPC parameter forms (docs/task-protocol.md §2): positional and named
//! `getbundletemplate` arguments as the server reads them, generated into `vectors/rpc-params.json`
//! and checked against it. Regenerate only for a deliberate change:
//! `VECTORS_WRITE=1 cargo test -p bundler-rpc --test conformance`.

use bundler_rpc::template_request;
use serde_json::{json, Value};

const P2PKH: &str = "76a914111111111111111111111111111111111111111188ac";

fn cases() -> Vec<Value> {
    vec![
        json!([P2PKH]),
        json!([P2PKH, null, null]),
        json!([P2PKH, ["a_job", "b_top"], 2]),
        json!([P2PKH, ["b_internal"], null, {"longpollid": "lp-3", "max_tasks": 4, "system_a": false, "slots": 2, "slots_b": 1}]),
        json!([P2PKH, ["sub"], 2]),
        json!([P2PKH, null, 9]),
        json!(["zz"]),
        json!([]),
        json!({"payout": P2PKH, "kinds": ["a_job"], "max_level": 1}),
        json!({"payout": P2PKH, "system_b": true, "slots_a": 3}),
        json!({"kinds": ["a_job"]}),
    ]
}

fn run() -> Value {
    Value::Array(
        cases()
            .into_iter()
            .map(|p| match template_request(p.clone()) {
                Ok(r) => json!({"params": p, "request": serde_json::to_value(&r).unwrap()}),
                Err(e) => json!({"params": p, "error": e.code}),
            })
            .collect(),
    )
}

#[test]
fn rpc_param_vectors() {
    let path = format!("{}/../../vectors/rpc-params.json", env!("CARGO_MANIFEST_DIR"));
    let got = run();
    if std::env::var_os("VECTORS_WRITE").is_some() {
        std::fs::write(&path, serde_json::to_string_pretty(&got).unwrap() + "\n").unwrap();
        return;
    }
    let want: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(got, want);
}
