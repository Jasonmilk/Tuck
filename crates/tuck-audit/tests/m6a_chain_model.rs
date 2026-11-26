//! M6-A：响应侧 payload 带 `model` 后，**链可重算自洽**（正样本）+ 篡改可检出（反样本）。
use std::io::Write;

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join("tuck-m6a-chain");
    std::fs::create_dir_all(&d).unwrap();
    let p = d.join(name);
    let _ = std::fs::remove_file(&p);
    p
}

fn append(path: &std::path::Path, payload: serde_json::Value) {
    let mut chain = tuck_audit::AuditChain::open(path).unwrap();
    chain.append(&tuck_audit::SystemClock, payload).unwrap();
}

#[test]
fn chain_with_model_in_payload_verifies() {
    let p = tmp("ok.jsonl");
    append(&p, serde_json::json!({"kind":"response","data":{"verdict":"allow"}}));
    append(&p, serde_json::json!({"kind":"response","data":{"verdict":"allow","model":"coder-3b"}}));
    let rep = tuck_audit::verify_chain(&p).expect("chain must replay");
    assert!(rep.ok, "加 model 后的链仍必须自洽：{rep:?}");
}

#[test]
fn tampering_after_the_model_field_is_detected() {
    let p = tmp("tamper.jsonl");
    append(&p, serde_json::json!({"kind":"response","data":{"verdict":"allow","model":"coder-3b"}}));
    let text = std::fs::read_to_string(&p).unwrap();
    let mut f = std::fs::File::create(&p).unwrap();
    f.write_all(text.replace("coder-3b", "coder-7b").as_bytes()).unwrap();
    let rep = tuck_audit::verify_chain(&p).expect("replay must still run");
    assert!(!rep.ok && rep.first_break.is_some(), "改 model 名字必须被检出：{rep:?}");
}
