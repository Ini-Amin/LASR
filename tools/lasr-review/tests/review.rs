//! Black-box contracts for the local reviewer, using only invented records.
use lasr_review::summarize;
use serde_json::{json, Value};
use std::process::{Command, Output};

const SAMPLE: &[u8] = include_bytes!("../examples/graded.json");

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lasr-review"))
        .args(args)
        .output()
        .unwrap()
}

fn sample() -> Value {
    serde_json::from_slice(SAMPLE).unwrap()
}

#[test]
fn m01_counts_graded_labels_separately_from_completion() {
    let report = serde_json::to_value(summarize(SAMPLE).unwrap()).unwrap();
    let m = &report["metrics"];
    assert_eq!(report["missing"], 1);
    assert_eq!(report["errors"], 1);
    assert_eq!(report["pass_rate_all"], 2.0 / 6.0);
    assert_eq!(m["completion_rate"], 4.0 / 6.0);
    assert_eq!(m["labels"], json!({
        "tp":1, "fp":1, "fn":1, "tn":1,
        "precision":0.5, "recall":0.5, "f1":0.5, "false_positive_rate":0.5
    }));
}

#[test]
fn m02_micro_context_and_measured_denominators() {
    let s = serde_json::to_value(summarize(SAMPLE).unwrap()).unwrap();
    let m = &s["metrics"];
    assert_eq!(m["context_cases"], 2);
    assert_eq!(m["retrieval_recall"], 0.6);
    assert_eq!(m["context_relevance"], 0.75);
    assert_eq!(m["cost_cases"], 3);
    assert_eq!(m["total_microusd"], 1500);
    assert_eq!(m["mean_microusd_per_measured_task"], 500.0);
    assert_eq!(m["mean_tokens_per_measured_task"], 90.0);
    assert_eq!(s["token_reported_cases"], 2);
    assert_eq!(s["input_tokens_reported"], 200);
}

#[test]
fn m03_undefined_is_null_and_measured_zero_is_zero() {
    let s = summarize(br#"{"family":"GHSA","planned_case_ids":["a"],"results":[]}"#).unwrap();
    let v = serde_json::to_value(s).unwrap();
    let m = &v["metrics"];
    assert_eq!(m["completion_rate"], 0.0);
    assert_eq!(m["cost_cases"], 0);
    assert_eq!(m["labels"]["tp"], 0);
    assert_eq!(m["total_microusd"], Value::Null);
    assert!(m["labels"]["precision"].is_null());
    assert!(m["retrieval_recall"].is_null());
    assert!(m["mean_microusd_per_measured_task"].is_null());
    assert!(m["mean_tokens_per_measured_task"].is_null());
    let mut v = sample();
    v["results"] = json!([{"case_id":"b","outcome":"failed","cost_microusd":0,
        "label":{"expected":true,"predicted":false}}]);
    let s = serde_json::to_value(summarize(v.to_string().as_bytes()).unwrap()).unwrap();
    assert_eq!(s["metrics"]["mean_microusd_per_measured_task"], 0.0);
    assert_eq!(s["metrics"]["labels"]["recall"], 0.0);
    assert_eq!(s["metrics"]["labels"]["f1"], 0.0);
    assert!(s["metrics"]["labels"]["precision"].is_null());
}

#[test]
fn m04_reject_impossible_counts_partial_labels_and_overflow() {
    for (key, bad) in [
        ("label", json!({"expected":true})),
        ("label", json!({"expected":true,"predicted":true,"extra":0})),
        ("context", json!({"relevant":0,"selected":2,"hits":1})),
        ("context", json!({"relevant":3,"selected":0,"hits":1})),
        ("context", json!({"relevant":u64::MAX,"selected":1,"hits":1})),
        ("cost_microusd", json!(-1)),
        ("cost_microusd", json!(0.5)),
        ("cost_microusd", json!(u64::MAX)),
    ] {
        let mut v = sample();
        v["results"][0][key] = bad;
        assert!(summarize(v.to_string().as_bytes()).is_err());
    }
}

#[test]
fn b01_unknown_commands_do_not_dispatch_or_echo_arguments() {
    for cmd in ["run", "connect", "execute", "evaluate", "ttda"] {
        let output = cli(&[cmd, "PRIVATE-CANARY"]);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("PRIVATE-CANARY"));
    }
}

#[test]
fn b02_only_pregraded_records_are_accepted() {
    for extra in ["command", "endpoint", "prompt", "raw_evidence"] {
        let mut v = sample();
        v["results"][0][extra] = json!("PRIVATE-CANARY");
        let e = summarize(v.to_string().as_bytes()).unwrap_err();
        assert!(!e.contains("PRIVATE-CANARY"));
    }
    assert!(summarize(br#"{"family":"Defense","planned_case_ids":["a"],"results":[{"case_id":"a","outcome":"pending"}]}"#).is_err());
}

#[test]
fn b03_no_ids_in_json_or_offline_html() {
    let output = cli(&["summarize-defense", "examples/graded.json"]);
    assert!(output.status.success());
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(!json.contains("private-note"));
    let expected = serde_json::to_value(summarize(SAMPLE).unwrap()).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&json).unwrap(), expected);
    let page = cli(&["dashboard-defense", "examples/graded.json"]);
    assert!(page.status.success());
    let html = String::from_utf8(page.stdout).unwrap();
    for item in ["default-src 'none'", "66.67%", "50.00%", "60.00%", "75.00%", "500.00"] {
        assert!(html.contains(item), "missing {item}");
    }
    for item in ["private-note", "<script", "http:", "https:", "<form", "src="] {
        assert!(!html.contains(item));
    }
}
