use lasr_review::digest;
use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::{Command, Output}, sync::atomic::{AtomicUsize, Ordering}};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let p = std::env::temp_dir().join(format!("lasr-telemetry-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_lasr-review")).current_dir(&self.0).args(args).output().unwrap()
    }
    fn aggregate(&self, data: &[u8], query: Value) -> Output {
        fs::write(self.0.join("evidence"), data).unwrap();
        fs::write(self.0.join("query.json"), query.to_string()).unwrap();
        self.run(&["review-telemetry", "evidence", &digest(data), "query.json"])
    }
}
impl Drop for Scratch { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }
fn value(out: Output) -> Value {
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn large_evidence_verified_without_expanding_preview() {
    let d = Scratch::new();
    let data = vec![b'x'; 5 * 1024 * 1024];
    fs::write(d.0.join("evidence"), &data).unwrap();
    let h = digest(&data);
    assert!(d.run(&["verify-evidence", "evidence", &h]).status.success());
    let v = value(d.run(&["preview-evidence", "evidence", &h, "16"]));
    assert_eq!(v["byte_length"], data.len());
    assert_eq!(v["displayed_bytes"], 16);
    assert_eq!(v["truncated"], true);
    let fail = d.run(&["preview-evidence", "evidence", &"0".repeat(64), "16"]);
    assert_eq!(fail.status.code(), Some(1));
    assert!(fail.stdout.is_empty());
    assert_eq!(d.run(&["preview-evidence", "evidence", &h, "16385"]).status.code(), Some(2));
    fs::File::create(d.0.join("too-big")).unwrap().set_len(64 * 1024 * 1024 + 1).unwrap();
    assert_eq!(d.run(&["verify-evidence", "too-big", &h]).status.code(), Some(2));
}

#[test]
fn flow_count_numeric_statistics_and_nonfinite_values() {
    let d = Scratch::new();
    let data = b"Label,Dst Port,Tot Fwd Pkts,TotLen Fwd Pkts\nBenign,53,1,10\nAlert,80,2,20\nAlert,80,4,40\nAlert,443,6,60\nAlert,443,NaN,Infinity\n";
    let query = json!({
        "format":"flow_csv","filters":[{"field":"Label","op":"ne","value":"Benign"}],
        "metrics":[
            {"name":"ports","op":"distinct","field":"Dst Port"},
            {"name":"avg","op":"mean","field":"Tot Fwd Pkts"},
            {"name":"sum","op":"sum","field":"Tot Fwd Pkts"},
            {"name":"p95","op":"p95","field":"Tot Fwd Pkts"},
            {"name":"r","op":"correlation","field":"Tot Fwd Pkts","other":"TotLen Fwd Pkts"}
        ]});
    let v = value(d.aggregate(data, query));
    assert_eq!(v["field_count"],4);
    assert_eq!(v["rows_total"],5);
    assert_eq!(v["rows_matched"],4);
    let m = &v["groups"][0]["metrics"];
    assert_eq!(m["ports"]["value"],2);
    assert_eq!(m["avg"]["valid_count"],3);
    assert_eq!(m["avg"]["value"],4.0);
    assert_eq!(m["sum"]["value"],12.0);
    assert!((m["p95"]["value"].as_f64().unwrap() - 5.8).abs() < 1e-9);
    assert!((m["r"]["value"].as_f64().unwrap() - 1.0).abs() < 1e-9);
    let g = value(d.aggregate(data, json!({"format":"flow_csv","group_by":["Dst Port"],"filters":[{"field":"Tot Fwd Pkts","op":"ge","value":2}]})));
    assert_eq!(g["rows_matched"],3);
    assert_eq!(g["groups"][0]["key"],json!(["80"]));
    assert_eq!(g["groups"][0]["count"],2);
}

#[test]
fn mailbox_aggregates_do_not_publish_raw_content() {
    let d = Scratch::new();
    let rows = [
       json!({"from_domain":"example.invalid","reply_to":"private@example.invalid","x_mailer":"Mailer A","body":"urgent PRIVATE-CANARY", "subject":"private"}),
       json!({"from_domain":"example.invalid","reply_to":"other@example.invalid","x_mailer":"Mailer A","body":"urgently", "subject":"private"}),
       json!({"from_domain":"other.invalid","reply_to":"private@example.invalid","x_mailer":"Mailer B","body":"Urgent note","subject":"private"}),
    ];
    let data = rows.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
    let v = value(d.aggregate(data.as_bytes(),json!({"format":"mail_jsonl","group_by":["from_domain"],
        "filters":[{"field":"body","op":"word_ci","value":"urgent"}],
        "metrics":[{"name":"different","op":"sum","field":"reply_domain_diff"},{"name":"unique","op":"distinct","field":"reply_to"}]})));
    assert_eq!(v["rows_total"],3);
    assert_eq!(v["rows_matched"],2);
    let s = v.to_string();
    for secret in ["private@example.invalid", "PRIVATE-CANARY", "Urgent note", "urgently"] {
        assert!(!s.contains(secret));
    }
    let g = value(d.aggregate(data.as_bytes(),json!({"format":"mail_jsonl","filters":[{"field":"body","op":"contains_ci","value":"urgent"}]})));
    assert_eq!(g["rows_matched"],3);
    for bad in [
       json!({"format":"mail_jsonl","group_by":["body"]}),
       json!({"format":"mail_jsonl","group_by":["reply_to"]}),
       json!({"format":"mail_jsonl","metrics":[{"name":"x","op":"min","field":"body"}]}),
       json!({"format":"mail_jsonl","execute":"PRIVATE-CANARY"}),
    ] {
        let o = d.aggregate(data.as_bytes(),bad);
        assert_eq!(o.status.code(),Some(2));
        assert!(o.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&o.stderr).contains("PRIVATE-CANARY"));
    }
}

#[test]
fn aggregate_wrong_digest_and_invalid_input_are_fail_closed() {
    let d = Scratch::new();
    let raw = b"Label,Dst Port\nAlert,80\n";
    fs::write(d.0.join("evidence"), raw).unwrap();
    fs::write(d.0.join("query.json"), br#"{"format":"flow_csv"}"#).unwrap();
    let o = d.run(&["review-telemetry","evidence",&"0".repeat(64),"query.json"]);
    assert_eq!(o.status.code(),Some(1));
    assert!(o.stdout.is_empty());
    for data in [
        b"Label,Label\nAlert,Alert\n".as_slice(),
        b"Label,Dst Port\nAlert\n".as_slice(),
    ] {
        let o=d.aggregate(data,json!({"format":"flow_csv"}));
        assert_eq!(o.status.code(),Some(2));
        assert!(o.stdout.is_empty());
    }
    let o=d.aggregate(raw,json!({"format":"flow_csv","filters":[{"field":"Dst Port","op":"ne","value":"not numeric"}]}));
    assert_eq!(o.status.code(),Some(2));
}

#[cfg(unix)]
#[test]
fn evidence_final_symlink_rejected() {
    let d=Scratch::new();
    fs::write(d.0.join("evidence"),b"x").unwrap();
    std::os::unix::fs::symlink(d.0.join("evidence"),d.0.join("link")).unwrap();
    assert_eq!(d.run(&["verify-evidence","link",&digest(b"x")]).status.code(),Some(2));
}

#[test]
fn real_size_regression_uses_complete_mailbox_not_preview() {
    let d = Scratch::new();
    let row = json!({
        "from_domain":"example.invalid",
        "reply_to":"analyst@example.invalid",
        "x_mailer":"Test Mail",
        "body":"x".repeat(4096)
    }).to_string() + "\n";
    let data = row.repeat(1100);
    assert!(data.len() > 4 * 1024 * 1024);
    let v = value(d.aggregate(data.as_bytes(), json!({
        "format":"mail_jsonl",
        "metrics":[{"name":"body_mean","op":"mean","field":"body_length"}]
    })));
    assert_eq!(v["rows_total"],1100);
    assert_eq!(v["groups"][0]["metrics"]["body_mean"]["value"],4096.0);
    assert_eq!(v["byte_length"],data.len());
}

#[test]
fn telemetry_cli_is_discoverable() {
    let d=Scratch::new();
    let h=d.run(&["--help"]);
    assert!(h.status.success());
    let s=String::from_utf8(h.stdout).unwrap();
    assert!(s.contains("review-telemetry"));
    assert!(s.contains("mail_jsonl"));
}
