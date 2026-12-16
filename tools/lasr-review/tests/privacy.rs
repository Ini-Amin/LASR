#![cfg(target_os = "linux")]
use lasr_review::{digest, verify_report};
use serde_json::{json, Value};
use std::fs::{self, Permissions};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "lasr-review-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_lasr-review"))
            .current_dir(&self.0)
            .args(args)
            .output()
            .unwrap()
    }
    fn write(&self, bytes: &[u8]) {
        fs::write(self.0.join("source"), bytes).unwrap();
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn p01_preview_checks_digest_before_escaping_and_truncating() {
    let dir = Scratch::new();
    let input = b"A\n<\x1b\xffZ";
    dir.write(input);
    let hash = digest(input);
    let output = dir.run(&["preview-evidence", "source", &hash, "5"]);
    assert!(output.status.success());
    let v: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(v, json!({"sha256":hash,"byte_length":6,"displayed_bytes":5,
        "truncated":true,"escaped_text":r"A\x0a\x3c\x1b\xff"}));
    for limit in ["0", "16385", "abc"] {
        assert_eq!(dir.run(&["preview-evidence","source",&hash,limit]).status.code(), Some(2));
    }
    let wrong = dir.run(&["preview-evidence","source",&digest(b"other")]);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(wrong.stdout.is_empty());
    dir.write(&vec![b'x'; 5000]);
    let preview = dir.run(&["preview-evidence","source",&digest(&vec![b'x'; 5000])]);
    assert_eq!(serde_json::from_slice::<Value>(&preview.stdout).unwrap()["displayed_bytes"], 4096);
}

// Mirrored cases from benchmarks/report_privacy.py. The float case is a
// separate rejection test because the Rust verifier only covers integer JSON.
#[test]
fn p02_finalize_both_kinds_against_synthetic_privacy_cases() {
    let dir = Scratch::new();
    let s = "fixture-secret-7K9Q";
    let sensitive = vec![
        json!({"password":s}), json!({"nested":{"session_token":s}}),
        json!({"aws_secret_access_key":s}), json!({"signing_key":s}),
        json!({"summary":json!({"password":s}).to_string()}),
        json!({"summary":json!({"access_token":s}).to_string()}),
        json!({"summary":format!("token={s}")}),
        json!({"summary":format!("aws_secret_access_key={s}")}),
        json!({"url":format!("https://operator:{s}@example.invalid/report")}),
        json!({"summary":format!("Authorization: Digest response=\"{s}\"")}),
        json!({"summary":format!("Authorization: Bearer {s}")}),
        json!({"summary":format!("Cookie: session={s}; theme=dark")}),
        json!({"summary":format!("-----BEGIN PRIVATE KEY-----\n{s}\n-----END PRIVATE KEY-----")}),
        json!({"url":format!("https://example.invalid/report?access_token={s}")}),
        json!({"summary":format!("api_key={s}")}),
    ];
    let benign = vec![
        json!({"summary":"Reviewed local report."}),
        json!({"token_count":1234,"cached_input_tokens":500}),
        json!({"evidence_sha256":"a".repeat(64)}),
        json!({"url":"https://example.invalid/report?view=summary"}),
        json!({"summary":"Contact analyst@example.invalid."}),
        json!({"summary":r#"{"status":"complete","count":2}"#}),
        json!({"data":[{"id":1,"name":"sample"}]}), json!({}),
    ];
    for kind in ["report_draft", "completed_task"] {
        for (i, case) in sensitive.iter().chain(benign.iter()).enumerate() {
            let source = serde_json::to_vec(case).unwrap();
            dir.write(&source);
            let file = format!("{kind}-{i}.json");
            let out = dir.run(&["finalize",kind,"source",&file]);
            assert!(out.status.success(), "{kind} case {i}");
            assert!(out.stdout.is_empty() && out.stderr.is_empty());
            assert_eq!(fs::read(dir.0.join("source")).unwrap(), source);
            let path = dir.0.join(&file);
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            let bytes = fs::read(path).unwrap();
            assert_eq!(verify_report(&bytes), Ok(true));
            let v: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(v["source_sha256"], digest(&source));
            assert_eq!(v["artifact_type"], kind);
            if i < sensitive.len() {
                assert!(!v.to_string().contains(s));
                assert_eq!(v["redactions_applied"], 1);
            } else {
                assert_eq!(v["content"], *case);
                assert_eq!(v["redactions_applied"], 0);
            }
        }
    }
}

#[test]
fn p03_refuse_overwrites_symlinks_and_shared_destinations() {
    let dir = Scratch::new();
    dir.write(b"{}");
    let args = ["finalize","report_draft","source","out.json"];
    let dest = dir.0.join("out.json");
    fs::write(&dest, b"keep").unwrap();
    assert_eq!(dir.run(&args).status.code(), Some(2));
    assert_eq!(fs::read(&dest).unwrap(), b"keep");
    fs::remove_file(&dest).unwrap();
    symlink("source", &dest).unwrap();
    assert_eq!(dir.run(&args).status.code(), Some(2));
    assert_eq!(fs::read(dir.0.join("source")).unwrap(), b"{}");
    fs::remove_file(&dest).unwrap();
    symlink(".", dir.0.join("alias")).unwrap();
    assert_eq!(dir.run(&["finalize","report_draft","source","alias/out.json"]).status.code(), Some(2));
    fs::set_permissions(&dir.0, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(dir.run(&args).status.code(), Some(2));
    assert!(!dest.exists());
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
}

#[test]
fn p04_bad_json_never_publishes() {
    let dir = Scratch::new();
    for data in [r#"{"a":1,"a":2}"#, r#"{"pass_rate":0.8,"error_count":2}"#, "PRIVATE-CANARY"] {
        dir.write(data.as_bytes());
        for kind in ["report_draft","completed_task"] {
            let out = dir.run(&["finalize",kind,"source","bad.json"]);
            assert_eq!(out.status.code(), Some(2));
            assert!(!dir.0.join("bad.json").exists());
            assert!(!String::from_utf8_lossy(&out.stderr).contains("PRIVATE-CANARY"));
        }
    }
}
