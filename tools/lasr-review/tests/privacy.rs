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

#[test]
fn v01_render_only_verified_content_as_inert_html() {
    let dir = Scratch::new();
    dir.write(br#"{"title":"</pre><script>example()</script>&ok"}"#);
    let out = dir.run(&["finalize","report_draft","source","report.json"]);
    assert!(out.status.success());
    let args = ["render-report","report.json","review.html"];
    assert!(dir.run(&args).status.success());
    let path = dir.0.join("review.html");
    let html = fs::read_to_string(&path).unwrap();
    assert!(html.contains("&lt;/pre&gt;&lt;script&gt;example()&lt;/script&gt;&amp;ok"));
    assert!(html.contains("default-src 'none'"));
    assert!(!html.contains("<script"));
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(dir.run(&args).status.code(), Some(2));
    fs::remove_file(&path).unwrap();
    let input = dir.0.join("report.json");
    let mut report: Value = serde_json::from_slice(&fs::read(&input).unwrap()).unwrap();
    report["content"] = json!("modified");
    fs::write(&input, report.to_string()).unwrap();
    let wrong = dir.run(&args);
    assert_eq!(wrong.status.code(), Some(1));
    assert!(wrong.stdout.is_empty() && !path.exists());
}

#[test]
fn v02_require_a_real_calendar_date_and_timezone() {
    let dir = Scratch::new();
    dir.write(b"{}");
    assert!(dir.run(&["finalize","report_draft","source","stamp.json"]).status.success());
    let mut report: Value = serde_json::from_slice(&fs::read(dir.0.join("stamp.json")).unwrap()).unwrap();
    for bad in ["x", "2025-02-29T00:00:00Z", "2000-02-29T00:00:00",
                "2026-04-31T01:01:01Z", "2026-04-01T23:61:01+00:00",
                "2026-04-01T23:00:01+24:00", "2026-04-01T23:00:01.Z"] {
        report["finalized_at"] = json!(bad);
        assert!(verify_report(report.to_string().as_bytes()).is_err());
    }
    for good in ["2000-02-29T00:00:00Z", "2026-12-16T09:32:17.123456+08:00"] {
        report["finalized_at"] = json!(good);
        assert_eq!(verify_report(report.to_string().as_bytes()), Ok(true));
    }
}

#[test]
fn p05_concurrent_publication_has_exactly_one_winner() {
    let dir = Scratch::new();
    dir.write(b"{}");
    let barrier = std::sync::Barrier::new(2);
    let publish = || {
        barrier.wait();
        dir.run(&["finalize","report_draft","source","race.json"]).status.code().unwrap()
    };
    let mut codes = std::thread::scope(|scope| {
        let other = scope.spawn(&publish);
        [publish(), other.join().unwrap()]
    });
    codes.sort();
    assert_eq!(codes, [0, 2]);
    let data = fs::read(dir.0.join("race.json")).unwrap();
    assert_eq!(verify_report(&data), Ok(true));
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
}
