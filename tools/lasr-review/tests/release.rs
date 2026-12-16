//! Acceptance tests exercise the installed command contract with invented data.
use lasr_review::digest;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Local(PathBuf);

impl Local {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "review-gate-{}-{}", std::process::id(), COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(root)
    }

    fn write(&self, name: &str, data: &str) {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_lasr-review"))
            .current_dir(&self.0).args(args).output().unwrap()
    }

    fn phases(&self, released: usize) {
        let mut roadmap = String::new();
        let mut readme = String::new();
        for i in 0..=8 {
            let state = if i < released { "SHIPPED" } else { "PLANNED" };
            roadmap.push_str(&format!("## P{i} — Example · {state}\n- [x] Done\n"));
            readme.push_str(&format!("| P{i} — Example | **{state}** | Notes |\n"));
        }
        self.write("README.md", &readme);
        self.write("docs/roadmap.md", &roadmap);
    }

    fn review(&self) -> Value {
        self.write("docs/reviews/check.md", "review");
        self.write("docs/benchmarks/score.md", "score");
        json!({
            "schema_version":1,"phase":"P5","stage":"implementation","verdict":"pass",
            "reviewer":"synthetic","review_mode":"in_session","implementation_revision":"a".repeat(40),
            "ci_run_url":"https://github.com/Ini-Amin/LASR/actions/runs/123","ci_conclusion":"success",
            "review_document":{"path":"docs/reviews/check.md","sha256":digest(b"review")},
            "benchmark_document":{"path":"docs/benchmarks/score.md","sha256":digest(b"score")},
            "limitations":["Synthetic only"],"findings":[]
        })
    }

    fn gate(&self, valid: bool) -> Value {
        let out = self.cli(&["release-gate", "."]);
        assert_eq!(out.status.code(), Some(if valid {0} else {1}));
        let result: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(result["valid"], valid);
        // Only CI opts into this oracle. Standard Cargo tests require no Python.
        if std::env::var_os("LASR_COMPARE_LEGACY").is_some() {
            let legacy = Command::new("python3")
                .args(["-m", "lasr.release_gate", "--root"])
                .arg(&self.0)
                .output().unwrap();
            assert_eq!(legacy.status.code(), Some(if valid {0} else {1}));
            if !valid {
                assert!(String::from_utf8_lossy(&legacy.stdout).contains("FAIL:"));
            }
        }
        assert_eq!(result["model_evaluation"], false);
        assert_eq!(result["issues"].as_array().unwrap().is_empty(), valid);
        result
    }
}

impl Drop for Local {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

const RECORD: &str = "docs/reviews/p5-release.json";

#[test]
fn legacy_claims_do_not_imply_a_review() {
    let f = Local::new();
    f.phases(5);
    assert_eq!(f.gate(true)["review_records"], 0);
    f.phases(6);
    f.gate(false);
    f.write(RECORD, &f.review().to_string());
    assert_eq!(f.gate(true)["review_records"], 1);
    f.write("docs/reviews/check.md", "different");
    f.gate(false);
}

#[test]
fn reject_mismatches_skips_duplicates_and_unchecked_lists() {
    let f = Local::new();
    f.phases(6);
    f.write(RECORD, &f.review().to_string());
    let path = "docs/roadmap.md";
    let md = fs::read_to_string(f.0.join(path)).unwrap();
    for bad in [
        md.replace("P5 — Example · SHIPPED", "P5 — Example · PLANNED"),
        md.replace("[x]", "[ ]"),
        md.replace("- [x] Done", "plain text"),
        format!("{md}## P5 — Another · SHIPPED\n"),
        md.replace("P8 —", "P10 —"),
    ] {
        f.write(path, &bad);
        f.gate(false);
    }
    for name in ["docs/roadmap.md", "README.md"] {
        let src = if name == path { md.clone() } else { fs::read_to_string(f.0.join(name)).unwrap() };
        let changed = src.lines().map(|l| if l.contains("P4 —") {
            l.replace("SHIPPED","PLANNED")
        } else { l.to_string() }).collect::<Vec<_>>().join("\n");
        f.write(name, &changed);
    }
    assert!(f.gate(false).to_string().contains("earlier phase"));
}

#[test]
fn reject_unsubstantiated_claims_and_hidden_duplicates() {
    let f = Local::new();
    f.phases(6);
    let original = f.review();
    for (key, value) in [
        ("stage",json!("design")), ("verdict",json!("conditional")),
        ("review_mode",json!("undeclared")), ("reviewer",json!(" ")),
        ("ci_run_url",json!("https://example.invalid/1")), ("ci_conclusion",json!("failure")),
        ("implementation_revision",json!("abc")), ("schema_version",json!(true)),
        ("limitations",json!([""])), ("phase",json!("P6")),
        ("findings",json!([{"id":"x","severity":"critical","status":"open"}])),
        ("findings",json!([{"id":"x","severity":"high","status":"accepted","resolution":"waived"}])),
        ("findings",json!([{"id":"x","severity":"low","status":"resolved"}])),
        ("findings",json!([{"id":"x","severity":"low","status":"open"},{"id":"x","severity":"low","status":"open"}])),
    ] {
        let mut v = original.clone();
        v[key] = value;
        f.write(RECORD, &v.to_string());
        f.gate(false);
    }
    f.write(RECORD, &original.to_string().replacen('{',r#"{"phase":"P5","#,1));
    f.gate(false);
}

#[test]
fn evidence_stays_in_its_directory() {
    let f = Local::new();
    f.phases(6);
    let mut v = f.review();
    f.write("outside.md","review");
    for name in ["docs/reviews/../../outside.md","outside.md","/outside.md","docs/reviews/..\\outside.md"] {
        v["review_document"]["path"] = json!(name);
        f.write(RECORD, &v.to_string());
        f.gate(false);
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&f.0,f.0.join("docs/reviews/alias")).unwrap();
        v["review_document"]["path"] = json!("docs/reviews/alias/outside.md");
        f.write(RECORD, &v.to_string());
        f.gate(false);
    }
}

#[test]
fn legacy_manifest_checks_both_digests_without_printing_config() {
    let f = Local::new();
    let config=json!({"mode":"PRIVATE-CANARY","token_budget":10});
    let mut m=json!({"schema_version":1,"run_id":"demo","created_at":"2026-12-16T00:00:00+00:00",
        "platform":"linux","lasr_version":"0.5.1","python_version":"3.11",
        "repository_revision":null,"tokenizer":null,"safe_config":config,
        "config_sha256":digest(config.to_string().as_bytes())});
    for expected in [0,1] {
        let hash = digest(m.to_string().as_bytes());
        m["manifest_sha256"]=json!(hash);
        f.write("m.json",&m.to_string());
        let out=f.cli(&["verify-manifest","m.json"]);
        assert_eq!(out.status.code(),Some(expected));
        for stream in [&out.stderr,&out.stdout] {
            assert!(!String::from_utf8_lossy(stream).contains("PRIVATE-CANARY"));
        }
        m.as_object_mut().unwrap().remove("manifest_sha256");
        m["safe_config"]["token_budget"]=json!(11);
    }
}

#[test]
#[cfg(target_os = "linux")]
fn new_manifest_round_trip_and_no_overwrite() {
    let f=Local::new();
    f.write("in.json",r#"{"run_id":"demo","safe_config":{"mode":"offline"}}"#);
    let args=["create-manifest","in.json","out.json"];
    assert!(f.cli(&args).status.success());
    assert_eq!(f.cli(&args).status.code(),Some(2));
    assert!(f.cli(&["verify-manifest","out.json"]).status.success());
    let mut v:Value=serde_json::from_slice(&fs::read(f.0.join("out.json")).unwrap()).unwrap();
    assert_eq!(v["schema_version"],2);
    assert!(v.get("python_version").is_none());
    v["run_id"]=json!("changed");
    f.write("different.json",&v.to_string());
    assert_eq!(f.cli(&["verify-manifest","different.json"]).status.code(),Some(1));
    f.write("in.json",r#"{"run_id":"r","safe_config":{"items":[{"api_key":"PRIVATE-CANARY"}]}}"#);
    let out=f.cli(&["create-manifest","in.json","secret.json"]);
    assert_eq!(out.status.code(),Some(2));
    assert!(!f.0.join("secret.json").exists());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("PRIVATE-CANARY"));
}
