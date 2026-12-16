//! Local validation of release declarations and evidence files only.
use crate::{digest, parse, read_local, valid_digest, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path};

const PHASES: [&str; 9] = ["P0","P1","P2","P3","P4","P5","P6","P7","P8"];
const CI: &str = "https://github.com/Ini-Amin/LASR/actions/runs/";

#[derive(Serialize)]
pub struct Gate {
    pub valid: bool,
    pub model_evaluation: bool,
    pub review_records: usize,
    pub issues: Vec<String>,
}

#[derive(Deserialize)]
struct Evidence {
    path: String,
    sha256: String,
}

#[derive(Deserialize)]
struct Finding {
    id: String,
    severity: String,
    status: String,
    resolution: Option<String>,
}

#[derive(Deserialize)]
struct Review {
    schema_version: u64,
    phase: String,
    stage: String,
    verdict: String,
    reviewer: String,
    review_mode: String,
    implementation_revision: String,
    ci_run_url: String,
    ci_conclusion: String,
    review_document: Evidence,
    benchmark_document: Evidence,
    limitations: Vec<String>,
    findings: Vec<Finding>,
}

// The checkout must remain under operator control for the duration of the check.
fn read(root: &Path, name: &str, prefix: &str) -> Result<Vec<u8>> {
    let relative = Path::new(name);
    if name.contains(['\\', ':']) || !relative.starts_with(prefix)
        || relative.components().any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err("invalid relative evidence path");
    }
    let mut path = root.to_owned();
    for part in relative.components() {
        path.push(part);
        let info = fs::symlink_metadata(&path).map_err(|_| "missing file")?;
        if info.is_symlink() {
            return Err("symbolic links are not accepted");
        }
    }
    let real = path.canonicalize().map_err(|_| "cannot resolve evidence")?;
    if !real.starts_with(root) {
        return Err("outside checkout");
    }
    read_local(&real)
}

fn document(root: &Path, entry: &Evidence, prefix: &str) -> Result<()> {
    if !entry.path.ends_with(".md") || !valid_digest(&entry.sha256) {
        return Err("expected Markdown and a SHA-256 digest");
    }
    let data = read(root, &entry.path, prefix)?;
    if data.iter().all(u8::is_ascii_whitespace) {
        return Err("empty evidence");
    }
    if digest(&data) != entry.sha256 {
        return Err("evidence digest does not match");
    }
    Ok(())
}

fn review(root: &Path, phase: &str) -> Result<()> {
    let name = format!("docs/reviews/{}-release.json", phase.to_ascii_lowercase());
    let raw = read(root, &name, "docs/reviews")?;
    let r: Review = serde_json::from_value(parse(&raw)?).map_err(|_| "invalid review fields")?;
    if r.schema_version != 1 || r.phase != phase {
        return Err("schema or phase mismatch");
    }
    if r.stage != "implementation" || r.verdict != "pass" {
        return Err("passing implementation review required");
    }
    if r.reviewer.trim().is_empty() || !matches!(r.review_mode.as_str(), "in_session" | "independent") {
        return Err("reviewer or review mode missing");
    }
    if r.implementation_revision.len() != 40 || !r.implementation_revision.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("full implementation commit required");
    }
    let ci_id = r.ci_run_url.strip_prefix(CI).unwrap_or("");
    if ci_id.is_empty() || ci_id.starts_with('0') || !ci_id.bytes().all(|b| b.is_ascii_digit())
        || r.ci_conclusion != "success"
    {
        return Err("successful repository CI record required");
    }
    document(root, &r.review_document, "docs/reviews")?;
    document(root, &r.benchmark_document, "docs/benchmarks")?;
    if r.limitations.iter().any(|s| s.trim().is_empty()) {
        return Err("blank limitation");
    }
    let mut ids = HashSet::new();
    for f in r.findings {
        if f.id.trim().is_empty() || !ids.insert(f.id) {
            return Err("empty or repeated finding ID");
        }
        match f.severity.as_str() {
            "critical" | "high" if f.status != "resolved" => return Err("unresolved critical/high finding"),
            "critical" | "high" | "medium" | "low" | "informational" => {}
            _ => return Err("unknown severity"),
        }
        match f.status.as_str() {
            "open" => {}
            "resolved" | "accepted" if f.resolution.as_deref().is_some_and(|s| !s.trim().is_empty()) => {}
            "resolved" | "accepted" => return Err("resolution or acceptance rationale missing"),
            _ => return Err("unknown finding status"),
        }
    }
    Ok(())
}

#[derive(Default, Clone, Copy)]
struct Phase {
    roadmap: Option<bool>,
    readme: Option<bool>,
    checks: usize,
    unchecked: bool,
}

fn declaration(line: &str, roadmap: bool) -> Result<Option<(usize, bool)>> {
    let marker = if roadmap { "## P" } else { "| P" };
    let Some(rest) = line.strip_prefix(marker) else { return Ok(None) };
    if !rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return Ok(None);
    }
    let (number, text) = rest.split_once(" — ").ok_or("bad phase delimiter")?;
    let index = number.parse::<usize>().map_err(|_| "bad phase")?;
    if number.len() != 1 || index >= PHASES.len() {
        return Err("unknown phase");
    }
    let (title, status) = if roadmap {
        text.trim_end().rsplit_once(" · ").ok_or("missing roadmap status")?
    } else {
        let (title, row) = text.split_once(" | **").ok_or("missing README status")?;
        if title.contains('|') { return Err("unexpected column"); }
        (title, row.split_once("** |").ok_or("invalid README status")?.0)
    };
    if title.trim().is_empty() { return Err("empty title"); }
    match status {
        "SHIPPED" => Ok(Some((index,true))),
        "PLANNED" => Ok(Some((index,false))),
        _ => Err("unknown status"),
    }
}

fn checklist(line: &str, phase: &mut Phase) {
    let Some(item) = line.trim_start().strip_prefix(['-', '*']) else { return };
    if !item.starts_with(char::is_whitespace) { return; }
    let item = item.trim_start();
    if item.starts_with("[x]") || item.starts_with("[X]") || item.starts_with("[ ]") {
        phase.checks += 1;
        phase.unchecked |= item.starts_with("[ ]");
    }
}

pub fn validate(dir: &Path) -> Result<Gate> {
    let root = dir.canonicalize().map_err(|_| "cannot resolve checkout")?;
    let mut phases = [Phase::default(); 9];
    let mut issues = Vec::new();
    for (name, roadmap) in [("docs/roadmap.md",true),("README.md",false)] {
        let raw = read(&root, name, name)?;
        let text = std::str::from_utf8(&raw).map_err(|_| "status document is not UTF-8")?;
        let mut current: Option<usize> = None;
        for (line_no,line) in text.lines().enumerate() {
            if roadmap && line.starts_with("## ") { current = None; }
            match declaration(line,roadmap) {
                Ok(Some((i,status))) => {
                    let slot = if roadmap { &mut phases[i].roadmap } else { &mut phases[i].readme };
                    if slot.replace(status).is_some() {
                        issues.push(format!("{}: duplicate declaration in {name}", PHASES[i]));
                    }
                    if roadmap { current = Some(i); }
                }
                Ok(None) => {
                    if let Some(i) = current { checklist(line, &mut phases[i]); }
                }
                Err(reason) => issues.push(format!("{name} line {}: {reason}", line_no+1)),
            }
            if issues.len() >= 64 { return Err("too many invalid release declarations"); }
        }
    }
    let mut planned = false;
    let mut records = 0;
    for (i, phase) in phases.iter().enumerate() {
        let label = PHASES[i];
        if phase.roadmap.is_none() || phase.readme.is_none() {
            issues.push(format!("{label}: missing status"));
            continue;
        }
        if phase.roadmap != phase.readme {
            issues.push(format!("{label}: status mismatch"));
        }
        if phase.roadmap == Some(false) {
            planned = true;
            continue;
        }
        if planned { issues.push(format!("{label}: an earlier phase is still PLANNED")); }
        if i < 5 { continue; }
        if phase.checks == 0 { issues.push(format!("{label}: acceptance checklist missing")); }
        if phase.unchecked { issues.push(format!("{label}: unchecked acceptance criteria")); }
        match review(&root,label) {
            Ok(()) => records += 1,
            Err(reason) => issues.push(format!("{label}: release evidence rejected: {reason}")),
        }
    }
    Ok(Gate { valid: issues.is_empty(), model_evaluation: false, review_records: records, issues })
}
