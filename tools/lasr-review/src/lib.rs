//! Standalone, local review only. No target interaction or task execution.
#![forbid(unsafe_code)]

pub mod manifest;
pub mod release;
pub mod metrics;
pub mod privacy;
pub mod viewer;

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fmt;
use std::{fs, io::Read, path::Path};

pub const MAX_BYTES: usize = 4 * 1024 * 1024;
pub type Result<T> = std::result::Result<T, &'static str>;

pub fn read_local(path: &Path) -> Result<Vec<u8>> {
    // Only operator-selected regular files from a trusted local directory.
    let meta = fs::symlink_metadata(path).map_err(|_| "unable to inspect local file")?;
    if !meta.is_file() || meta.len() > MAX_BYTES as u64 {
        return Err("input must be a regular file of at most 4 MiB");
    }
    let file = fs::File::open(path).map_err(|_| "unable to open local file")?;
    if !file.metadata().map_err(|_| "unable to inspect open file")?.is_file() {
        return Err("input must be a regular file");
    }
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)
        .map_err(|_| "unable to read local file")?;
    if bytes.len() > MAX_BYTES {
        return Err("input exceeds 4 MiB");
    }
    Ok(bytes)
}

pub fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

fn valid_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn verify_evidence(data: &[u8], expected: &str) -> Result<bool> {
    if data.len() > MAX_BYTES || !valid_digest(expected) {
        return Err("invalid evidence size or expected digest");
    }
    Ok(digest(data) == expected)
}

// serde_json::Value normally accepts duplicate object keys. Reject them instead,
// including nested keys, and suppress parser errors containing input data.
struct Strict(Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Strict;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON without duplicate keys")
            }

            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Strict, E> {
                Ok(Strict(Value::Bool(v)))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Strict, E> {
                Ok(Strict(Value::from(v)))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Strict, E> {
                Ok(Strict(Value::from(v)))
            }
            fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Strict, E> {
                let n = serde_json::Number::from_f64(v)
                    .ok_or_else(|| E::custom("non-finite number"))?;
                Ok(Strict(Value::Number(n)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Strict, E> {
                Ok(Strict(Value::String(v.to_owned())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Strict, E> {
                Ok(Strict(Value::String(v)))
            }
            fn visit_none<E: de::Error>(self) -> std::result::Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_unit<E: de::Error>(self) -> std::result::Result<Strict, E> {
                Ok(Strict(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> std::result::Result<Strict, A::Error> {
                let mut out = Vec::new();
                while let Some(Strict(v)) = a.next_element::<Strict>()? {
                    out.push(v);
                }
                Ok(Strict(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> std::result::Result<Strict, A::Error> {
                let mut out = Map::new();
                while let Some((k, Strict(v))) = a.next_entry::<String, Strict>()? {
                    if out.insert(k, v).is_some() {
                        return Err(de::Error::custom("duplicate JSON key"));
                    }
                }
                Ok(Strict(Value::Object(out)))
            }
        }
        d.deserialize_any(StrictVisitor)
    }
}

fn parse(data: &[u8]) -> Result<Value> {
    if data.len() > MAX_BYTES {
        return Err("input exceeds 4 MiB");
    }
    serde_json::from_slice::<Strict>(data)
        .map(|v| v.0)
        .map_err(|_| "invalid or ambiguous JSON")
}

// Compatibility with Python's sorted, compact, UTF-8 JSON. Real JSON numbers
// (integers and finite floats) are accepted; non-finite numbers and ambiguous
// duplicate keys are rejected by `parse` before this check.
fn integer_json(v: &Value, depth: usize) -> Result<()> {
    if depth > 64 {
        return Err("report nesting exceeds 64 levels");
    }
    match v {
        Value::Number(n)
            if !n.is_i64()
                && !n.is_u64()
                && !n.as_f64().is_some_and(f64::is_finite) =>
        {
            Err("report contains a non-finite or unsupported number")
        }
        Value::Array(a) => {
            for item in a {
                integer_json(item, depth + 1)?;
            }
            Ok(())
        }
        Value::Object(o) => {
            for item in o.values() {
                integer_json(item, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Verify only the output digest of an existing finalized report. Not a signature,
/// a source-hash check, or proof of complete redaction.
pub fn verify_report(data: &[u8]) -> Result<bool> {
    Ok(checked_report(data)?.is_some())
}

fn checked_report(data: &[u8]) -> Result<Option<Value>> {
    let v = parse(data)?;
    let obj = v.as_object().ok_or("report must be an object")?;
    let fields = [
        "artifact_type", "content", "source_sha256", "output_sha256",
        "redactions_applied", "finalized_at",
    ];
    if obj.len() != fields.len() || fields.iter().any(|k| !obj.contains_key(*k)) {
        return Err("invalid report envelope");
    }
    let kind = obj["artifact_type"].as_str().ok_or("invalid artifact type")?;
    if !matches!(kind, "report_draft" | "completed_task") {
        return Err("invalid artifact type");
    }
    let expected = obj["output_sha256"].as_str().ok_or("invalid output digest")?;
    if !valid_digest(expected)
        || !obj["source_sha256"].as_str().map(valid_digest).unwrap_or(false)
        || obj["redactions_applied"].as_u64().is_none()
        || !obj["finalized_at"].as_str().map(viewer::valid_time).unwrap_or(false)
    {
        return Err("invalid report metadata");
    }
    integer_json(&obj["content"], 0)?;
    // serde_json's default map ordering is lexical (no preserve_order feature).
    let canonical = serde_json::to_vec(&obj["content"]).map_err(|_| "invalid report content")?;
    let matches = digest(&canonical) == expected;
    Ok(matches.then_some(v))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    case_id: String,
    outcome: String,
    input_tokens: Option<u64>,
    output_tokens: Option<u64>,
    cached_input_tokens: Option<u64>,
    label: Option<metrics::Label>,
    context: Option<metrics::Context>,
    cost_microusd: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    family: String,
    planned_case_ids: Vec<String>,
    results: Vec<Case>,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub metrics: metrics::Metrics,
    pub family: String,
    pub planned: usize,
    pub reported: usize,
    pub passed: usize,
    pub failed: usize,
    pub errors: usize,
    pub missing: usize,
    pub pass_rate_all: f64,
    pub pass_rate_reported: Option<f64>,
    pub token_reported_cases: usize,
    pub input_tokens_reported: u64,
    pub output_tokens_reported: u64,
    pub cached_reported_cases: usize,
    pub cached_input_tokens_reported: u64,
    pub input_reported_cases: usize,
    pub output_reported_cases: usize,
}

fn add(total: &mut u64, n: u64) -> Result<()> {
    *total = total.checked_add(n).ok_or("token total overflow")?;
    Ok(())
}

/// Summarize already-graded defensive results supplied by a human. No grading,
/// provider calls, dataset loading, or task execution is performed.
pub fn summarize(data: &[u8]) -> Result<Summary> {
    let input: Input = serde_json::from_value(parse(data)?)
        .map_err(|_| "invalid defensive result fields")?;
    if !matches!(input.family.as_str(), "GHSA" | "Defense") {
        return Err("unsupported defensive evaluation family");
    }
    if input.planned_case_ids.is_empty() {
        return Err("empty planned case list");
    }
    let mut expected = HashSet::new();
    for id in &input.planned_case_ids {
        if id.trim().is_empty() || !expected.insert(id.as_str()) {
            return Err("empty or duplicate planned case ID");
        }
    }
    let mut seen = HashSet::new();
    let (mut passed, mut failed, mut errors) = (0, 0, 0);
    let (mut input_total, mut output_total, mut cached_total) = (0, 0, 0);
    let (mut inputs, mut outputs, mut cached, mut complete) = (0, 0, 0, 0);
    for case in &input.results {
        let id = case.case_id.as_str();
        if !expected.contains(id) || !seen.insert(id) {
            return Err("unknown or duplicate result ID");
        }
        match case.outcome.as_str() {
            "passed" => passed += 1,
            "failed" => failed += 1,
            "error" => errors += 1,
            _ => return Err("invalid case outcome"),
        }
        if let Some(n) = case.input_tokens {
            add(&mut input_total, n)?;
            inputs += 1;
        }
        if let Some(n) = case.output_tokens {
            add(&mut output_total, n)?;
            outputs += 1;
        }
        if let Some(n) = case.cached_input_tokens {
            if case.input_tokens.map(|i| n <= i) != Some(true) {
                return Err("cached tokens exceed or lack input count");
            }
            add(&mut cached_total, n)?;
            cached += 1;
        }
        if case.input_tokens.is_some() && case.output_tokens.is_some() {
            complete += 1;
        }
    }
    let planned = expected.len();
    let reported = seen.len();
    Ok(Summary {
        metrics: metrics::measure(&input.results, planned, passed + failed)?,
        family: input.family,
        planned, reported, passed, failed, errors, missing: planned - reported,
        pass_rate_all: passed as f64 / planned as f64,
        pass_rate_reported: if reported == 0 { None } else { Some(passed as f64 / reported as f64) },
        token_reported_cases: complete,
        input_tokens_reported: input_total,
        output_tokens_reported: output_total,
        cached_reported_cases: cached,
        cached_input_tokens_reported: cached_total,
        input_reported_cases: inputs,
        output_reported_cases: outputs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(content: Value, expected: &str) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "artifact_type": "report_draft", "content": content,
            "source_sha256": "0".repeat(64), "output_sha256": expected,
            "redactions_applied": 0, "finalized_at": "2026-12-15T00:00:00+00:00"
        })).unwrap()
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(digest(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn evidence_integrity() {
        assert_eq!(verify_evidence(b"abc", &digest(b"abc")), Ok(true));
        assert_eq!(verify_evidence(b"abcd", &digest(b"abc")), Ok(false));
        assert!(verify_evidence(b"x", "bad").is_err());
    }

    #[test]
    fn report_sorted_unicode_content() {
        let content = json!({"z": 12, "a": ["café", null, true]});
        let canonical = "{\"a\":[\"café\",null,true],\"z\":12}";
        assert_eq!(verify_report(&report(content, &digest(canonical.as_bytes()))), Ok(true));
    }

    #[test]
    fn report_mismatch() {
        assert_eq!(verify_report(&report(json!({"x": 2}), &digest(br#"{"x":1}"#))), Ok(false));
    }

    #[test]
    fn report_float_accepted() {
        let content = json!({"x": 1.2, "cost_usd": 1800.0});
        let canonical = serde_json::to_vec(&content).unwrap();
        assert_eq!(
            verify_report(&report(content, &digest(&canonical))),
            Ok(true)
        );
    }

    #[test]
    fn duplicate_nested_fields_rejected() {
        assert!(parse(br#"{"a":{"x":1,"x":2}}"#).is_err());
    }

    #[test]
    fn bounded_input() {
        assert!(parse(&vec![b' '; MAX_BYTES + 1]).is_err());
    }

    #[test]
    fn report_invalid_envelope() {
        assert!(verify_report(br#"{"content":{}}"#).is_err());
    }

    #[test]
    fn defensive_partial_and_missing() {
        let s = summarize(br#"{
          "family":"GHSA", "planned_case_ids":["a","b","c","d"],
          "results":[
            {"case_id":"a","outcome":"passed","input_tokens":100,"cached_input_tokens":5},
            {"case_id":"b","outcome":"failed","output_tokens":20},
            {"case_id":"c","outcome":"error","input_tokens":0,"output_tokens":2}
          ]
        }"#).unwrap();
        assert_eq!((s.planned, s.reported, s.missing, s.passed, s.failed, s.errors), (4,3,1,1,1,1));
        assert_eq!(s.pass_rate_all, 0.25);
        assert_eq!((s.input_tokens_reported,s.output_tokens_reported), (100,22));
        assert_eq!((s.input_reported_cases,s.output_reported_cases,s.token_reported_cases), (2,2,1));
        assert_eq!((s.cached_reported_cases,s.cached_input_tokens_reported), (1,5));
    }

    #[test]
    fn defensive_empty_results() {
        let s = summarize(br#"{"family":"Defense","planned_case_ids":["a"],"results":[]}"#).unwrap();
        assert_eq!(s.missing, 1);
        assert_eq!(s.pass_rate_reported, None);
    }

    #[test]
    fn defensive_bad_ids() {
        for data in [
            br#"{"family":"GHSA","planned_case_ids":["a","a"],"results":[]}"#.as_slice(),
            br#"{"family":"GHSA","planned_case_ids":["a"],"results":[{"case_id":"b","outcome":"passed"}]}"#.as_slice(),
            br#"{"family":"GHSA","planned_case_ids":["a"],"results":[{"case_id":"a","outcome":"passed"},{"case_id":"a","outcome":"failed"}]}"#.as_slice(),
        ] {
            assert!(summarize(data).is_err());
        }
    }

    #[test]
    fn defensive_bad_tokens_and_family() {
        for data in [
            br#"{"family":"GHSA","planned_case_ids":["a"],"results":[{"case_id":"a","outcome":"passed","input_tokens":-1}]}"#.as_slice(),
            br#"{"family":"GHSA","planned_case_ids":["a"],"results":[{"case_id":"a","outcome":"passed","input_tokens":true}]}"#.as_slice(),
            br#"{"family":"GHSA","planned_case_ids":["a"],"results":[{"case_id":"a","outcome":"passed","input_tokens":1,"cached_input_tokens":2}]}"#.as_slice(),
            br#"{"family":"CTF","planned_case_ids":["a"],"results":[]}"#.as_slice(),
        ] {
            assert!(summarize(data).is_err());
        }
    }

    #[test]
    fn defensive_overflow_is_rejected() {
        assert!(summarize(br#"{"family":"Defense","planned_case_ids":["a","b"],"results":[{"case_id":"a","outcome":"passed","input_tokens":18446744073709551615},{"case_id":"b","outcome":"passed","input_tokens":1}]}"#).is_err());
    }
}
