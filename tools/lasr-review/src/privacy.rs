//! Explicit, local review boundaries. Neither preview nor redaction certifies safety.
use crate::{digest, integer_json, parse, verify_evidence, verify_report, Result, MAX_BYTES};
use serde::Serialize;
use serde_json::Value;
use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Serialize)]
pub struct Preview {
    sha256: String,
    byte_length: usize,
    displayed_bytes: usize,
    truncated: bool,
    escaped_text: String,
}

/// A mismatch returns no preview. Verify all bytes even if only displaying a prefix.
pub fn preview(data: &[u8], expected: &str, limit: usize) -> Result<Option<Preview>> {
    if !(1..=16384).contains(&limit) {
        return Err("preview limit must be 1..16384 bytes");
    }
    if !verify_evidence(data, expected)? {
        return Ok(None);
    }
    let count = data.len().min(limit);
    let mut text = String::with_capacity(count);
    for &b in &data[..count] {
        if b.is_ascii_alphanumeric() || b" .,_-".contains(&b) {
            text.push(char::from(b));
        } else {
            write!(text, "\\x{b:02x}").map_err(|_| "unable to escape preview")?;
        }
    }
    Ok(Some(Preview {
        sha256: expected.to_owned(),
        byte_length: data.len(),
        displayed_bytes: count,
        truncated: count < data.len(),
        escaped_text: text,
    }))
}

pub(crate) fn sensitive(name: &str) -> bool {
    let normalized: String = name.bytes().filter(u8::is_ascii_alphanumeric)
        .map(|b| char::from(b.to_ascii_lowercase())).collect();
    ["password", "passwd", "secret", "apikey", "token", "authorization",
     "cookie", "credential", "credentials", "privatekey", "secretaccesskey",
     "signingkey", "auth"]
        .iter().any(|suffix| normalized.ends_with(*suffix))
}

fn token_prefix(lower: &str, prefix: &str, min_tail: usize) -> bool {
    let bytes = lower.as_bytes();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(prefix) {
        let at = from + rel;
        let after = at + prefix.len();
        let boundary = at == 0 || !(bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
        if boundary {
            let mut end = after;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_' || bytes[end] == b'-')
            {
                end += 1;
            }
            if end - after >= min_tail {
                return true;
            }
        }
        from = after;
    }
    false
}

fn risky_token(lower: &str) -> bool {
    ["sk-", "sk_live_", "sk_test_", "sk_prod_"].iter()
        .any(|prefix| token_prefix(lower, prefix, 4))
        || ["asia", "akia"].iter().any(|prefix| token_prefix(lower, prefix, 16))
        || token_prefix(lower, "aiza", 10)
        || ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xoxe-"].iter()
            .any(|prefix| token_prefix(lower, prefix, 8))
}

// Mask the entire value, including multi-line continuations. Avoid trying to
// extract or reconstruct a substring from potentially malformed text.
fn risky_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if ["github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
        "private key-----"].iter().any(|m| lower.contains(*m)) {
        return true;
    }
    if risky_token(&lower) {
        return true;
    }
    if text.contains("eyJ") && text.contains(".eyJ") {
        return true;
    }
    for word in lower.split_whitespace() {
        if word == "bearer" {
            return true;
        }
        if let Some((_, rest)) = word.split_once("://") {
            if rest.split(['/', '?', '#']).next().unwrap_or("").contains('@') {
                return true;
            }
        }
    }
    // A single linear pass over assignment prefixes, including quoted JSON keys.
    let mut start = 0;
    for (end, sep) in lower.match_indices([':', '=', '&', '?', ',', ';', '{', '\n']) {
        if matches!(sep, ":" | "=") && sensitive(&lower[start..end]) {
            return true;
        }
        start = end + 1;
    }
    false
}

fn mask(v: &mut Value) -> Result<usize> {
    let mut count = 0;
    match v {
        Value::Object(items) => {
            for (key, item) in items {
                if risky_text(key) {
                    return Err("suspected private value in a field name");
                }
                if sensitive(key) {
                    *item = Value::String("[REDACTED]".into());
                    count += 1;
                } else {
                    count += mask(item)?;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                count += mask(item)?;
            }
        }
        Value::String(text) if risky_text(text) => {
            *text = "[REDACTED]".into();
            count += 1;
        }
        _ => {}
    }
    Ok(count)
}

pub(crate) fn utc(seconds: u64) -> Result<String> {
    let mut days = seconds / 86400;
    let mut year = 1970;
    while year <= 9999 {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let months = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let length = if leap { 366 } else { 365 };
        if days < length {
            for (i, length) in months.into_iter().enumerate() {
                if days < length {
                    return Ok(format!("{year}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                        i + 1, days + 1, seconds / 3600 % 24, seconds / 60 % 60, seconds % 60));
                }
                days -= length;
            }
            return Err("invalid calendar date");
        }
        days -= length;
        year += 1;
    }
    Err("unsupported system clock")
}

#[derive(Serialize)]
struct Artifact<'a> {
    artifact_type: &'a str,
    source_sha256: String,
    output_sha256: String,
    content: Value,
    redactions_applied: usize,
    finalized_at: String,
}

pub(crate) fn canonical_hash(content: &Value) -> Result<String> {
    Ok(digest(&serde_json::to_vec(content).map_err(|_| "cannot encode content")?))
}

/// Return a newly serialized artifact without modifying the source.
pub fn finalize(kind: &str, data: &[u8]) -> Result<Vec<u8>> {
    if !matches!(kind, "report_draft" | "completed_task") {
        return Err("expected report_draft or completed_task");
    }
    let mut content = parse(data)?;
    integer_json(&content, 0)?;
    let source_sha256 = canonical_hash(&content)?;
    let redactions_applied = mask(&mut content)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "invalid clock")?;
    let artifact = Artifact {
        artifact_type: kind,
        source_sha256,
        output_sha256: canonical_hash(&content)?,
        content,
        redactions_applied,
        finalized_at: utc(now.as_secs())?,
    };
    let out = serde_json::to_vec(&artifact).map_err(|_| "cannot encode report")?;
    if out.len() > MAX_BYTES || !verify_report(&out)? {
        return Err("report exceeds size limit or failed integrity check");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calendar_boundaries() {
        assert_eq!(utc(0).unwrap(), "1970-01-01T00:00:00Z");
        assert_eq!(utc(951782400).unwrap(), "2000-02-29T00:00:00Z");
        assert_eq!(utc(4107542400).unwrap(), "2100-03-01T00:00:00Z");
        assert!(utc(u64::MAX).is_err());
    }

    #[test]
    fn reject_ambiguous_keys_and_mask_entire_values() {
        assert!(finalize("report_draft", br#"{"token=private":1}"#).is_err());
        let source = br#"{"data":["Bearer abc\nmore","a?api-key=x",{"Private_Key":[1]}]}"#;
        let v = parse(&finalize("completed_task", source).unwrap()).unwrap();
        assert_eq!(v["redactions_applied"], 3);
        assert_eq!(v["content"]["data"][0], "[REDACTED]");
        assert_eq!(v["content"]["data"][2]["Private_Key"], "[REDACTED]");
    }
}
