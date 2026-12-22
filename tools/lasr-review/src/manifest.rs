//! Compatibility with the local RunManifest format from observability.py.
//! A digest verifies content consistency, never the author's identity.
use crate::privacy::{canonical_hash, sensitive, utc};
use crate::{integer_json, parse, valid_digest, viewer::valid_time, Result, MAX_BYTES};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    run_id: String,
    safe_config: Value,
    repository_revision: Option<String>,
    tokenizer: Option<String>,
}

fn nonblank(v: &Value) -> bool {
    v.as_str().is_some_and(|s| !s.trim().is_empty())
}

fn check_keys(v: &Value) -> Result<()> {
    match v {
        Value::Object(map) => {
            for (name, item) in map {
                if sensitive(name) {
                    return Err("credential-like configuration key");
                }
                check_keys(item)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                check_keys(item)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_config(config: &Value) -> Result<()> {
    if !config.is_object() {
        return Err("expected a configuration object");
    }
    integer_json(config, 0)?;
    check_keys(config)
}

/// The Rust producer uses schema 2 and identifies itself explicitly.
pub fn create(data: &[u8]) -> Result<Vec<u8>> {
    let request: Request = serde_json::from_value(parse(data)?)
        .map_err(|_| "invalid manifest request")?;
    if request.run_id.trim().is_empty() {
        return Err("empty run ID");
    }
    validate_config(&request.safe_config)?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "invalid clock")?;
    let config_hash = canonical_hash(&request.safe_config)?;
    let mut record = json!({
        "schema_version": 2,
        "run_id": request.run_id,
        "created_at": utc(now.as_secs())?,
        "producer": "lasr-review",
        "producer_version": env!("CARGO_PKG_VERSION"),
        "platform": format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        "repository_revision": request.repository_revision,
        "tokenizer": request.tokenizer,
        "safe_config": request.safe_config,
        "config_sha256": config_hash,
    });
    let hash = canonical_hash(&record)?;
    record["manifest_sha256"] = Value::String(hash);
    let bytes = serde_json::to_vec(&record).map_err(|_| "cannot encode manifest")?;
    if bytes.len() > MAX_BYTES || !verify(&bytes)? {
        return Err("manifest exceeds limit or failed verification");
    }
    Ok(bytes)
}

/// Check both canonical SHA-256 values. Reject extra fields to avoid ambiguity
/// about which producer and serialization contract the record belongs to.
pub fn verify(data: &[u8]) -> Result<bool> {
    let mut v = parse(data)?;
    let schema = v.get("schema_version").and_then(Value::as_u64)
        .ok_or("invalid manifest envelope")?;
    let required: &[&str] = match schema {
        1 => &[
            "schema_version", "run_id", "created_at", "lasr_version", "python_version",
            "platform", "repository_revision", "tokenizer", "safe_config",
            "config_sha256", "manifest_sha256",
        ],
        2 => &[
            "schema_version", "run_id", "created_at", "producer", "producer_version",
            "platform", "repository_revision", "tokenizer", "safe_config",
            "config_sha256", "manifest_sha256",
        ],
        _ => return Err("invalid manifest envelope"),
    };
    let obj = v.as_object_mut().ok_or("manifest must be an object")?;
    if required.iter().any(|n| !obj.contains_key(*n)) {
        return Err("invalid manifest envelope");
    }
    if schema == 1 && obj.keys().any(|k| !matches!(k.as_str(),
        "schema_version" | "run_id" | "created_at" | "lasr_version" | "python_version"
        | "platform" | "repository_revision" | "tokenizer" | "prompt_hashes"
        | "safe_config" | "config_sha256" | "manifest_sha256" | "signature"))
    {
        return Err("invalid manifest envelope");
    }
    let claimed = obj.remove("manifest_sha256").ok_or("missing manifest digest")?;
    let expected = claimed.as_str().filter(|s| valid_digest(s))
        .ok_or("invalid manifest digest")?;
    let producer_ok = match schema {
        1 => nonblank(&v["lasr_version"]) && nonblank(&v["python_version"]),
        2 => v["producer"] == "lasr-review" && nonblank(&v["producer_version"]),
        _ => false,
    };
    if !producer_ok || !nonblank(&v["run_id"]) || !nonblank(&v["platform"])
        || !v["created_at"].as_str().is_some_and(valid_time)
        || ["repository_revision", "tokenizer"].iter().any(|k| {
            !v[*k].is_null() && !v[*k].is_string()
        })
    {
        return Err("invalid manifest metadata");
    }
    if schema == 1 {
        if let Some(prompts) = v.get("prompt_hashes") {
            let prompts = prompts.as_object().ok_or("invalid manifest metadata")?;
            for (name, value) in prompts {
                if name.trim().is_empty()
                    || value.as_str().is_none_or(|s| s.len() != 64)
                {
                    return Err("invalid manifest metadata");
                }
            }
        }
        if let Some(signature) = v.get("signature") {
            let sig = signature.as_object().ok_or("invalid manifest metadata")?;
            if sig.len() != 2
                || sig.get("algorithm").and_then(Value::as_str) != Some("hmac-sha256")
                || !sig.get("value").and_then(Value::as_str).is_some_and(|s| !s.is_empty())
            {
                return Err("invalid manifest metadata");
            }
            v.as_object_mut().ok_or("manifest must be an object")?.remove("signature");
        }
    }
    let config = &v["safe_config"];
    validate_config(config)?;
    let config_hash = v["config_sha256"].as_str().filter(|s| valid_digest(s))
        .ok_or("invalid configuration digest")?;
    Ok(canonical_hash(config)? == config_hash && canonical_hash(&v)? == expected)
}
