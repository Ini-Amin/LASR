//! Authenticated, bounded, read-only local evidence snapshots.
use crate::{privacy, valid_digest, Result};
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path};

pub const MAX_EVIDENCE_BYTES: usize = 64 * 1024 * 1024;
const CHUNK: usize = 64 * 1024;

pub(crate) struct Snapshot {
    pub(crate) bytes: Vec<u8>,
    pub(crate) len: usize,
}

// Read a single open handle. Never publish data derived from unverified bytes.
pub(crate) fn scan(path: &Path, expected: &str, keep: usize) -> Result<Option<Snapshot>> {
    if !valid_digest(expected) || keep > MAX_EVIDENCE_BYTES {
        return Err("invalid digest or evidence capture limit");
    }
    let meta = fs::symlink_metadata(path).map_err(|_| "unable to inspect evidence")?;
    if !meta.is_file() || meta.len() > MAX_EVIDENCE_BYTES as u64 {
        return Err("evidence must be a regular file of at most 64 MiB");
    }
    let mut file = fs::File::open(path).map_err(|_| "unable to open evidence")?;
    let open = file.metadata().map_err(|_| "unable to inspect open evidence")?;
    if !open.is_file() || open.len() > MAX_EVIDENCE_BYTES as u64 {
        return Err("evidence must be a regular file of at most 64 MiB");
    }
    let mut hash = Sha256::new();
    let mut bytes = Vec::with_capacity(keep.min(open.len() as usize));
    let mut len = 0usize;
    let mut buf = [0u8; CHUNK];
    loop {
        let count = file.read(&mut buf).map_err(|_| "unable to read evidence")?;
        if count == 0 { break; }
        len = len.checked_add(count).ok_or("evidence size overflow")?;
        if len > MAX_EVIDENCE_BYTES { return Err("evidence exceeds 64 MiB"); }
        hash.update(&buf[..count]);
        let retain = count.min(keep.saturating_sub(bytes.len()));
        bytes.extend_from_slice(&buf[..retain]);
    }
    if len as u64 != open.len() { return Err("evidence changed during read"); }
    if format!("{:x}", hash.finalize()) != expected { return Ok(None); }
    Ok(Some(Snapshot { bytes, len }))
}

pub fn verify_file(path: &Path, expected: &str) -> Result<bool> {
    Ok(scan(path, expected, 0)?.is_some())
}

pub fn preview_file(path: &Path, expected: &str, limit: usize) -> Result<Option<privacy::Preview>> {
    if !(1..=16384).contains(&limit) { return Err("preview limit must be 1..16384 bytes"); }
    let Some(snapshot) = scan(path, expected, limit)? else { return Ok(None); };
    privacy::escaped_preview(&snapshot.bytes, snapshot.len, expected).map(Some)
}
