//! Private rendering of a verified local report. No executable markup from input.
use super::{checked_report, Result, MAX_BYTES};
use std::io::{self, Write};

/// Timezone-qualified calendar timestamps emitted by Python and Rust finalizers.
pub(super) fn valid_time(s: &str) -> bool {
    fn digits(s: &str) -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse().ok()
    }
    let b = s.as_bytes();
    if !s.is_ascii() || !(20..=35).contains(&s.len())
        || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':'
    {
        return false;
    }
    let Some(y @ 1..=9999) = digits(&s[..4]) else { return false };
    let days = match digits(&s[5..7]) {
        Some(2) if y % 4 == 0 && (y % 100 != 0 || y % 400 == 0) => 29,
        Some(2) => 28,
        Some(4 | 6 | 9 | 11) => 30,
        Some(1..=12) => 31,
        _ => return false,
    };
    if !matches!(digits(&s[8..10]), Some(d) if (1..=days).contains(&d))
        || !matches!(digits(&s[11..13]), Some(0..=23))
        || !matches!(digits(&s[14..16]), Some(0..=59))
        || !matches!(digits(&s[17..19]), Some(0..=59))
    {
        return false;
    }
    let tail = &s[19..];
    let fraction = if let Some(prefix) = tail.strip_suffix('Z') {
        prefix
    } else if tail.len() >= 6 {
        let (prefix, zone) = tail.split_at(tail.len() - 6);
        if !matches!(zone.as_bytes()[0], b'+' | b'-') || zone.as_bytes()[3] != b':'
            || !matches!(digits(&zone[1..3]), Some(0..=23))
            || !matches!(digits(&zone[4..]), Some(0..=59))
        {
            return false;
        }
        prefix
    } else {
        return false;
    };
    fraction.is_empty() || fraction.strip_prefix('.')
        .is_some_and(|f| f.len() <= 9 && digits(f).is_some())
}

// Bound expansion from pretty-print indentation before allocating the full string.
struct Bounded(Vec<u8>);
impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.0.len() + buf.len() > MAX_BYTES * 2 {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

pub fn render(data: &[u8]) -> Result<Option<Vec<u8>>> {
    let Some(report) = checked_report(data)? else { return Ok(None) };
    let mut body = Bounded(Vec::new());
    serde_json::to_writer_pretty(&mut body, &report["content"])
        .map_err(|_| "report exceeds display limit")?;
    let raw = std::str::from_utf8(&body.0).map_err(|_| "invalid content")?;
    let mut html = String::from(r#"<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LASR / Private report</title>
<style>
body{background:#f6f6f2;color:#171818;max-width:1080px;margin:auto;padding:4vw;font:16px/1.5 system-ui,sans-serif}
header{border-top:3px solid;padding-top:.6rem;font:600 .86rem monospace;display:flex;justify-content:space-between;gap:1rem}
span{color:#a52f0a}h1{font-size:clamp(2.5rem,7vw,5rem);letter-spacing:-.06em;line-height:1;margin:.6em 0 .2em}
dl{border-block:2px solid;padding:1rem 0;display:grid;grid-template-columns:12em 1fr;gap:.6rem}
dd{margin:0;font:1rem/1.5 monospace;overflow-wrap:anywhere}dt{font-weight:600}
pre{padding:1rem;background:white;white-space:pre-wrap;overflow-wrap:anywhere;unicode-bidi:plaintext}
@media(max-width:680px){dl{display:block}dt:not(:first-child){margin-top:.6rem}}
</style><body><header>LASR / REVIEW <span>PRIVATE · LOCAL COPY</span></header>
<main><h1>Report review</h1><p>Content digest matches. Metadata, authorship and redaction completeness are unverified.</p><dl>"#);
    // Metadata strings have already passed narrow ASCII, enum and hex checks.
    for (label, key) in [
        ("Type", "artifact_type"), ("Finalized", "finalized_at"),
        ("Source SHA-256", "source_sha256"), ("Content SHA-256", "output_sha256"),
    ] {
        let value = report[key].as_str().ok_or("invalid report metadata")?;
        html.push_str(&format!("<dt>{label}</dt><dd>{value}</dd>"));
    }
    html.push_str(&format!("<dt>Redactions</dt><dd>{}</dd></dl>", report["redactions_applied"]));
    html.push_str("<h2>Content</h2><pre tabindex='0'>");
    for ch in raw.chars() {
        match ch {
            '&' => html.push_str("&amp;"),
            '<' => html.push_str("&lt;"),
            '>' => html.push_str("&gt;"),
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                html.push_str(&format!("\\u{:04x}", ch as u32));
            }
            _ => html.push(ch),
        }
    }
    html.push_str("</pre></main></body></html>");
    Ok(Some(html.into_bytes()))
}
