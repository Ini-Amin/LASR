//! Passive aggregates over two explicitly supported local defensive log formats.
//! No row export, URL following, model invocation, plug-ins, or command execution.
use crate::{evidence, parse, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, collections::{BTreeMap, BTreeSet, HashSet}, path::Path};

const MAX_ROWS: usize = 200_000;
const MAX_GROUPS: usize = 512;
const MAX_LINE: usize = 1024 * 1024;
const MAX_METRICS: usize = 8;

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Format { FlowCsv, MailJsonl }

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PredicateOp { Eq, Ne, In, Gt, Ge, Lt, Le, ContainsCi, WordCi }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Predicate { field: String, op: PredicateOp, value: Value }

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum MetricOp { Distinct, Sum, Mean, Min, Max, P95, Correlation }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metric { name: String, op: MetricOp, field: String, other: Option<String> }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format: Format,
    #[serde(default)]
    filters: Vec<Predicate>,
    #[serde(default)]
    group_by: Vec<String>,
    #[serde(default)]
    metrics: Vec<Metric>,
}

fn flow_numeric(field: &str) -> bool {
    // Fixed telemetry counters, never addresses, payloads, timestamps, or arbitrary columns.
    matches!(field, "Dst Port" | "Protocol" | "Flow Duration" | "Tot Fwd Pkts" |
        "Tot Bwd Pkts" | "TotLen Fwd Pkts" | "TotLen Bwd Pkts" |
        "Fwd Pkt Len Max" | "Fwd Pkt Len Min" | "Fwd Pkt Len Mean" | "Fwd Pkt Len Std" |
        "Bwd Pkt Len Max" | "Bwd Pkt Len Min" | "Bwd Pkt Len Mean" | "Bwd Pkt Len Std" |
        "Flow Byts/s" | "Flow Pkts/s" | "Flow IAT Mean" | "Flow IAT Std" |
        "Flow IAT Max" | "Flow IAT Min" | "Fwd IAT Tot" | "Fwd IAT Mean" |
        "Fwd IAT Std" | "Fwd IAT Max" | "Fwd IAT Min" | "Bwd IAT Tot" |
        "Bwd IAT Mean" | "Bwd IAT Std" | "Bwd IAT Max" | "Bwd IAT Min" |
        "Fwd PSH Flags" | "Bwd PSH Flags" | "Fwd URG Flags" | "Bwd URG Flags" |
        "FIN Flag Cnt" | "SYN Flag Cnt" | "RST Flag Cnt" | "PSH Flag Cnt" |
        "ACK Flag Cnt" | "URG Flag Cnt" | "ECE Flag Cnt" | "CWE Flag Count" |
        "Pkt Len Min" | "Pkt Len Max" | "Pkt Len Mean" | "Pkt Len Std" |
        "Pkt Len Var" | "Down/Up Ratio" | "Pkt Size Avg" | "Fwd Seg Size Avg" |
        "Bwd Seg Size Avg" | "Subflow Fwd Pkts" | "Subflow Bwd Pkts" |
        "Subflow Fwd Byts" | "Subflow Bwd Byts" | "Fwd Act Data Pkts")
}

fn numeric_field(format: Format, field: &str) -> bool {
    match format {
        Format::FlowCsv => flow_numeric(field),
        Format::MailJsonl => matches!(field, "body_length" | "reply_domain_diff"),
    }
}

fn group_field(format: Format, field: &str) -> bool {
    match format {
        Format::FlowCsv => matches!(field, "Label" | "Dst Port" | "Protocol"),
        Format::MailJsonl => matches!(field, "from_domain" | "reply_domain" | "x_mailer" | "reply_domain_diff"),
    }
}

fn distinct_field(format: Format, field: &str) -> bool {
    group_field(format, field) ||
        (format == Format::MailJsonl && field == "reply_to")
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if s.len() <= 256 && !s.chars().any(char::is_control) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "1" } else { "0" }.to_owned()),
        _ => None,
    }
}
fn number(s: &str) -> Option<f64> { s.trim().parse::<f64>().ok().filter(|v| v.is_finite()) }

fn validate(r: &Request) -> Result<()> {
    if r.filters.len() > 8 || r.group_by.len() > 2 || r.metrics.len() > MAX_METRICS {
        return Err("too many filters, groups or metrics");
    }
    let mut seen = BTreeSet::new();
    for f in &r.group_by {
        if !group_field(r.format, f) || !seen.insert(f) { return Err("unsupported or duplicate group field"); }
    }
    seen.clear();
    for m in &r.metrics {
        if m.name.is_empty() || m.name.len() > 32 ||
            !m.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') ||
            !seen.insert(&m.name) { return Err("invalid or duplicate metric name"); }
        if m.op == MetricOp::Distinct {
            if !distinct_field(r.format, &m.field) { return Err("unsupported distinct field"); }
        } else if !numeric_field(r.format, &m.field) { return Err("unsupported numeric field"); }
        if m.op == MetricOp::Correlation {
            if !m.other.as_deref().is_some_and(|f| numeric_field(r.format, f)) {
                return Err("correlation requires a second numeric field");
            }
        } else if m.other.is_some() { return Err("unexpected other field"); }
    }
    for f in &r.filters {
        let numeric = numeric_field(r.format, &f.field);
        let group = group_field(r.format, &f.field);
        let body = r.format == Format::MailJsonl && f.field == "body";
        let valid_scalar = |v: &Value| scalar(v).is_some_and(|s| !numeric || number(&s).is_some());
        let ok = match f.op {
            PredicateOp::Eq | PredicateOp::Ne => (numeric || group) && valid_scalar(&f.value),
            PredicateOp::In => (numeric || group) && f.value.as_array().is_some_and(|v|
                !v.is_empty() && v.len() <= 128 && v.iter().all(valid_scalar)),
            PredicateOp::Gt | PredicateOp::Ge | PredicateOp::Lt | PredicateOp::Le =>
                numeric && scalar(&f.value).and_then(|v| number(&v)).is_some(),
            PredicateOp::ContainsCi =>
                (body || group) && f.value.as_str().is_some_and(|v|
                    (3..=80).contains(&v.len()) && !v.chars().any(char::is_control)),
            PredicateOp::WordCi =>
                body && f.value.as_str().is_some_and(|v|
                    (3..=80).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric())),
        };
        if !ok { return Err("unsupported filter or invalid filter value"); }
    }
    Ok(())
}

fn domain(value: &str) -> Option<&str> {
    // A domain is a category only; never return an address or URL.
    if value.is_empty() || value.len() > 253 || !value.contains('.') ||
        !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
        None
    } else { Some(value) }
}

enum Row<'a> {
    Flow(&'a csv::StringRecord, &'a csv::StringRecord),
    Mail(&'a Value),
}

impl<'a> Row<'a> {
    fn text(&self, field: &str) -> Option<Cow<'_, str>> {
        match self {
            Row::Flow(headers, row) => headers.iter().position(|x| x == field)
                .and_then(|i| row.get(i)).map(Cow::Borrowed),
            Row::Mail(v) => {
                let get = |key| v.get(key).and_then(Value::as_str);
                let reply = || get("reply_to").and_then(|s| s.rsplit_once('@')).and_then(|(_, d)| domain(d));
                match field {
                    "reply_domain" => reply().map(Cow::Borrowed),
                    "reply_domain_diff" => Some(Cow::Borrowed(
                        if reply()?.eq_ignore_ascii_case(domain(get("from_domain")?)?) { "0" } else { "1" })),
                    "body_length" => get("body").map(|x| Cow::Owned(x.chars().count().to_string())),
                    "from_domain" => get("from_domain").and_then(domain).map(Cow::Borrowed),
                    "reply_to" | "body" | "x_mailer" => get(field).map(Cow::Borrowed),
                    _ => None,
                }
            }
        }
    }

    fn numeric(&self, field: &str) -> Option<f64> { self.text(field).and_then(|v| number(v.as_ref())) }
}

fn matches_filter(row: &Row<'_>, f: &Predicate, format: Format) -> bool {
    let Some(value) = row.text(&f.field) else { return false; };
    let equals = |other: &Value| -> bool {
        let Some(s) = scalar(other) else { return false; };
        if numeric_field(format, &f.field) {
            match (number(&value), number(&s)) { (Some(a), Some(b)) => a == b, _ => false }
        } else { value.as_ref() == s }
    };
    match f.op {
        PredicateOp::Eq => equals(&f.value),
        PredicateOp::Ne => {
            if numeric_field(format, &f.field) && number(&value).is_none() { false } else { !equals(&f.value) }
        }
        PredicateOp::In => f.value.as_array().is_some_and(|v| v.iter().any(equals)),
        PredicateOp::Gt | PredicateOp::Ge | PredicateOp::Lt | PredicateOp::Le => {
            let Some(a) = number(&value) else { return false; };
            let Some(b) = scalar(&f.value).and_then(|v| number(&v)) else { return false; };
            match f.op { PredicateOp::Gt => a > b, PredicateOp::Ge => a >= b,
                PredicateOp::Lt => a < b, PredicateOp::Le => a <= b, _ => false }
        }
        PredicateOp::ContainsCi => value.to_ascii_lowercase().contains(
            &f.value.as_str().unwrap_or("").to_ascii_lowercase()),
        PredicateOp::WordCi => value.split(|c: char| !c.is_ascii_alphanumeric()).any(
            |w| w.eq_ignore_ascii_case(f.value.as_str().unwrap_or(""))),
    }
}

// Group keys are bounded metadata; reject untrusted multiline values or
// arbitrary field contents. Never publish raw address, subject, or body.
fn group_key(row: &Row<'_>, field: &str) -> String {
    let Some(v) = row.text(field) else { return "<missing>".into(); };
    if matches!(field, "from_domain" | "reply_domain") {
        return domain(&v).filter(|s| !crate::privacy::risky_text(s))
            .map(str::to_ascii_lowercase).unwrap_or_else(|| "<redacted>".into());
    }
    if v.len() > 96 || v.is_empty() ||
        !v.bytes().all(|b| b.is_ascii_alphanumeric() || b" .,_-+()/".contains(&b)) ||
        crate::privacy::sensitive(v.as_ref()) || crate::privacy::risky_text(v.as_ref()) {
        "<redacted>".into()
    } else { v.into_owned() }
}

#[derive(Default)]
struct State {
    n: usize, sum: f64, min: Option<f64>, max: Option<f64>,
    values: Vec<f64>, distinct: HashSet<[u8; 32]>,
    mx: f64, my: f64, xx: f64, yy: f64, xy: f64,
}
impl State {
    fn push(&mut self, row: &Row<'_>, m: &Metric) {
        if m.op == MetricOp::Distinct {
            if let Some(v) = row.text(&m.field) {
                self.n += 1;
                // Keep only a digest of each distinct value, including reply addresses.
                self.distinct.insert(Sha256::digest(v.as_bytes()).into());
            }
            return;
        }
        let Some(x) = row.numeric(&m.field) else { return; };
        if m.op == MetricOp::Correlation {
            let Some(y) = m.other.as_deref().and_then(|f| row.numeric(f)) else { return; };
            self.n += 1;
            let dx = x - self.mx;
            let dy = y - self.my;
            self.mx += dx / self.n as f64;
            self.my += dy / self.n as f64;
            self.xx += dx * (x - self.mx);
            self.yy += dy * (y - self.my);
            self.xy += dx * (y - self.my);
        } else {
            self.n += 1;
            self.sum += x;
            self.min = Some(self.min.map_or(x, |a| a.min(x)));
            self.max = Some(self.max.map_or(x, |a| a.max(x)));
            if m.op == MetricOp::P95 { self.values.push(x); }
        }
    }
    fn finish(mut self, op: MetricOp) -> Value {
        let value = if op == MetricOp::Distinct {
            json!(self.distinct.len())
        } else if self.n == 0 {
            Value::Null
        } else {
            let n = match op {
                MetricOp::Distinct => unreachable!(),
                MetricOp::Sum => Some(self.sum),
                MetricOp::Mean => Some(self.sum / self.n as f64),
                MetricOp::Min => self.min,
                MetricOp::Max => self.max,
                MetricOp::P95 => {
                    self.values.sort_by(|a, b| a.total_cmp(b));
                    let f = (self.values.len() - 1) as f64 * 0.95;
                    let lo = f.floor() as usize;
                    let hi = f.ceil() as usize;
                    Some(self.values[lo] + (self.values[hi] - self.values[lo]) * (f - lo as f64))
                }
                MetricOp::Correlation if self.n > 1 && self.xx > 0.0 && self.yy > 0.0 => {
                    let denom = self.xx.sqrt() * self.yy.sqrt();
                    if denom.is_finite() && self.xy.is_finite() {
                        Some((self.xy / denom).clamp(-1.0, 1.0))
                    } else { None }
                }
                MetricOp::Correlation => None,
            };
            n.filter(|n| n.is_finite()).map_or(Value::Null, |n| json!(n))
        };
        json!({"valid_count": self.n, "value": value})
    }
}

struct Group { count: usize, stats: Vec<State> }
impl Group {
    fn new(r: &Request) -> Self {
        Self { count: 0, stats: r.metrics.iter().map(|_| State::default()).collect() }
    }
    fn push(&mut self, row: &Row<'_>, r: &Request) {
        self.count += 1;
        for (s, m) in self.stats.iter_mut().zip(r.metrics.iter()) { s.push(row, m); }
    }
}

struct Scan<'a> {
    req: &'a Request, total: usize, matched: usize, groups: BTreeMap<Vec<String>, Group>
}
impl<'a> Scan<'a> {
    fn new(r: &'a Request) -> Self {
        let mut groups = BTreeMap::new();
        if r.group_by.is_empty() { groups.insert(Vec::new(), Group::new(r)); }
        Self { req: r, total: 0, matched: 0, groups }
    }
    fn push(&mut self, row: &Row<'_>) -> Result<()> {
        self.total += 1;
        if self.total > MAX_ROWS { return Err("too many evidence records"); }
        if !self.req.filters.iter().all(|f| matches_filter(row, f, self.req.format)) { return Ok(()); }
        self.matched += 1;
        let key: Vec<String> = self.req.group_by.iter().map(|f| group_key(row, f)).collect();
        if self.groups.len() >= MAX_GROUPS && !self.groups.contains_key(&key) { return Err("too many aggregate groups"); }
        self.groups.entry(key).or_insert_with(|| Group::new(self.req)).push(row, self.req);
        Ok(())
    }
    fn finish(self, field_count: usize, size: usize, digest: &str) -> Value {
        let r = self.req;
        let mut groups: Vec<_> = self.groups.into_iter().map(|(key, g)| {
            let metrics: BTreeMap<_, _> = r.metrics.iter().zip(g.stats).map(|(m, s)|
                (m.name.clone(), s.finish(m.op))).collect();
            json!({"key":key,"count":g.count,"metrics":metrics})
        }).collect();
        groups.sort_by(|a, b| b["count"].as_u64().cmp(&a["count"].as_u64()).then_with(||
            a["key"].to_string().cmp(&b["key"].to_string())));
        json!({"sha256":digest,"byte_length":size,"rows_total":self.total,"rows_matched":self.matched,
            "field_count":field_count,"group_by":r.group_by,"groups":groups})
    }
}

fn validate_headers(headers: &csv::StringRecord, req: &Request) -> Result<()> {
    if headers.is_empty() || headers.len() > 256 ||
        headers.iter().collect::<BTreeSet<_>>().len() != headers.len() {
        return Err("invalid or duplicate CSV headers");
    }
    for field in req.filters.iter().map(|f| f.field.as_str())
        .chain(req.group_by.iter().map(String::as_str))
        .chain(req.metrics.iter().flat_map(|m| std::iter::once(m.field.as_str()).chain(m.other.as_deref()))) {
        if !headers.iter().any(|h| h == field) { return Err("requested CSV field not present"); }
    }
    Ok(())
}

pub fn aggregate(path: &Path, expected: &str, request: &[u8]) -> Result<Option<Value>> {
    let r:Request = serde_json::from_value(parse(request)?).map_err(|_| "invalid telemetry request")?;
    validate(&r)?;
    // Authenticate the exact immutable bytes used for aggregation. Unlike
    // verify/preview, this is a bounded in-memory snapshot (max 64 MiB).
    let Some(snapshot) = evidence::scan(path, expected, evidence::MAX_EVIDENCE_BYTES)? else { return Ok(None); };
    let mut scan = Scan::new(&r);
    let field_count = match r.format {
        Format::FlowCsv => {
            let mut csv = csv::ReaderBuilder::new().flexible(false).from_reader(snapshot.bytes.as_slice());
            let headers = csv.headers().map_err(|_| "invalid CSV header")?.clone();
            validate_headers(&headers, &r)?;
            for record in csv.records() {
                let record = record.map_err(|_| "malformed CSV evidence")?;
                if record.as_slice().len() > MAX_LINE { return Err("CSV record exceeds 1 MiB"); }
                scan.push(&Row::Flow(&headers, &record))?;
            }
            headers.len()
        }
        Format::MailJsonl => {
            let text = std::str::from_utf8(&snapshot.bytes).map_err(|_| "mailbox must be UTF-8 JSONL")?;
            let mut fields = 0;
            for line in text.lines() {
                if line.trim().is_empty() { continue; }
                if line.len() > MAX_LINE { return Err("JSONL record exceeds 1 MiB"); }
                let record = parse(line.as_bytes())?;
                let object = record.as_object().ok_or("mailbox record must be an object")?;
                for field in ["from_domain","reply_to","x_mailer","body"] {
                    if !object.get(field).is_some_and(Value::is_string) { return Err("invalid mailbox metadata"); }
                }
                if fields == 0 { fields = object.len(); }
                else if fields != object.len() { return Err("inconsistent mailbox schema"); }
                scan.push(&Row::Mail(&record))?;
            }
            fields
        }
    };
    Ok(Some(scan.finish(field_count, snapshot.len, expected)))
}
