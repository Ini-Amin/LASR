#![forbid(unsafe_code)]
mod dashboard;
mod export;

use lasr_review::{evidence, manifest, read_local, release, summarize, telemetry, verify_report, Result};
use std::{env, path::Path, process::ExitCode};

const USAGE: &str = "usage: lasr-review ui | release-gate ROOT | create-manifest REQUEST DEST.json | verify-manifest FILE | verify-report FILE | verify-evidence FILE SHA256 | summarize-defense FILE | dashboard-defense FILE | preview-evidence FILE SHA256 [LIMIT] | review-telemetry FILE SHA256 REQUEST.json | finalize KIND SOURCE DEST.json | render-report FILE DEST.html";

const TELEMETRY_HELP: &str = r#"Offline telemetry review (no command execution or network access):
  review-telemetry FILE SHA256 REQUEST.json
  Request: {"format":"flow_csv", "filters":[], "group_by":[], "metrics":[]}
  format: flow_csv (network flow CSV) or mail_jsonl (mail metadata JSONL).
  Omitted filters/group_by/metrics default to empty. Output always includes
  rows_total, rows_matched, field_count, groups with key/count/metrics.
  Example filter: {"field":"Label","op":"eq","value":"Benign"}
  Predicates (AND): eq, ne, in (array), gt, ge, lt, le, contains_ci, word_ci.
  Example metric: {"name":"average","op":"mean","field":"Tot Fwd Pkts"}
  Metrics: distinct, sum, mean, min, max, p95 (linear), correlation (requires other).
  Group fields for flow_csv: Label, Dst Port, Protocol. Numeric metrics support
  standard flow counters (duration, packets, bytes, rate, length, flags, IAT).
  Group fields for mail_jsonl: from_domain, reply_domain, x_mailer, reply_domain_diff.
  Numeric mail fields: body_length (characters), reply_domain_diff (0 or 1).
  reply_to supports distinct counts only. body supports literal contains_ci or word_ci
  filters only; raw addresses, subjects and content are not emitted by telemetry.
  Limits: evidence <=64 MiB, preview <=16 KiB, <=200000 rows, <=512 groups,
  <=8 filters, <=2 group fields, <=8 metrics. Missing/nonfinite numeric values are
  excluded; valid_count is reported. Reports and requests retain the 4 MiB limit.
  All evidence is SHA-256 verified before any preview or aggregate is published.
"#;

fn run() -> Result<bool> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match (args.first().and_then(|a| a.to_str()), args.len()) {
        (Some("--help" | "-h" | "help"), 1) => {
            println!("{USAGE}\n{TELEMETRY_HELP}");
            Ok(true)
        }
        (Some("release-gate"), 2) => {
            let gate = release::validate(Path::new(&args[1]))?;
            println!("{}", serde_json::to_string_pretty(&gate).map_err(|_| "cannot encode gate result")?);
            Ok(gate.valid)
        }
        (Some("verify-manifest"), 2) => {
            let valid = manifest::verify(&read_local(Path::new(&args[1]))?)?;
            println!("Manifest and configuration digests {}.", if valid { "match" } else { "do not match" });
            Ok(valid)
        }
        (Some("create-manifest"), 3) => {
            let bytes = manifest::create(&read_local(Path::new(&args[1]))?)?;
            export::publish(Path::new(&args[2]), &bytes, "json")?;
            Ok(true)
        }
        (Some("ui"), 1) => {
            use std::io::Write;
            std::io::stdout()
                .lock()
                .write_all(include_bytes!("../ui/index.html"))
                .map_err(|_| "cannot write the review app")?;
            Ok(true)
        }
        (Some("render-report"), 3) => {
            let data = read_local(Path::new(&args[1]))?;
            let Some(page) = lasr_review::viewer::render(&data)? else {
                return Ok(false);
            };
            export::publish(Path::new(&args[2]), &page, "html")?;
            Ok(true)
        }
        (Some("finalize"), 4) => {
            let kind = args[1].to_str().ok_or("invalid report type")?;
            let source = read_local(Path::new(&args[2]))?;
            let report = lasr_review::privacy::finalize(kind, &source)?;
            export::publish(Path::new(&args[3]), &report, "json")?;
            Ok(true)
        }
        (Some("preview-evidence"), 3 | 4) => {
            let expected = args[2].to_str().ok_or("invalid digest")?;
            let limit = match args.get(3) {
                None => 4096,
                Some(arg) => arg.to_str().and_then(|s| s.parse().ok()).ok_or("invalid limit")?,
            };
            let Some(preview) = evidence::preview_file(Path::new(&args[1]), expected, limit)? else {
                return Ok(false);
            };
            println!("{}", serde_json::to_string(&preview).map_err(|_| "unable to encode preview")?);
            Ok(true)
        }
        (Some("verify-report"), 2) => {
            let matched = verify_report(&read_local(Path::new(&args[1]))?)?;
            println!("Output digest {}. Author and source not verified.", if matched {"matches"} else {"does not match"});
            Ok(matched)
        }
        (Some("verify-evidence"), 3) => {
            let expected = args[2].to_str().ok_or("invalid digest")?;
            let matched = evidence::verify_file(Path::new(&args[1]), expected)?;
            println!("Evidence digest {}.", if matched {"matches"} else {"does not match"});
            Ok(matched)
        }
        (Some("review-telemetry"), 4) => {
            let expected = args[2].to_str().ok_or("invalid digest")?;
            let request = read_local(Path::new(&args[3]))?;
            let Some(report) = telemetry::aggregate(Path::new(&args[1]), expected, &request)? else {
                return Ok(false);
            };
            println!("{}", serde_json::to_string_pretty(&report).map_err(|_| "unable to encode telemetry aggregates")?);
            Ok(true)
        }
        (Some("dashboard-defense"), 2) => {
            let result = summarize(&read_local(Path::new(&args[1]))?)?;
            println!("{}", dashboard::render(&result));
            Ok(true)
        }
        (Some("summarize-defense"), 2) => {
            let result = summarize(&read_local(Path::new(&args[1]))?)?;
            println!("{}", serde_json::to_string_pretty(&result).map_err(|_| "unable to serialize summary")?);
            Ok(true)
        }
        _ => Err(USAGE),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}
