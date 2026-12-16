#![forbid(unsafe_code)]
mod dashboard;
mod export;

use lasr_review::{manifest, read_local, release, summarize, verify_evidence, verify_report, Result};
use std::{env, path::Path, process::ExitCode};

fn run() -> Result<bool> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match (args.first().and_then(|a| a.to_str()), args.len()) {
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
            let data = read_local(Path::new(&args[1]))?;
            let Some(preview) = lasr_review::privacy::preview(&data, expected, limit)? else {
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
            let matched = verify_evidence(&read_local(Path::new(&args[1]))?, expected)?;
            println!("Evidence digest {}.", if matched {"matches"} else {"does not match"});
            Ok(matched)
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
        _ => Err("usage: lasr-review ui | release-gate ROOT | create-manifest REQUEST DEST.json | verify-manifest FILE | verify-report FILE | verify-evidence FILE SHA256 | summarize-defense FILE | dashboard-defense FILE | preview-evidence FILE SHA256 [LIMIT] | finalize KIND SOURCE DEST.json | render-report FILE DEST.html"),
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
