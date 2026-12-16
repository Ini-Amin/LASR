#![forbid(unsafe_code)]
mod dashboard;
mod export;

use lasr_review::{summarize, verify_evidence, verify_report, Result, MAX_BYTES};
use std::{env, fs, io::Read, path::Path, process::ExitCode};

fn read_local(path: &Path) -> Result<Vec<u8>> {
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

fn run() -> Result<bool> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match (args.first().and_then(|a| a.to_str()), args.len()) {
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
        _ => Err("usage: lasr-review ui | verify-report FILE | verify-evidence FILE SHA256 | summarize-defense FILE | dashboard-defense FILE | preview-evidence FILE SHA256 [LIMIT] | finalize KIND SOURCE DEST.json | render-report FILE DEST.html"),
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
