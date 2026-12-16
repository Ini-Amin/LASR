//! Linux-only, no-clobber publication in an existing private directory.
//! Requires procfs and operator control of all ancestors.
use lasr_review::Result;
use std::path::Path;

#[cfg(not(target_os = "linux"))]
pub fn publish(_: &Path, _: &[u8], _: &str) -> Result<()> {
    Err("private export requires Linux with procfs")
}

#[cfg(target_os = "linux")]
pub fn publish(path: &Path, data: &[u8], extension: &str) -> Result<()> {
    use std::fs::{self, File, OpenOptions, Permissions};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::PathBuf;

    if path.extension().and_then(|e| e.to_str()) != Some(extension)
        || path.as_os_str().as_encoded_bytes().ends_with(b"/")
    {
        return Err("invalid destination extension");
    }
    let name = path.file_name().ok_or("invalid destination")?;
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let info = fs::symlink_metadata(parent).map_err(|_| "missing directory")?;
    if !info.is_dir() {
        return Err("expected a real directory");
    }
    let dir = File::open(parent).map_err(|_| "cannot open directory")?;
    let meta = dir.metadata().map_err(|_| "cannot check directory")?;
    let uid = fs::read_to_string("/proc/self/status").ok()
        .and_then(|s| s.lines().find_map(|line| {
            line.strip_prefix("Uid:")?.split_whitespace().nth(1)?.parse::<u32>().ok()
        })).ok_or("cannot verify effective uid")?;
    if (info.dev(), info.ino()) != (meta.dev(), meta.ino())
        || meta.uid() != uid || meta.mode() & 0o077 != 0
    {
        return Err("expected an owner-only directory");
    }
    // Resolve both names relative to the same open directory, even after a rename.
    let base = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
    let dest = base.join(name);
    let tmp = base.join(format!(".lasr-{}-{}.tmp", std::process::id(), dir.as_raw_fd()));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600)
        .open(&tmp).map_err(|_| "cannot create private temporary file")?;
    let result = (|| -> Result<()> {
        file.set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| "cannot set private file mode")?;
        file.write_all(data).and_then(|_| file.sync_all())
            .map_err(|_| "cannot persist report")?;
        fs::hard_link(&tmp, dest).map_err(|_| "cannot publish a new report")?;
        Ok(())
    })();
    fs::remove_file(&tmp).map_err(|_| "check private directory for residual temporary file")?;
    result?;
    dir.sync_all().map_err(|_| "report published but directory sync failed")
}
