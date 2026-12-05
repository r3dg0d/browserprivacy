//! Safe file output for `suggest --output`.

use anyhow::{bail, Context, Result};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Canonical form of `p`, resolving the parent when `p` does not exist yet.
pub fn canonical_target(p: &Path) -> Result<PathBuf> {
    let parent = p
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = p.file_name().context("output path has no file name")?;
    let parent = fs::canonicalize(parent)
        .with_context(|| format!("output directory {} does not exist", parent.display()))?;
    Ok(parent.join(name))
}

/// Refuse to write inside any of `forbidden` (browser profile roots).
pub fn ensure_outside(target: &Path, forbidden: &[PathBuf]) -> Result<()> {
    for f in forbidden {
        let f = fs::canonicalize(f).unwrap_or_else(|_| f.clone());
        if target.starts_with(&f) {
            bail!(
                "refusing to write into a browser profile directory ({}); browserprivacy never modifies profiles — write elsewhere and copy the file yourself",
                f.display()
            );
        }
    }
    Ok(())
}

/// Atomically write `data` (mode 0600): O_EXCL|O_NOFOLLOW temp file in the
/// target directory, fsync, rename, fsync the directory. Refuses to replace
/// an existing file unless `overwrite`, and never replaces a symlink or a
/// non-regular file.
pub fn atomic_write(target: &Path, data: &[u8], overwrite: bool) -> Result<()> {
    match fs::symlink_metadata(target) {
        Ok(m) if !m.file_type().is_file() => {
            bail!("{} exists and is not a regular file", target.display())
        }
        Ok(_) if !overwrite => bail!(
            "{} already exists; pass --force to replace it",
            target.display()
        ),
        _ => {}
    }
    let dir = target.parent().context("no parent directory")?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = dir.join(format!(
        ".browserprivacy-{}-{nanos:x}.tmp",
        std::process::id()
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    let res = (|| -> Result<()> {
        f.write_all(data)?;
        f.sync_all()?;
        fs::rename(&tmp, target)?;
        fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn writes_0600_and_refuses_overwrite_and_symlinks() {
        let d = tempfile::tempdir().unwrap();
        let t = d.path().join("out.json");
        atomic_write(&t, b"{}", false).unwrap();
        assert_eq!(fs::read(&t).unwrap(), b"{}");
        assert_eq!(
            fs::metadata(&t).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(atomic_write(&t, b"x", false).is_err());
        atomic_write(&t, b"y", true).unwrap();
        let l = d.path().join("link");
        std::os::unix::fs::symlink(&t, &l).unwrap();
        assert!(atomic_write(&l, b"z", true).is_err());
        assert_eq!(fs::read(&t).unwrap(), b"y");
    }

    #[test]
    fn refuses_profile_dirs() {
        let d = tempfile::tempdir().unwrap();
        let prof = d.path().join("profile");
        fs::create_dir(&prof).unwrap();
        let t = canonical_target(&prof.join("user.js")).unwrap();
        assert!(ensure_outside(&t, std::slice::from_ref(&prof)).is_err());
        let ok = canonical_target(&d.path().join("user.js")).unwrap();
        assert!(ensure_outside(&ok, &[prof]).is_ok());
    }
}
