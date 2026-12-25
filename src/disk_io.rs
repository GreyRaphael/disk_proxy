use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

const SMB_MAX_RETRIES: u32 = 8;
const SMB_RETRY_BASE_MS: u64 = 5;
const SMB_RETRY_MAX_MS: u64 = 50;
const MAX_TMP_NAME_ATTEMPTS: u32 = 16;

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Return the zone root directory: `<root>/<namespace>/<zone>`.
pub fn zone_dir(root: &Path, namespace: &str, zone: &str) -> PathBuf {
    root.join(namespace).join(zone)
}

/// Return the session metadata file path: `<zone_dir>/session.json`.
pub fn session_meta_path(zone_dir: &Path) -> PathBuf {
    zone_dir.join("session.json")
}

/// Return the Host-exclusive heartbeat file path: `<zone_dir>/hb_host.json`.
pub fn host_heartbeat_path(zone_dir: &Path) -> PathBuf {
    zone_dir.join("hb_host.json")
}

/// Return the Peer-exclusive heartbeat file path: `<zone_dir>/hb_peer.json`.
pub fn peer_heartbeat_path(zone_dir: &Path) -> PathBuf {
    zone_dir.join("hb_peer.json")
}

/// Return the generation spool directory: `<zone_dir>/g<session_gen>`.
pub fn gen_dir(zone_dir: &Path, session_gen: u64) -> PathBuf {
    zone_dir.join(format!("g{session_gen}"))
}

/// Return the Host-to-Peer spool directory: `<zone_dir>/g<session_gen>/h2p`.
pub fn h2p_dir(zone_dir: &Path, session_gen: u64) -> PathBuf {
    gen_dir(zone_dir, session_gen).join("h2p")
}

/// Return the Peer-to-Host spool directory: `<zone_dir>/g<session_gen>/p2h`.
pub fn p2h_dir(zone_dir: &Path, session_gen: u64) -> PathBuf {
    gen_dir(zone_dir, session_gen).join("p2h")
}

#[cfg(windows)]
fn is_retryable_win32_error(err: &io::Error) -> bool {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION,
    };
    err.raw_os_error().is_some_and(|code| {
        let code = code as u32;
        code == ERROR_SHARING_VIOLATION
            || code == ERROR_LOCK_VIOLATION
            || code == ERROR_ACCESS_DENIED
    })
}

#[cfg(not(windows))]
fn is_retryable_win32_error(_err: &io::Error) -> bool {
    false
}

/// Return true if `err` represents a transient SMB/filesystem sharing or lock contention error.
fn is_retryable_smb_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::Interrupted | io::ErrorKind::ResourceBusy
    ) || is_retryable_win32_error(err)
}

/// Execute `op` with bounded exponential backoff retries on transient SMB contention errors.
fn retry_smb<T, F>(mut op: F) -> io::Result<T>
where
    F: FnMut() -> io::Result<T>,
{
    let mut attempt = 0u32;
    loop {
        match op() {
            Ok(val) => return Ok(val),
            Err(err) if attempt < SMB_MAX_RETRIES && is_retryable_smb_error(&err) => {
                let shift = attempt.min(4);
                let delay_ms = (SMB_RETRY_BASE_MS << shift).min(SMB_RETRY_MAX_MS);
                thread::sleep(Duration::from_millis(delay_ms));
                attempt += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Atomically publish `data` to `target` using a unique sibling `.tmp` file.
///
/// Writes to a sibling `.tmp` file in the same directory, flushes and closes the file handle
/// before renaming into `target`, retries transient SMB sharing/permission errors during rename,
/// and cleans up the `.tmp` file on failure.
pub fn write_atomic(target: &Path, data: &[u8]) -> io::Result<()> {
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target path has no file name"))?;
    let pid = std::process::id();

    let (tmp_path, mut file) = {
        let mut created = None;
        for _ in 0..MAX_TMP_NAME_ATTEMPTS {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!("{file_name}.{pid}.{seq}.tmp"));
            match retry_smb(|| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&candidate)
            }) {
                Ok(f) => {
                    created = Some((candidate, f));
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        created.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("failed to allocate unique temp file for '{}'", target.display()),
            )
        })?
    };

    let write_res = (|| -> io::Result<()> {
        file.write_all(data)?;
        file.flush()?;
        Ok(())
    })();

    // Explicitly close the file handle before renaming (mandatory on Windows/SMB).
    drop(file);

    if let Err(err) = write_res {
        let _ = remove_file_ignore_not_found(&tmp_path);
        return Err(err);
    }

    if let Err(err) = retry_smb(|| fs::rename(&tmp_path, target)) {
        let _ = remove_file_ignore_not_found(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Read an entire file with bounded short retries on transient SMB sharing/permission errors.
///
/// `NotFound` is never retried and is returned immediately.
pub fn read_file_retry(path: &Path) -> io::Result<Vec<u8>> {
    retry_smb(|| fs::read(path))
}

/// Remove a file with bounded short retries on transient SMB errors, treating `NotFound` as `Ok(())`.
pub fn remove_file_ignore_not_found(path: &Path) -> io::Result<()> {
    match retry_smb(|| fs::remove_file(path)) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Parse a canonical generation directory name `g<n>` into its `u64` generation.
fn parse_gen_dir_name(name: &str) -> Option<u64> {
    let digits = name.strip_prefix('g')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let gen_num = digits.parse::<u64>().ok()?;
    // Reject non-canonical names like `g01`.
    if format!("g{gen_num}") != name {
        return None;
    }
    Some(gen_num)
}

/// Remove stale `g<n>` generation directories (`n != keep_gen`) and stray `.tmp` files under `zone_dir`.
///
/// Returns the number of entries removed. Individual locked entries are logged and skipped
/// gracefully so stale handles on a remote SMB node do not block Host startup or takeover.
pub fn cleanup_stale_gen_dirs(zone_dir: &Path, keep_gen: u64) -> io::Result<usize> {
    let entries = match fs::read_dir(zone_dir) {
        Ok(rd) => rd,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(err),
    };

    let mut removed = 0usize;
    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                log::warn!(
                    "cleanup_stale_gen_dirs: failed to read entry in '{}': {err}",
                    zone_dir.display()
                );
                continue;
            }
        };

        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };

        if ft.is_dir() {
            if let Some(gen_num) = parse_gen_dir_name(name)
                && gen_num != keep_gen
            {
                match retry_smb(|| fs::remove_dir_all(&path)) {
                    Ok(()) => removed += 1,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        log::warn!(
                            "cleanup_stale_gen_dirs: failed to remove stale dir '{}': {err}",
                            path.display()
                        );
                    }
                }
            }
        } else if ft.is_file() && name.ends_with(".tmp") {
            match retry_smb(|| fs::remove_file(&path)) {
                Ok(()) => removed += 1,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    log::warn!(
                        "cleanup_stale_gen_dirs: failed to remove stray temp file '{}': {err}",
                        path.display()
                    );
                }
            }
        }
    }

    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "disk_proxy_{prefix}_{}_{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_path_helpers() {
        let root = Path::new("/nas/share");
        let zd = zone_dir(root, "prod", "zone_a");
        assert_eq!(zd, PathBuf::from("/nas/share/prod/zone_a"));
        assert_eq!(
            session_meta_path(&zd),
            PathBuf::from("/nas/share/prod/zone_a/session.json")
        );
        assert_eq!(
            host_heartbeat_path(&zd),
            PathBuf::from("/nas/share/prod/zone_a/hb_host.json")
        );
        assert_eq!(
            peer_heartbeat_path(&zd),
            PathBuf::from("/nas/share/prod/zone_a/hb_peer.json")
        );
        assert_eq!(
            gen_dir(&zd, 42),
            PathBuf::from("/nas/share/prod/zone_a/g42")
        );
        assert_eq!(
            h2p_dir(&zd, 42),
            PathBuf::from("/nas/share/prod/zone_a/g42/h2p")
        );
        assert_eq!(
            p2h_dir(&zd, 42),
            PathBuf::from("/nas/share/prod/zone_a/g42/p2h")
        );
    }

    #[test]
    fn test_write_atomic_create_overwrite_and_no_leftover_tmp() {
        let tmp = TempDir::new("io_atomic");
        let target = tmp.path().join("session.json");

        write_atomic(&target, b"{\"gen\":1}").unwrap();
        assert_eq!(read_file_retry(&target).unwrap(), b"{\"gen\":1}");

        // Overwrite existing file atomically.
        write_atomic(&target, b"{\"gen\":2,\"status\":1}").unwrap();
        assert_eq!(
            read_file_retry(&target).unwrap(),
            b"{\"gen\":2,\"status\":1}"
        );

        // No leftover `.tmp` files in directory.
        let leftover_tmps: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_tmps.is_empty(), "leftover tmp files: {leftover_tmps:?}");
    }

    #[test]
    fn test_write_atomic_cleans_tmp_on_rename_failure() {
        let tmp = TempDir::new("io_atomic_fail");
        // Replacing a non-empty directory with a regular file fails on both Unix and Windows.
        let target_dir = tmp.path().join("occupied_dir");
        fs::create_dir_all(&target_dir).unwrap();
        fs::write(target_dir.join("inner.txt"), b"x").unwrap();

        assert!(write_atomic(&target_dir, b"payload").is_err());

        let leftover_tmps: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "tmp file must be cleaned up on failure"
        );
    }

    #[test]
    fn test_remove_file_ignore_not_found_and_read_not_found() {
        let tmp = TempDir::new("io_remove");
        let missing = tmp.path().join("does_not_exist.bin");

        assert!(remove_file_ignore_not_found(&missing).is_ok());
        assert_eq!(
            read_file_retry(&missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );

        let present = tmp.path().join("present.bin");
        write_atomic(&present, b"abc").unwrap();
        assert!(present.exists());
        remove_file_ignore_not_found(&present).unwrap();
        assert!(!present.exists());
        // Calling a second time is idempotent.
        remove_file_ignore_not_found(&present).unwrap();
    }

    #[test]
    fn test_cleanup_stale_gen_dirs_and_stray_tmps() {
        let tmp = TempDir::new("io_cleanup");
        let zd = tmp.path();

        // Create stale generations, kept generation, unrelated dir, stray tmp, and metadata files.
        fs::create_dir_all(h2p_dir(zd, 1)).unwrap();
        fs::write(h2p_dir(zd, 1).join("d_0000000000000001.bin"), b"old1").unwrap();
        fs::create_dir_all(p2h_dir(zd, 2)).unwrap();
        fs::create_dir_all(h2p_dir(zd, 3)).unwrap();
        fs::write(h2p_dir(zd, 3).join("d_0000000000000001.bin"), b"keep").unwrap();
        fs::create_dir_all(zd.join("g_custom")).unwrap();
        fs::create_dir_all(zd.join("g01")).unwrap();
        fs::write(zd.join("session.json"), b"{}").unwrap();
        fs::write(zd.join("session.json.99.1.tmp"), b"stray").unwrap();

        let removed = cleanup_stale_gen_dirs(zd, 3).unwrap();
        assert_eq!(removed, 3, "should remove g1, g2, and stray .tmp");

        assert!(!gen_dir(zd, 1).exists());
        assert!(!gen_dir(zd, 2).exists());
        assert!(gen_dir(zd, 3).exists());
        assert!(h2p_dir(zd, 3).join("d_0000000000000001.bin").exists());
        assert!(zd.join("g_custom").exists());
        assert!(zd.join("g01").exists());
        assert!(zd.join("session.json").exists());
        assert!(!zd.join("session.json.99.1.tmp").exists());

        // Non-existent zone_dir returns Ok(0).
        assert_eq!(cleanup_stale_gen_dirs(&zd.join("missing"), 1).unwrap(), 0);
    }

    #[test]
    fn test_retry_smb_retries_transient_permission_denied() {
        let mut calls = 0u32;
        let result = retry_smb(|| {
            calls += 1;
            if calls < 3 {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "simulated SMB sharing violation",
                ))
            } else {
                Ok(42)
            }
        });
        assert_eq!(result.unwrap(), 42);
        assert_eq!(calls, 3);
    }
}
