use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use crate::disk_transport::BatchKind;
use crate::protocol::{
    BATCH_HEADER_LEN, MAX_BATCH_PAYLOAD_LEN, PROTOCOL_MAGIC, PROTOCOL_VERSION, crc32_ieee,
    crc32_ieee_update,
};

const SMB_MAX_RETRIES: u32 = 8;
const SMB_RETRY_BASE_MS: u64 = 5;
const SMB_RETRY_MAX_MS: u64 = 50;
const MAX_TMP_NAME_ATTEMPTS: u32 = 16;

const META_MAGIC: [u8; 8] = *b"DSKMETA1";
const META_HEADER_LEN: usize = 16;
const META_INITIAL_PROBE_LEN: usize = 4096;
const MAX_FRAMED_META_PAYLOAD: usize = 1024 * 1024;
const META_READ_MAX_RETRIES: u32 = 6;
const META_READ_RETRY_MS: u64 = 5;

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

/// Return the Slot-mode root directory: `<zone_dir>/slots`.
pub fn slot_root_dir(zone_dir: &Path) -> PathBuf {
    zone_dir.join("slots")
}

/// Return the Host-to-Peer Slot-mode directory: `<zone_dir>/slots/h2p`.
pub fn h2p_slot_dir(zone_dir: &Path) -> PathBuf {
    slot_root_dir(zone_dir).join("h2p")
}

/// Return the Peer-to-Host Slot-mode directory: `<zone_dir>/slots/p2h`.
pub fn p2h_slot_dir(zone_dir: &Path) -> PathBuf {
    slot_root_dir(zone_dir).join("p2h")
}

/// Return the CTRL slot file path: `<dir>/c_slot_{idx:02}.bin`.
pub fn ctrl_slot_path(dir: &Path, idx: usize) -> PathBuf {
    dir.join(format!("c_slot_{idx:02}.bin"))
}

/// Return the DATA slot file path: `<dir>/d_slot_{idx:02}.bin`.
pub fn data_slot_path(dir: &Path, idx: usize) -> PathBuf {
    dir.join(format!("d_slot_{idx:02}.bin"))
}

/// Return the slot file path for `(kind, slot_idx)` (`c_slot_{slot_idx:02}.bin` or `d_slot_{slot_idx:02}.bin`).
pub fn slot_file_path(dir: &Path, kind: BatchKind, slot_idx: usize) -> PathBuf {
    match kind {
        BatchKind::Ctrl => ctrl_slot_path(dir, slot_idx),
        BatchKind::Data => data_slot_path(dir, slot_idx),
    }
}

/// Return the Slot-mode ACK file path: `<dir>/ack.bin`.
pub fn ack_file_path(dir: &Path) -> PathBuf {
    dir.join("ack.bin")
}

/// Return the Slot-mode CRC-framed session metadata path: `<zone_dir>/session.bin`.
pub fn session_slot_meta_path(zone_dir: &Path) -> PathBuf {
    zone_dir.join("session.bin")
}

/// Return the Slot-mode Host-exclusive heartbeat path: `<zone_dir>/hb_host.bin`.
pub fn host_slot_hb_path(zone_dir: &Path) -> PathBuf {
    zone_dir.join("hb_host.bin")
}

/// Return the Slot-mode Peer-exclusive heartbeat path: `<zone_dir>/hb_peer.bin`.
pub fn peer_slot_hb_path(zone_dir: &Path) -> PathBuf {
    zone_dir.join("hb_peer.bin")
}

#[cfg(windows)]
fn configure_windows_shared_open(opts: &mut OpenOptions, write_through: bool) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_WRITE_THROUGH, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    if write_through {
        opts.custom_flags(FILE_FLAG_WRITE_THROUGH);
    }
}

#[cfg(not(windows))]
fn configure_windows_shared_open(_opts: &mut OpenOptions, _write_through: bool) {}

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

/// Ensure `path` exists with at least `min_len` bytes, creating parent directories and appending
/// zero bytes only if the file is absent or shorter than `min_len`.
///
/// Never truncates or overwrites existing file contents.
pub fn ensure_preallocated_file(path: &Path, min_len: usize) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    match retry_smb(|| fs::metadata(path)) {
        Ok(meta) if meta.is_file() && meta.len() >= min_len as u64 => return Ok(()),
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    retry_smb(|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(false);
        configure_windows_shared_open(&mut opts, true);
        let mut file = opts.open(path)?;
        let cur_len = file.metadata()?.len();
        let target_len = min_len as u64;
        if cur_len < target_len {
            file.seek(SeekFrom::End(0))?;
            let mut remaining = (target_len - cur_len) as usize;
            let zeros = [0u8; 4096];
            while remaining > 0 {
                let chunk = remaining.min(zeros.len());
                file.write_all(&zeros[..chunk])?;
                remaining -= chunk;
            }
            file.flush()?;
        }
        Ok(())
    })
}

/// Overwrite `path` in-place from offset 0 without truncating, renaming, or deleting.
///
/// On Windows, opens with `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` (`share_mode(7)`)
/// and `FILE_FLAG_WRITE_THROUGH` (`0x8000_0000`) so writes bypass client SMB caching and reach the
/// NAS immediately without directory metadata operations. Retries transient SMB sharing errors.
pub fn write_in_place_writethrough(path: &Path, data: &[u8]) -> io::Result<()> {
    retry_smb(|| {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(false);
        configure_windows_shared_open(&mut opts, true);
        let mut file = opts.open(path)?;
        file.write_all(data)?;
        file.flush()?;
        Ok(())
    })
}

/// Open `path` fresh with full Windows sharing (`share_mode(7)`) and read up to `max_initial` bytes.
///
/// Retries transient SMB sharing/permission errors. `NotFound` is returned immediately.
pub fn read_file_shared_prefix(path: &Path, max_initial: usize) -> io::Result<Vec<u8>> {
    retry_smb(|| {
        let mut opts = OpenOptions::new();
        opts.read(true);
        configure_windows_shared_open(&mut opts, false);
        let mut file = opts.open(path)?;
        if max_initial == 0 {
            return Ok(Vec::new());
        }
        let mut buf = vec![0u8; max_initial];
        let mut filled = 0usize;
        while filled < max_initial {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        buf.truncate(filled);
        Ok(buf)
    })
}

/// Probe and read a fixed Slot-mode batch file in 1 SMB RPC for batches fitting in `initial_probe_len`.
///
/// Opens `path` fresh with Windows `share_mode(7)` and performs an initial read of up to
/// `initial_probe_len` bytes:
/// - Returns `Ok(None)` immediately (closing the handle) if the file is missing, shorter than
///   [`BATCH_HEADER_LEN`], has bad/zeroed magic, has `session_gen != expected_gen`, or has
///   `batch_seq < expected_seq`.
/// - When `session_gen == expected_gen` and `batch_seq >= expected_seq`:
///   - If `version != PROTOCOL_VERSION` or `payload_len > MAX_BATCH_PAYLOAD_LEN`, returns
///     `Ok(Some(buf))` without extra reads so the caller's decode/corrupt-grace logic handles it.
///   - Otherwise reads any remaining bytes up to `BATCH_HEADER_LEN + payload_len` from the SAME
///     open file handle, truncates trailing preallocated bytes, and returns `Ok(Some(buf))`.
pub fn read_slot_batch_bytes(
    path: &Path,
    expected_gen: u64,
    expected_seq: u64,
    initial_probe_len: usize,
) -> io::Result<Option<Vec<u8>>> {
    let res = retry_smb(|| {
        let mut opts = OpenOptions::new();
        opts.read(true);
        configure_windows_shared_open(&mut opts, false);
        let mut file = opts.open(path)?;

        let probe_len = initial_probe_len.max(BATCH_HEADER_LEN);
        let mut buf = vec![0u8; probe_len];
        let mut filled = 0usize;
        // Stop as soon as we have at least the header so files smaller than `probe_len` never
        // trigger a second EOF SMB2 READ RPC.
        while filled < BATCH_HEADER_LEN {
            match file.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }

        if filled < BATCH_HEADER_LEN || buf[..8] != PROTOCOL_MAGIC {
            return Ok(None);
        }

        let version = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let session_gen = u64::from_le_bytes([
            buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
        ]);
        let batch_seq = u64::from_le_bytes([
            buf[20], buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27],
        ]);
        let payload_len = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]) as usize;

        if session_gen != expected_gen || batch_seq < expected_seq {
            return Ok(None);
        }

        if version != PROTOCOL_VERSION || payload_len > MAX_BATCH_PAYLOAD_LEN {
            buf.truncate(filled);
            return Ok(Some(buf));
        }

        let total_len = BATCH_HEADER_LEN + payload_len;
        if filled >= total_len {
            buf.truncate(total_len);
            return Ok(Some(buf));
        }

        buf.resize(total_len, 0);
        while filled < total_len {
            match file.read(&mut buf[filled..total_len]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        buf.truncate(filled);
        Ok(Some(buf))
    });

    match res {
        Ok(opt) => Ok(opt),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Write a CRC32-framed fixed metadata record in-place via [`write_in_place_writethrough`].
///
/// Wire format: `[8B magic "DSKMETA1"][4B payload_len LE][4B crc32 LE][payload]`, where
/// `crc32` covers header bytes `[0..12]` followed by `payload`. Performs zero file creates,
/// renames, or deletes when updating an existing pre-allocated metadata file.
pub fn write_framed_meta(path: &Path, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAMED_META_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "framed metadata payload too large ({}B > {}B)",
                payload.len(),
                MAX_FRAMED_META_PAYLOAD
            ),
        ));
    }
    let mut buf = Vec::with_capacity(META_HEADER_LEN + payload.len());
    buf.extend_from_slice(&META_MAGIC);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    let crc = crc32_ieee_update(crc32_ieee(&buf[..12]), payload);
    buf.extend_from_slice(&crc.to_le_bytes());
    buf.extend_from_slice(payload);
    write_in_place_writethrough(path, &buf)
}

/// Read and verify a CRC32-framed fixed metadata file with short torn-write retries.
///
/// - Returns `Ok(None)` immediately on `NotFound` or a zeroed/empty pre-allocated file.
/// - Verifies magic (`DSKMETA1`), length bounds, and IEEE CRC32, retrying up to 6 times with
///   5ms backoff when a concurrent writer is mid-overwrite.
/// - Returns `Err(InvalidData)` if corruption persists past all retry attempts.
pub fn read_framed_meta_retry(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut last_err_msg = String::new();
    for attempt in 0..=META_READ_MAX_RETRIES {
        let attempt_res = retry_smb(|| {
            let mut opts = OpenOptions::new();
            opts.read(true);
            configure_windows_shared_open(&mut opts, false);
            let mut file = opts.open(path)?;

            let mut buf = vec![0u8; META_INITIAL_PROBE_LEN];
            let mut filled = 0usize;
            while filled < META_HEADER_LEN {
                match file.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }

            if filled == 0 || buf[..filled.min(META_HEADER_LEN)].iter().all(|&b| b == 0) {
                return Ok(Ok(None));
            }

            if filled < META_HEADER_LEN {
                return Ok(Err(format!(
                    "truncated framed metadata header ({filled}B < {META_HEADER_LEN}B)"
                )));
            }
            if buf[..8] != META_MAGIC {
                return Ok(Err(format!(
                    "invalid framed metadata magic {:?}",
                    &buf[..8]
                )));
            }

            let payload_len = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
            let expected_crc = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
            if payload_len > MAX_FRAMED_META_PAYLOAD {
                return Ok(Err(format!(
                    "framed metadata payload length {payload_len} exceeds limit {MAX_FRAMED_META_PAYLOAD}"
                )));
            }

            let total_len = META_HEADER_LEN + payload_len;
            if filled < total_len {
                buf.resize(total_len, 0);
                while filled < total_len {
                    match file.read(&mut buf[filled..total_len]) {
                        Ok(0) => break,
                        Ok(n) => filled += n,
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                        Err(err) => return Err(err),
                    }
                }
            }
            if filled < total_len {
                return Ok(Err(format!(
                    "truncated framed metadata payload ({}B < {payload_len}B)",
                    filled.saturating_sub(META_HEADER_LEN)
                )));
            }

            let payload = &buf[META_HEADER_LEN..total_len];
            let actual_crc = crc32_ieee_update(crc32_ieee(&buf[..12]), payload);
            if actual_crc != expected_crc {
                return Ok(Err(format!(
                    "framed metadata CRC32 mismatch (expected 0x{expected_crc:08X}, computed 0x{actual_crc:08X})"
                )));
            }

            Ok(Ok(Some(payload.to_vec())))
        });

        match attempt_res {
            Ok(Ok(opt)) => return Ok(opt),
            Ok(Err(msg)) => {
                last_err_msg = msg;
                if attempt < META_READ_MAX_RETRIES {
                    thread::sleep(Duration::from_millis(META_READ_RETRY_MS));
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "corrupt framed metadata in '{}': {last_err_msg}",
                        path.display()
                    ),
                ));
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        }
    }

    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "corrupt framed metadata in '{}': {last_err_msg}",
            path.display()
        ),
    ))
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
        assert_eq!(
            slot_root_dir(&zd),
            PathBuf::from("/nas/share/prod/zone_a/slots")
        );
        let h2p_s = h2p_slot_dir(&zd);
        let p2h_s = p2h_slot_dir(&zd);
        assert_eq!(h2p_s, PathBuf::from("/nas/share/prod/zone_a/slots/h2p"));
        assert_eq!(p2h_s, PathBuf::from("/nas/share/prod/zone_a/slots/p2h"));
        assert_eq!(
            ctrl_slot_path(&h2p_s, 0),
            PathBuf::from("/nas/share/prod/zone_a/slots/h2p/c_slot_00.bin")
        );
        assert_eq!(
            data_slot_path(&p2h_s, 15),
            PathBuf::from("/nas/share/prod/zone_a/slots/p2h/d_slot_15.bin")
        );
        assert_eq!(
            slot_file_path(&h2p_s, BatchKind::Ctrl, 7),
            ctrl_slot_path(&h2p_s, 7)
        );
        assert_eq!(
            slot_file_path(&h2p_s, BatchKind::Data, 12),
            data_slot_path(&h2p_s, 12)
        );
        assert_eq!(
            ack_file_path(&h2p_s),
            PathBuf::from("/nas/share/prod/zone_a/slots/h2p/ack.bin")
        );
        assert_eq!(
            session_slot_meta_path(&zd),
            PathBuf::from("/nas/share/prod/zone_a/session.bin")
        );
        assert_eq!(
            host_slot_hb_path(&zd),
            PathBuf::from("/nas/share/prod/zone_a/hb_host.bin")
        );
        assert_eq!(
            peer_slot_hb_path(&zd),
            PathBuf::from("/nas/share/prod/zone_a/hb_peer.bin")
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

    #[test]
    fn test_ensure_preallocated_file_never_truncates_or_overwrites() {
        let tmp = TempDir::new("io_prealloc");
        let path = tmp.path().join("nested").join("d_slot_00.bin");

        ensure_preallocated_file(&path, 4096).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 4096);
        assert!(bytes.iter().all(|&b| b == 0));

        // Write a larger payload, then call ensure_preallocated_file with a smaller min_len:
        // existing content and length must stay completely untouched.
        let payload = vec![0x5Au8; 6000];
        write_in_place_writethrough(&path, &payload).unwrap();
        ensure_preallocated_file(&path, 4096).unwrap();
        assert_eq!(fs::read(&path).unwrap(), payload);

        // Extending a shorter file preserves existing prefix bytes.
        let short = tmp.path().join("short.bin");
        write_in_place_writethrough(&short, b"HEADER").unwrap();
        ensure_preallocated_file(&short, 64).unwrap();
        let extended = fs::read(&short).unwrap();
        assert_eq!(extended.len(), 64);
        assert_eq!(&extended[..6], b"HEADER");
        assert!(extended[6..].iter().all(|&b| b == 0));
    }

    #[test]
    fn test_write_in_place_writethrough_and_shared_prefix() {
        let tmp = TempDir::new("io_writethrough");
        let path = tmp.path().join("slot.bin");
        ensure_preallocated_file(&path, 4096).unwrap();

        write_in_place_writethrough(&path, b"hello-world").unwrap();
        // File was not truncated.
        assert_eq!(fs::metadata(&path).unwrap().len(), 4096);
        assert_eq!(read_file_shared_prefix(&path, 11).unwrap(), b"hello-world");

        // Overwrite with shorter slice leaves trailing bytes untouched (no truncate).
        write_in_place_writethrough(&path, b"HI").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 4096);
        assert_eq!(read_file_shared_prefix(&path, 11).unwrap(), b"HIllo-world");
    }

    #[test]
    fn test_read_slot_batch_bytes_single_and_multi_chunk() {
        use crate::protocol::{Frame, MsgType, encode_batch};

        let tmp = TempDir::new("io_slot_read");
        let path = tmp.path().join("d_slot_00.bin");

        // Missing file -> Ok(None).
        assert!(read_slot_batch_bytes(&path, 1, 1, 4096).unwrap().is_none());

        // Preallocated zeroed file -> Ok(None).
        ensure_preallocated_file(&path, 4096).unwrap();
        assert!(read_slot_batch_bytes(&path, 1, 1, 4096).unwrap().is_none());

        // Small batch fits in single initial probe read; trailing preallocated bytes are trimmed.
        let small = encode_batch(2, 5, &[Frame::new(1, MsgType::Data, b"small".as_slice())])
            .unwrap();
        write_in_place_writethrough(&path, &small).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 4096);

        // Wrong generation or lower sequence returns Ok(None).
        assert!(read_slot_batch_bytes(&path, 1, 5, 4096).unwrap().is_none());
        assert!(read_slot_batch_bytes(&path, 2, 6, 4096).unwrap().is_none());

        // Matching gen & seq returns exact batch bytes (no trailing bytes).
        let got_small = read_slot_batch_bytes(&path, 2, 5, 4096).unwrap().unwrap();
        assert_eq!(got_small, small);

        // Large batch (> 16 KiB initial probe) reads remaining bytes from the same open handle.
        let large_payload: Vec<u8> = (0..(40 * 1024)).map(|i| (i % 251) as u8).collect();
        let large = encode_batch(2, 6, &[Frame::new(1, MsgType::Data, large_payload)]).unwrap();
        write_in_place_writethrough(&path, &large).unwrap();
        let got_large = read_slot_batch_bytes(&path, 2, 6, 16 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(got_large, large);

        // Overwriting a larger file with a smaller batch still trims strictly to new payload_len.
        let tiny = encode_batch(2, 7, &[Frame::new(1, MsgType::Data, b"ok".as_slice())]).unwrap();
        write_in_place_writethrough(&path, &tiny).unwrap();
        assert!(fs::metadata(&path).unwrap().len() >= large.len() as u64);
        let got_tiny = read_slot_batch_bytes(&path, 2, 7, 16 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(got_tiny, tiny);
    }

    #[test]
    fn test_framed_meta_roundtrip_zeroed_and_corrupt() {
        let tmp = TempDir::new("io_framed_meta");
        let path = tmp.path().join("session.bin");

        // Missing -> Ok(None).
        assert!(read_framed_meta_retry(&path).unwrap().is_none());

        // Zeroed preallocated file -> Ok(None).
        ensure_preallocated_file(&path, 4096).unwrap();
        assert!(read_framed_meta_retry(&path).unwrap().is_none());

        // Write & read framed JSON payload in-place without changing file size.
        write_framed_meta(&path, br#"{"session_gen":1,"status":1}"#).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 4096);
        assert_eq!(
            read_framed_meta_retry(&path).unwrap().unwrap(),
            br#"{"session_gen":1,"status":1}"#
        );

        // Overwrite with a shorter payload (trailing bytes ignored by payload_len + CRC).
        write_framed_meta(&path, br#"{"gen":2}"#).unwrap();
        assert_eq!(read_framed_meta_retry(&path).unwrap().unwrap(), br#"{"gen":2}"#);

        // Large payload exceeding initial 4096B probe still reads completely.
        let large_meta = vec![b'x'; 10_000];
        write_framed_meta(&path, &large_meta).unwrap();
        assert_eq!(read_framed_meta_retry(&path).unwrap().unwrap(), large_meta);

        // Persistent CRC corruption fails with InvalidData after retries.
        let mut raw = fs::read(&path).unwrap();
        raw[META_HEADER_LEN] ^= 0xFF;
        write_in_place_writethrough(&path, &raw).unwrap();
        let err = read_framed_meta_retry(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
