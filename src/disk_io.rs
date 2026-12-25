use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::protocol::{BATCH_HEADER_LEN, MAX_BATCH_PAYLOAD_LEN, PROTOCOL_MAGIC, PROTOCOL_VERSION};

const SMB_MAX_RETRIES: u32 = 8;
const SMB_RETRY_BASE_MS: u64 = 5;
const SMB_RETRY_MAX_MS: u64 = 50;

const FIXED_RECORD_MAX_RETRIES: u32 = 6;
const FIXED_RECORD_RETRY_MS: u64 = 5;

/// Return the zone root directory: `<root>/<namespace>/<zone>`.
pub fn zone_dir(root: &Path, namespace: &str, zone: &str) -> PathBuf {
    root.join(namespace).join(zone)
}

/// Return the Host-to-Peer ring directory: `<base_dir>/h2p`.
pub fn h2p_dir(base_dir: &Path) -> PathBuf {
    base_dir.join("h2p")
}

/// Return the Peer-to-Host ring directory: `<base_dir>/p2h`.
pub fn p2h_dir(base_dir: &Path) -> PathBuf {
    base_dir.join("p2h")
}

/// Return the slot file path: `<dir>/slot_{idx:02}.bin`.
pub fn slot_path(dir: &Path, idx: usize) -> PathBuf {
    dir.join(format!("slot_{idx:02}.bin"))
}

/// Return the ACK file path: `<dir>/ack.bin`.
pub fn ack_file_path(dir: &Path) -> PathBuf {
    dir.join("ack.bin")
}

/// Return the fixed binary session metadata path: `<base_dir>/session.bin`.
pub fn session_meta_path(base_dir: &Path) -> PathBuf {
    base_dir.join("session.bin")
}

/// Return the Host-exclusive fixed binary heartbeat path: `<base_dir>/hb_host.bin`.
pub fn host_heartbeat_path(base_dir: &Path) -> PathBuf {
    base_dir.join("hb_host.bin")
}

/// Return the Peer-exclusive fixed binary heartbeat path: `<base_dir>/hb_peer.bin`.
pub fn peer_heartbeat_path(base_dir: &Path) -> PathBuf {
    base_dir.join("hb_peer.bin")
}

#[cfg(windows)]
fn configure_windows_shared_open(opts: &mut OpenOptions, write_through: bool) {
    use std::os::windows::fs::OpenOptionsExt;

    // FILE_SHARE_READ (0x1) | FILE_SHARE_WRITE (0x2) | FILE_SHARE_DELETE (0x4)
    const FILE_SHARE_ALL: u32 = 0x0000_0007;
    // FILE_FLAG_WRITE_THROUGH
    const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;

    opts.share_mode(FILE_SHARE_ALL);
    if write_through {
        opts.custom_flags(FILE_FLAG_WRITE_THROUGH);
    }
}

#[cfg(not(windows))]
fn configure_windows_shared_open(_opts: &mut OpenOptions, _write_through: bool) {}

#[cfg(windows)]
fn is_retryable_win32_error(err: &io::Error) -> bool {
    const ERROR_ACCESS_DENIED: u32 = 5;
    const ERROR_SHARING_VIOLATION: u32 = 32;
    const ERROR_LOCK_VIOLATION: u32 = 33;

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

/// Open `path` fresh with full Windows sharing (`share_mode(7)`), read up to `N` bytes into a
/// stack buffer, and parse a fixed-size CRC32-protected binary record with short torn-write retries.
///
/// - Returns `Ok(None)` immediately on `NotFound` or an empty/all-zero pre-allocated file.
/// - Runs `parse(&buf)` (which verifies magic and CRC32). If the record is truncated or `parse`
///   returns `None`, retries up to 6 times with 5ms backoff to ride out concurrent mid-writes.
/// - Returns `Err(InvalidData)` if corruption persists past all retry attempts.
pub fn read_fixed_record_retry<const N: usize, T, F>(path: &Path, parse: F) -> io::Result<Option<T>>
where
    F: Fn(&[u8; N]) -> Option<T>,
{
    let mut last_reason = String::new();
    for attempt in 0..=FIXED_RECORD_MAX_RETRIES {
        let attempt_res = retry_smb(|| {
            let mut opts = OpenOptions::new();
            opts.read(true);
            configure_windows_shared_open(&mut opts, false);
            let mut file = opts.open(path)?;

            let mut buf = [0u8; N];
            let mut filled = 0usize;
            while filled < N {
                match file.read(&mut buf[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(err) => return Err(err),
                }
            }

            if filled == 0 || buf[..filled].iter().all(|&b| b == 0) {
                return Ok(Ok(None));
            }
            if filled < N {
                return Ok(Err(format!("truncated {N}B record ({filled}B read)")));
            }
            match parse(&buf) {
                Some(parsed) => Ok(Ok(Some(parsed))),
                None => Ok(Err(format!("invalid magic or CRC32 in {N}B record"))),
            }
        });

        match attempt_res {
            Ok(Ok(opt)) => return Ok(opt),
            Ok(Err(reason)) => {
                last_reason = reason;
                if attempt < FIXED_RECORD_MAX_RETRIES {
                    thread::sleep(Duration::from_millis(FIXED_RECORD_RETRY_MS));
                    continue;
                }
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "corrupt fixed record in '{}': {last_reason}",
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
            "corrupt fixed record in '{}': {last_reason}",
            path.display()
        ),
    ))
}

/// Probe and read a fixed slot batch file in 1 SMB RPC for batches fitting in `initial_probe_len`.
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::protocol::crc32_ieee;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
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
            PathBuf::from("/nas/share/prod/zone_a/session.bin")
        );
        assert_eq!(
            host_heartbeat_path(&zd),
            PathBuf::from("/nas/share/prod/zone_a/hb_host.bin")
        );
        assert_eq!(
            peer_heartbeat_path(&zd),
            PathBuf::from("/nas/share/prod/zone_a/hb_peer.bin")
        );
        let h2p = h2p_dir(&zd);
        let p2h = p2h_dir(&zd);
        assert_eq!(h2p, PathBuf::from("/nas/share/prod/zone_a/h2p"));
        assert_eq!(p2h, PathBuf::from("/nas/share/prod/zone_a/p2h"));
        assert_eq!(
            slot_path(&h2p, 0),
            PathBuf::from("/nas/share/prod/zone_a/h2p/slot_00.bin")
        );
        assert_eq!(
            slot_path(&p2h, 15),
            PathBuf::from("/nas/share/prod/zone_a/p2h/slot_15.bin")
        );
        assert_eq!(
            ack_file_path(&h2p),
            PathBuf::from("/nas/share/prod/zone_a/h2p/ack.bin")
        );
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
        let path = tmp.path().join("nested").join("slot_00.bin");

        ensure_preallocated_file(&path, 4096).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert_eq!(bytes.len(), 4096);
        assert!(bytes.iter().all(|&b| b == 0));

        let payload = vec![0x5Au8; 6000];
        write_in_place_writethrough(&path, &payload).unwrap();
        ensure_preallocated_file(&path, 4096).unwrap();
        assert_eq!(fs::read(&path).unwrap(), payload);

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
        assert_eq!(fs::metadata(&path).unwrap().len(), 4096);
        assert_eq!(read_file_shared_prefix(&path, 11).unwrap(), b"hello-world");

        write_in_place_writethrough(&path, b"HI").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 4096);
        assert_eq!(read_file_shared_prefix(&path, 11).unwrap(), b"HIllo-world");
    }

    #[test]
    fn test_read_slot_batch_bytes_single_and_multi_chunk() {
        use crate::protocol::{Frame, MsgType, encode_batch};

        let tmp = TempDir::new("io_slot_read");
        let path = tmp.path().join("slot_00.bin");

        assert!(read_slot_batch_bytes(&path, 1, 1, 4096).unwrap().is_none());

        ensure_preallocated_file(&path, 4096).unwrap();
        assert!(read_slot_batch_bytes(&path, 1, 1, 4096).unwrap().is_none());

        let small =
            encode_batch(2, 5, &[Frame::new(1, MsgType::Data, b"small".as_slice())]).unwrap();
        write_in_place_writethrough(&path, &small).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), 4096);

        assert!(read_slot_batch_bytes(&path, 1, 5, 4096).unwrap().is_none());
        assert!(read_slot_batch_bytes(&path, 2, 6, 4096).unwrap().is_none());

        let got_small = read_slot_batch_bytes(&path, 2, 5, 4096).unwrap().unwrap();
        assert_eq!(got_small, small);

        let large_payload: Vec<u8> = (0..(40 * 1024)).map(|i| (i % 251) as u8).collect();
        let large = encode_batch(2, 6, &[Frame::new(1, MsgType::Data, large_payload)]).unwrap();
        write_in_place_writethrough(&path, &large).unwrap();
        let got_large = read_slot_batch_bytes(&path, 2, 6, 16 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(got_large, large);

        let tiny = encode_batch(2, 7, &[Frame::new(1, MsgType::Data, b"ok".as_slice())]).unwrap();
        write_in_place_writethrough(&path, &tiny).unwrap();
        assert!(fs::metadata(&path).unwrap().len() >= large.len() as u64);
        let got_tiny = read_slot_batch_bytes(&path, 2, 7, 16 * 1024)
            .unwrap()
            .unwrap();
        assert_eq!(got_tiny, tiny);
    }

    #[test]
    fn test_read_fixed_record_retry_zeroed_valid_and_corrupt() {
        let tmp = TempDir::new("io_fixed_record");
        let path = tmp.path().join("record.bin");

        let encode = |val: u64| -> [u8; 20] {
            let mut buf = [0u8; 20];
            buf[0..8].copy_from_slice(b"TESTREC2");
            buf[8..16].copy_from_slice(&val.to_le_bytes());
            let crc = crc32_ieee(&buf[..16]);
            buf[16..20].copy_from_slice(&crc.to_le_bytes());
            buf
        };
        let parse = |buf: &[u8; 20]| -> Option<u64> {
            if &buf[0..8] != b"TESTREC2" {
                return None;
            }
            let stored = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
            if crc32_ieee(&buf[..16]) != stored {
                return None;
            }
            Some(u64::from_le_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]))
        };

        // Missing -> Ok(None).
        assert_eq!(
            read_fixed_record_retry::<20, _, _>(&path, parse).unwrap(),
            None
        );

        // Zeroed preallocated -> Ok(None).
        ensure_preallocated_file(&path, 20).unwrap();
        assert_eq!(
            read_fixed_record_retry::<20, _, _>(&path, parse).unwrap(),
            None
        );

        // Valid write & read (even with larger preallocated file, trailing bytes ignored).
        ensure_preallocated_file(&path, 64).unwrap();
        write_in_place_writethrough(&path, &encode(12345)).unwrap();
        assert_eq!(
            read_fixed_record_retry::<20, _, _>(&path, parse).unwrap(),
            Some(12345)
        );

        // Persistent CRC corruption -> InvalidData after retries.
        let mut corrupt = encode(12345);
        corrupt[19] ^= 0xFF;
        write_in_place_writethrough(&path, &corrupt).unwrap();
        let err = read_fixed_record_retry::<20, _, _>(&path, parse).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
