use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::disk_io;
use crate::protocol::{
    BatchDecodeError, BatchEncodeError, FRAME_HEADER_LEN, Frame, MAX_BATCH_PAYLOAD_LEN,
    PROTOCOL_VERSION, crc32_ieee, decode_batch, encode_batch,
};

/// Default unified single-ring slot count per direction (`slot_00.bin`..`slot_15.bin`).
pub const RING_SLOTS: usize = 16;
/// Minimum allowed ring slot count (used for validation and small-ring wrap-around tests).
pub const MIN_RING_SLOTS: usize = 2;
/// Maximum allowed ring slot count.
pub const MAX_RING_SLOTS: usize = 256;
/// Default torn-read grace period before escalating slot decode errors to fatal corruption.
pub const DEFAULT_CORRUPT_GRACE: Duration = Duration::from_secs(3);
/// Fixed binary length of `ack.bin` in bytes:
/// `[8B "DSKACK02"][4B version LE (=2)][8B session_gen LE][8B acked_seq LE][4B crc32 LE]`.
pub const ACK_FILE_LEN: usize = 32;
/// Default initial pre-allocation size for fixed slot files (4 KiB).
pub const DEFAULT_SLOT_PREALLOC_LEN: usize = 4096;

const ACK_MAGIC: [u8; 8] = *b"DSKACK02";
const SLOT_PROBE_LEN: usize = 16 * 1024;

const _: () = {
    assert!(ACK_FILE_LEN == 32);
    assert!(RING_SLOTS >= MIN_RING_SLOTS && RING_SLOTS <= MAX_RING_SLOTS);
};

/// Tuning parameters for the unidirectional unified fixed-slot disk/SMB ring transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskTransportConfig {
    /// Coalescing window for batching outbound DATA frames before publishing a batch.
    pub batch_window: Duration,
    /// Soft byte cap per published batch.
    pub max_batch_bytes: usize,
    /// Active polling interval when traffic is flowing.
    pub poll_interval: Duration,
    /// Internal torn-read grace window (not exposed as a user config knob; overridable in tests).
    corrupt_grace: Duration,
}

impl Default for DiskTransportConfig {
    fn default() -> Self {
        Self {
            batch_window: Duration::from_millis(5),
            max_batch_bytes: 512 * 1024,
            poll_interval: Duration::from_millis(10),
            corrupt_grace: DEFAULT_CORRUPT_GRACE,
        }
    }
}

impl DiskTransportConfig {
    /// Construct a transport config with explicit user tuning parameters and default internal grace.
    pub fn new(batch_window: Duration, max_batch_bytes: usize, poll_interval: Duration) -> Self {
        Self {
            batch_window,
            max_batch_bytes,
            poll_interval,
            corrupt_grace: DEFAULT_CORRUPT_GRACE,
        }
    }

    /// Default ring slot count (`16`).
    pub const fn slots(&self) -> usize {
        RING_SLOTS
    }

    /// Derived relaxed polling interval when the channel is idle.
    pub fn idle_poll_interval(&self) -> Duration {
        self.poll_interval
            .saturating_mul(4)
            .clamp(Duration::from_millis(40), Duration::from_millis(200))
            .max(self.poll_interval)
    }

    /// Internal torn-read grace period before escalating decode errors to fatal corruption.
    pub fn corrupt_grace(&self) -> Duration {
        self.corrupt_grace
    }

    /// Override the internal torn-read grace period (primarily for fast unit/integration tests).
    pub fn with_corrupt_grace(mut self, grace: Duration) -> Self {
        self.corrupt_grace = grace;
        self
    }

    /// Validate configuration invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.corrupt_grace.is_zero() {
            return Err("corrupt_grace must be > 0".to_string());
        }
        if self.batch_window > Duration::from_secs(5) {
            return Err(format!(
                "batch_window ({:?}) exceeds maximum 5s",
                self.batch_window
            ));
        }
        if self.max_batch_bytes < FRAME_HEADER_LEN {
            return Err(format!(
                "max_batch_bytes ({}) must be at least {FRAME_HEADER_LEN}",
                self.max_batch_bytes
            ));
        }
        if self.max_batch_bytes > MAX_BATCH_PAYLOAD_LEN {
            return Err(format!(
                "max_batch_bytes ({}) exceeds MAX_BATCH_PAYLOAD_LEN ({MAX_BATCH_PAYLOAD_LEN})",
                self.max_batch_bytes
            ));
        }
        if self.poll_interval.is_zero() {
            return Err("poll_interval must be > 0".to_string());
        }
        Ok(())
    }
}

/// Errors produced when publishing a batch into a ring slot.
#[derive(Debug)]
pub enum DiskWriteError {
    /// Sliding window (ring unacked cap) is full.
    WindowFull,
    /// Protocol batch encoding error.
    Encode(BatchEncodeError),
    /// Filesystem/SMB I/O error.
    Io(io::Error),
}

impl fmt::Display for DiskWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WindowFull => f.write_str("disk transport sliding window is full"),
            Self::Encode(err) => write!(f, "batch encode error: {err}"),
            Self::Io(err) => write!(f, "disk write I/O error: {err}"),
        }
    }
}

impl Error for DiskWriteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::WindowFull => None,
            Self::Encode(err) => Some(err),
            Self::Io(err) => Some(err),
        }
    }
}

impl From<BatchEncodeError> for DiskWriteError {
    fn from(err: BatchEncodeError) -> Self {
        Self::Encode(err)
    }
}

impl From<io::Error> for DiskWriteError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Errors produced when reading or validating a batch slot file.
#[derive(Debug)]
pub enum DiskReadError {
    /// Batch slot failed protocol/CRC32/session_gen validation past `corrupt_grace`.
    Corrupt {
        path: PathBuf,
        source: BatchDecodeError,
    },
    /// Batch header `batch_seq` did not match the expected sequence number.
    SeqMismatch {
        path: PathBuf,
        expected: u64,
        actual: u64,
    },
    /// Filesystem/SMB I/O error.
    Io(io::Error),
}

impl fmt::Display for DiskReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Corrupt { path, source } => {
                write!(f, "corrupt batch file '{}': {source}", path.display())
            }
            Self::SeqMismatch {
                path,
                expected,
                actual,
            } => write!(
                f,
                "batch sequence mismatch in '{}': header has {actual}, expected {expected}",
                path.display()
            ),
            Self::Io(err) => write!(f, "disk read I/O error: {err}"),
        }
    }
}

impl Error for DiskReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Corrupt { source, .. } => Some(source),
            Self::SeqMismatch { .. } => None,
            Self::Io(err) => Some(err),
        }
    }
}

impl From<io::Error> for DiskReadError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

fn parse_ack_record(buf: &[u8; ACK_FILE_LEN]) -> Option<(u64, u64)> {
    if buf[0..8] != ACK_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if version != PROTOCOL_VERSION {
        return None;
    }
    let stored_crc = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
    if crc32_ieee(&buf[..28]) != stored_crc {
        return None;
    }
    let session_gen = u64::from_le_bytes([
        buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
    ]);
    let acked_seq = u64::from_le_bytes([
        buf[20], buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27],
    ]);
    Some((session_gen, acked_seq))
}

/// Write the 32-byte CRC32-protected ACK file (`<dir>/ack.bin`) in-place via
/// [`disk_io::write_in_place_writethrough`].
///
/// Wire format:
/// `[8B "DSKACK02"][4B version LE (=2)][8B session_gen LE][8B acked_seq LE][4B crc32 LE]`.
pub fn write_ack_file(dir: &Path, session_gen: u64, acked_seq: u64) -> io::Result<()> {
    let mut buf = [0u8; ACK_FILE_LEN];
    buf[0..8].copy_from_slice(&ACK_MAGIC);
    buf[8..12].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    buf[12..20].copy_from_slice(&session_gen.to_le_bytes());
    buf[20..28].copy_from_slice(&acked_seq.to_le_bytes());
    let crc = crc32_ieee(&buf[..28]);
    buf[28..32].copy_from_slice(&crc.to_le_bytes());
    disk_io::write_in_place_writethrough(&disk_io::ack_file_path(dir), &buf)
}

/// Read and verify `<dir>/ack.bin` for `expected_gen`, returning `Ok(Some(acked_seq))`.
///
/// Returns `Ok(None)` if `ack.bin` does not exist, is zeroed, belongs to a different generation,
/// or fails CRC32 verification past short torn-write retries.
pub fn read_ack_file(dir: &Path, expected_gen: u64) -> io::Result<Option<u64>> {
    let path = disk_io::ack_file_path(dir);
    match disk_io::read_fixed_record_retry::<ACK_FILE_LEN, _, _>(&path, parse_ack_record) {
        Ok(Some((session_gen, acked_seq))) if session_gen == expected_gen => Ok(Some(acked_seq)),
        Ok(_) => Ok(None),
        Err(err) if err.kind() == io::ErrorKind::InvalidData => Ok(None),
        Err(err) => Err(err),
    }
}

/// Unified single-ring pre-allocated slot writer (`slot_00.bin`..`slot_{slots-1:02}.bin`)
/// with ACK sliding-window backpressure.
///
/// Hot path performs ZERO file creates, renames, deletes, or `read_dir` scans — only in-place
/// `WriteThrough` slot overwrites and on-demand `ack.bin` reads when the cached window fills.
pub struct SlotRingWriter {
    dir: PathBuf,
    session_gen: u64,
    config: DiskTransportConfig,
    slots: usize,
    next_seq: u64,
    cached_acked_seq: u64,
}

impl SlotRingWriter {
    /// Create a new unified ring writer using the default `RING_SLOTS` (16) slots.
    pub fn new(dir: PathBuf, session_gen: u64, config: DiskTransportConfig) -> Self {
        Self::with_slots(dir, session_gen, config, RING_SLOTS)
    }

    /// Create a new unified ring writer with an explicit slot count (`2..=256`).
    pub fn with_slots(
        dir: PathBuf,
        session_gen: u64,
        config: DiskTransportConfig,
        slots: usize,
    ) -> Self {
        assert!(
            (MIN_RING_SLOTS..=MAX_RING_SLOTS).contains(&slots),
            "ring slots ({slots}) must be in {MIN_RING_SLOTS}..={MAX_RING_SLOTS}"
        );
        Self {
            dir,
            session_gen,
            config,
            slots,
            next_seq: 1,
            cached_acked_seq: 0,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn session_gen(&self) -> u64 {
        self.session_gen
    }

    pub fn config(&self) -> &DiskTransportConfig {
        &self.config
    }

    pub fn slots(&self) -> usize {
        self.slots
    }

    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    fn refresh_ack(&mut self) -> io::Result<()> {
        if let Some(acked) = read_ack_file(&self.dir, self.session_gen)? {
            let max_written = self.next_seq.saturating_sub(1);
            self.cached_acked_seq = self.cached_acked_seq.max(acked.min(max_written));
        }
        Ok(())
    }

    /// Publish the next batch into `slot_{(seq - 1) % slots:02}.bin` in-place.
    ///
    /// Enforces `next_seq - cached_acked_seq <= slots` (refreshing `ack.bin` only when the local
    /// window is exhausted). Returns [`DiskWriteError::WindowFull`] if all slots are unacked,
    /// mathematically guaranteeing an unread slot is NEVER overwritten.
    pub fn try_write_batch(&mut self, frames: &[Frame]) -> Result<u64, DiskWriteError> {
        let seq = self.next_seq;
        let encoded = encode_batch(self.session_gen, seq, frames)?;

        let window = self.slots as u64;
        if seq.saturating_sub(self.cached_acked_seq) > window {
            self.refresh_ack()?;
            if seq.saturating_sub(self.cached_acked_seq) > window {
                return Err(DiskWriteError::WindowFull);
            }
        }

        let slot_idx = ((seq - 1) as usize) % self.slots;
        let path = disk_io::slot_path(&self.dir, slot_idx);
        disk_io::write_in_place_writethrough(&path, &encoded)?;
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .expect("ring batch sequence overflow");
        Ok(seq)
    }
}

/// Unified single-ring pre-allocated slot reader probing ONLY `slot_{(expected_seq - 1) % slots:02}.bin`.
///
/// Hot path performs ZERO `read_dir` calls and ZERO file deletes — only 1 shared read per idle poll
/// and in-place `WriteThrough` updates to `ack.bin` both at the half-ring threshold and end-of-step.
pub struct SlotRingReader {
    dir: PathBuf,
    session_gen: u64,
    slots: usize,
    corrupt_grace: Duration,
    expected_seq: u64,
    acked_seq: u64,
    unacked: usize,
    first_corrupt_at: Option<Instant>,
}

impl SlotRingReader {
    /// Create a new unified ring reader using the default `RING_SLOTS` (16) slots.
    pub fn new(dir: PathBuf, session_gen: u64, config: DiskTransportConfig) -> Self {
        Self::with_slots(dir, session_gen, config, RING_SLOTS)
    }

    /// Create a new unified ring reader with an explicit slot count (`2..=256`).
    pub fn with_slots(
        dir: PathBuf,
        session_gen: u64,
        config: DiskTransportConfig,
        slots: usize,
    ) -> Self {
        assert!(
            (MIN_RING_SLOTS..=MAX_RING_SLOTS).contains(&slots),
            "ring slots ({slots}) must be in {MIN_RING_SLOTS}..={MAX_RING_SLOTS}"
        );
        Self {
            dir,
            session_gen,
            slots,
            corrupt_grace: config.corrupt_grace,
            expected_seq: 1,
            acked_seq: 0,
            unacked: 0,
            first_corrupt_at: None,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn session_gen(&self) -> u64 {
        self.session_gen
    }

    pub fn slots(&self) -> usize {
        self.slots
    }

    pub fn expected_seq(&self) -> u64 {
        self.expected_seq
    }

    pub fn acked_seq(&self) -> u64 {
        self.acked_seq
    }

    /// Returns `true` if the next expected slot currently shows a transient torn mid-write
    /// within `corrupt_grace`.
    pub fn is_torn(&self) -> bool {
        self.first_corrupt_at.is_some()
    }

    /// Returns `true` if consumed batches have not yet been flushed to `ack.bin`.
    pub fn has_unacked(&self) -> bool {
        self.unacked > 0
    }

    /// Flush `ack.bin` immediately if any consumed batches have not yet been acknowledged.
    ///
    /// Returns `Ok(true)` if `ack.bin` was written, `Ok(false)` if already up-to-date.
    pub fn flush_ack_if_dirty(&mut self) -> io::Result<bool> {
        if self.unacked == 0 {
            return Ok(false);
        }
        let consumed = self.expected_seq.saturating_sub(1);
        write_ack_file(&self.dir, self.session_gen, consumed)?;
        self.acked_seq = consumed;
        self.unacked = 0;
        Ok(true)
    }

    /// Probe ONLY `slot_{(expected_seq - 1) % slots:02}.bin` and decode the next in-order batch.
    ///
    /// - Returns `Ok(None)` if not yet written or within `corrupt_grace` for a torn mid-write.
    /// - Escalates to [`DiskReadError::Corrupt`] if corruption persists `>= corrupt_grace`.
    /// - Advances `expected_seq`, increments `unacked`, and flushes `ack.bin` immediately when
    ///   `unacked >= (slots / 2).max(1)` (never dropping decoded frames if mid-ring ACK write hits
    ///   a transient I/O error; end-of-step `flush_ack_if_dirty` will retry).
    pub fn try_read_batch(&mut self) -> Result<Option<Vec<Frame>>, DiskReadError> {
        let expected_seq = self.expected_seq;
        let slot_idx = ((expected_seq - 1) as usize) % self.slots;
        let path = disk_io::slot_path(&self.dir, slot_idx);

        let Some(raw) =
            disk_io::read_slot_batch_bytes(&path, self.session_gen, expected_seq, SLOT_PROBE_LEN)?
        else {
            self.first_corrupt_at = None;
            return Ok(None);
        };

        let decoded = match decode_batch(&raw, self.session_gen) {
            Ok(d) => d,
            Err(source) => {
                let first = self.first_corrupt_at.get_or_insert_with(Instant::now);
                if first.elapsed() >= self.corrupt_grace {
                    return Err(DiskReadError::Corrupt { path, source });
                }
                return Ok(None);
            }
        };

        if decoded.header.batch_seq != expected_seq {
            return Err(DiskReadError::SeqMismatch {
                path,
                expected: expected_seq,
                actual: decoded.header.batch_seq,
            });
        }

        self.first_corrupt_at = None;
        self.expected_seq = self
            .expected_seq
            .checked_add(1)
            .expect("ring read sequence overflow");
        self.unacked += 1;

        if self.unacked >= (self.slots / 2).max(1) {
            // Best-effort mid-ring flush; if transient I/O fails, `unacked` stays > 0 so
            // `flush_ack_if_dirty()` retries without ever dropping `decoded.frames`.
            let _ = self.flush_ack_if_dirty();
        }

        Ok(Some(decoded.frames))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use super::*;
    use crate::protocol::MsgType;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(prefix: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "disk_proxy_tp_{prefix}_{}_{}",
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

    fn preallocate_ring_dir(dir: &Path, slots: usize, gen_num: u64) {
        for i in 0..slots {
            disk_io::ensure_preallocated_file(
                &disk_io::slot_path(dir, i),
                DEFAULT_SLOT_PREALLOC_LEN,
            )
            .unwrap();
        }
        disk_io::ensure_preallocated_file(&disk_io::ack_file_path(dir), ACK_FILE_LEN).unwrap();
        write_ack_file(dir, gen_num, 0).unwrap();
    }

    #[test]
    fn test_config_default_and_validation() {
        let cfg = DiskTransportConfig::default();
        assert_eq!(cfg.slots(), RING_SLOTS);
        assert_eq!(RING_SLOTS, 16);
        assert_eq!(cfg.corrupt_grace(), Duration::from_secs(3));
        assert_eq!(cfg.batch_window, Duration::from_millis(5));
        assert_eq!(cfg.max_batch_bytes, 512 * 1024);
        assert_eq!(cfg.poll_interval, Duration::from_millis(10));
        assert_eq!(cfg.idle_poll_interval(), Duration::from_millis(40));
        assert!(cfg.validate().is_ok());

        // Derived idle_poll_interval scales 4x clamped to [40ms, 200ms] (and >= poll_interval).
        let fast = DiskTransportConfig::new(
            Duration::from_millis(2),
            512 * 1024,
            Duration::from_millis(5),
        );
        assert_eq!(fast.idle_poll_interval(), Duration::from_millis(40));
        let mid = DiskTransportConfig::new(
            Duration::from_millis(5),
            512 * 1024,
            Duration::from_millis(30),
        );
        assert_eq!(mid.idle_poll_interval(), Duration::from_millis(120));
        let slow = DiskTransportConfig::new(
            Duration::from_millis(5),
            512 * 1024,
            Duration::from_millis(80),
        );
        assert_eq!(slow.idle_poll_interval(), Duration::from_millis(200));
        let very_slow = DiskTransportConfig::new(
            Duration::from_millis(5),
            512 * 1024,
            Duration::from_millis(250),
        );
        assert_eq!(very_slow.idle_poll_interval(), Duration::from_millis(250));

        let bad = cfg.clone().with_corrupt_grace(Duration::ZERO);
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.max_batch_bytes = FRAME_HEADER_LEN - 1;
        assert!(bad.validate().is_err());

        let mut bad = cfg;
        bad.poll_interval = Duration::ZERO;
        assert!(bad.validate().is_err());
    }

    #[test]
    fn test_ack_file_32b_roundtrip_gen_mismatch_and_corrupt() {
        let tmp = TempDir::new("ring_ack");
        let dir = tmp.path();

        assert!(read_ack_file(dir, 1).unwrap().is_none());
        disk_io::ensure_preallocated_file(&disk_io::ack_file_path(dir), ACK_FILE_LEN).unwrap();
        assert!(read_ack_file(dir, 1).unwrap().is_none());

        write_ack_file(dir, 7, 34).unwrap();
        let raw = fs::read(disk_io::ack_file_path(dir)).unwrap();
        assert_eq!(raw.len(), 32);
        assert_eq!(&raw[0..8], b"DSKACK02");
        assert_eq!(read_ack_file(dir, 7).unwrap(), Some(34));
        assert!(read_ack_file(dir, 8).unwrap().is_none());

        // Corrupted CRC returns None cleanly without panicking.
        let mut corrupt = raw;
        corrupt[31] ^= 0xFF;
        disk_io::write_in_place_writethrough(&disk_io::ack_file_path(dir), &corrupt).unwrap();
        assert!(read_ack_file(dir, 7).unwrap().is_none());
    }

    #[test]
    fn test_ring_wraparound_with_ack_backpressure_and_large_payload() {
        let tmp = TempDir::new("ring_wraparound");
        let dir = tmp.path().to_path_buf();
        let cfg = DiskTransportConfig::default();
        preallocate_ring_dir(&dir, 4, 1);

        let mut writer = SlotRingWriter::with_slots(dir.clone(), 1, cfg.clone(), 4);
        let mut reader = SlotRingReader::with_slots(dir.clone(), 1, cfg, 4);

        // Fill all 4 slots.
        for seq in 1u64..=4 {
            let payload = if seq == 3 {
                // Force >16 KiB multi-chunk read from same open handle.
                vec![(seq as u8).wrapping_mul(13); 48 * 1024]
            } else {
                format!("batch-{seq}").into_bytes()
            };
            assert_eq!(
                writer
                    .try_write_batch(&[Frame::new(1, MsgType::Data, payload)])
                    .unwrap(),
                seq
            );
        }

        // 5th batch MUST hit WindowFull — NEVER overwriting unread slot_00.bin!
        assert!(matches!(
            writer.try_write_batch(&[Frame::new(1, MsgType::Data, b"batch-5".as_slice())]),
            Err(DiskWriteError::WindowFull)
        ));
        assert_eq!(writer.next_seq(), 5);

        // Consume 2 batches -> threshold (4 / 2 = 2) flushes ack.bin automatically!
        let f1 = reader.try_read_batch().unwrap().unwrap();
        assert_eq!(f1[0].payload.as_ref(), b"batch-1");
        let f2 = reader.try_read_batch().unwrap().unwrap();
        assert_eq!(f2[0].payload.as_ref(), b"batch-2");
        assert_eq!(read_ack_file(&dir, 1).unwrap(), Some(2));

        // Now writer can wrap around into slots 0 & 1 (seq 5 & 6), then blocks again at seq 7!
        assert_eq!(
            writer
                .try_write_batch(&[Frame::new(1, MsgType::Data, b"batch-5".as_slice())])
                .unwrap(),
            5
        );
        assert_eq!(
            writer
                .try_write_batch(&[Frame::new(1, MsgType::Data, b"batch-6".as_slice())])
                .unwrap(),
            6
        );
        assert!(matches!(
            writer.try_write_batch(&[Frame::new(1, MsgType::Data, b"batch-7".as_slice())]),
            Err(DiskWriteError::WindowFull)
        ));

        // Verify batch 3 (48 KiB multi-chunk) + 4 + 5 + 6 drain in exact order.
        let f3 = reader.try_read_batch().unwrap().unwrap();
        assert_eq!(f3[0].payload.as_ref(), vec![39u8; 48 * 1024].as_slice());
        assert_eq!(
            reader.try_read_batch().unwrap().unwrap()[0]
                .payload
                .as_ref(),
            b"batch-4"
        );
        assert_eq!(
            reader.try_read_batch().unwrap().unwrap()[0]
                .payload
                .as_ref(),
            b"batch-5"
        );
        assert_eq!(
            reader.try_read_batch().unwrap().unwrap()[0]
                .payload
                .as_ref(),
            b"batch-6"
        );
        assert!(reader.try_read_batch().unwrap().is_none());
        assert!(!reader.flush_ack_if_dirty().unwrap());

        // Push 10 more batches sequentially verifying > slots wrap-around & explicit end-of-step ACK.
        for seq in 7u64..=16 {
            let msg = format!("wrap-{seq}").into_bytes();
            assert_eq!(
                writer
                    .try_write_batch(&[Frame::new(1, MsgType::Data, msg.clone())])
                    .unwrap(),
                seq
            );
            let got = reader.try_read_batch().unwrap().unwrap();
            assert_eq!(got[0].payload.as_ref(), msg.as_slice());
            let _ = reader.flush_ack_if_dirty().unwrap();
        }
        assert_eq!(read_ack_file(&dir, 1).unwrap(), Some(16));
    }

    #[test]
    fn test_ring_torn_read_recovery_and_corrupt_grace_escalation() {
        let tmp = TempDir::new("ring_torn");
        let dir = tmp.path().to_path_buf();
        let cfg = DiskTransportConfig::default().with_corrupt_grace(Duration::from_millis(60));
        preallocate_ring_dir(&dir, 4, 3);

        let mut reader = SlotRingReader::with_slots(dir.clone(), 3, cfg, 4);
        let frame = vec![Frame::new(
            1,
            MsgType::Data,
            b"recovered-payload".as_slice(),
        )];
        let valid_raw = encode_batch(3, 1, &frame).unwrap();

        // Simulate transient torn write (bad CRC) on slot_00.bin: returns Ok(None) during grace.
        let mut torn = valid_raw.clone();
        *torn.last_mut().unwrap() ^= 0xFF;
        let slot0 = disk_io::slot_path(&dir, 0);
        disk_io::write_in_place_writethrough(&slot0, &torn).unwrap();
        assert!(reader.try_read_batch().unwrap().is_none());
        assert!(reader.is_torn());
        assert_eq!(reader.expected_seq(), 1);

        // Writer finishes writing valid batch before corrupt_grace expires -> recovers cleanly!
        disk_io::write_in_place_writethrough(&slot0, &valid_raw).unwrap();
        assert_eq!(reader.try_read_batch().unwrap().unwrap(), frame);
        assert!(!reader.is_torn());
        assert_eq!(reader.expected_seq(), 2);

        // Persistent corruption on seq 2 past corrupt_grace -> escalates to DiskReadError::Corrupt.
        let mut corrupt2 = encode_batch(3, 2, &frame).unwrap();
        *corrupt2.last_mut().unwrap() ^= 0xAA;
        let slot1 = disk_io::slot_path(&dir, 1);
        disk_io::write_in_place_writethrough(&slot1, &corrupt2).unwrap();

        assert!(reader.try_read_batch().unwrap().is_none());
        thread::sleep(Duration::from_millis(75));
        let err = reader.try_read_batch().unwrap_err();
        assert!(matches!(
            err,
            DiskReadError::Corrupt {
                source: BatchDecodeError::CrcMismatch { .. },
                ..
            }
        ));
        assert_eq!(reader.expected_seq(), 2);

        // Unexpected valid-CRC sequence jump -> SeqMismatch.
        let wrong_seq = encode_batch(3, 9, &frame).unwrap();
        disk_io::write_in_place_writethrough(&slot1, &wrong_seq).unwrap();
        assert!(matches!(
            reader.try_read_batch().unwrap_err(),
            DiskReadError::SeqMismatch {
                expected: 2,
                actual: 9,
                ..
            }
        ));
    }

    #[test]
    fn test_ring_gen_reuse_across_takeover_without_deleting_files() {
        let tmp = TempDir::new("ring_gen_reuse");
        let dir = tmp.path().to_path_buf();
        let cfg = DiskTransportConfig::default();
        preallocate_ring_dir(&dir, 4, 1);

        let mut w1 = SlotRingWriter::with_slots(dir.clone(), 1, cfg.clone(), 4);
        w1.try_write_batch(&[
            Frame::new(1, MsgType::Connect, b"127.0.0.1:1".as_slice()),
            Frame::new(1, MsgType::Data, b"gen1-data".as_slice()),
        ])
        .unwrap();

        // Takeover to gen 2 resets ONLY ack.bin, keeping all slot files in-place!
        write_ack_file(&dir, 2, 0).unwrap();
        let mut r2 = SlotRingReader::with_slots(dir.clone(), 2, cfg.clone(), 4);
        assert!(r2.try_read_batch().unwrap().is_none());

        let mut w2 = SlotRingWriter::with_slots(dir, 2, cfg, 4);
        w2.try_write_batch(&[
            Frame::new(2, MsgType::Connect, b"127.0.0.1:2".as_slice()),
            Frame::new(2, MsgType::Data, b"gen2-data".as_slice()),
        ])
        .unwrap();

        let frames = r2.try_read_batch().unwrap().unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].conn_id, 2);
        assert_eq!(frames[0].msg_type, MsgType::Connect);
        assert_eq!(frames[1].payload.as_ref(), b"gen2-data");
    }
}
