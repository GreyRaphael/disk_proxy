use std::error::Error;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::disk_io;
use crate::protocol::{
    BatchDecodeError, BatchEncodeError, FRAME_HEADER_LEN, Frame, MAX_BATCH_PAYLOAD_LEN, crc32_ieee,
    decode_batch, encode_batch,
};

/// Default CTRL ring slot count.
pub const DEFAULT_CTRL_SLOTS: usize = 8;
/// Default DATA ring slot count.
pub const DEFAULT_DATA_SLOTS: usize = 16;
/// Minimum allowed ring slot count for CTRL and DATA lanes.
pub const MIN_RING_SLOTS: usize = 2;
/// Maximum allowed ring slot count for CTRL and DATA lanes.
pub const MAX_RING_SLOTS: usize = 256;
/// Default torn-read grace period before escalating slot decode errors to fatal corruption.
pub const DEFAULT_CORRUPT_GRACE: Duration = Duration::from_secs(3);
/// Fixed binary length of `ack.bin` in bytes:
/// `[8B "DSKACK01"][4B version][8B session_gen][8B acked_ctrl_seq][8B acked_data_seq][4B crc32]`.
pub const ACK_FILE_LEN: usize = 40;
/// Default initial pre-allocation size for fixed slot & metadata files (4 KiB).
pub const DEFAULT_SLOT_PREALLOC_LEN: usize = 4096;

const ACK_MAGIC: [u8; 8] = *b"DSKACK01";
const ACK_VERSION: u32 = 1;
const ACK_READ_TORN_RETRIES: u32 = 3;
const ACK_READ_TORN_DELAY_MS: u64 = 2;
const CTRL_SLOT_PROBE_LEN: usize = 4 * 1024;
const DATA_SLOT_PROBE_LEN: usize = 16 * 1024;

/// Tuning parameters for the unidirectional fixed-slot disk/SMB batch transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskTransportConfig {
    /// Coalescing window for batching outbound DATA frames before publishing a batch.
    pub batch_window: Duration,
    /// Soft byte cap per published batch.
    pub max_batch_bytes: usize,
    /// Number of pre-allocated CTRL slot files (`2..=256`).
    pub ctrl_slots: usize,
    /// Number of pre-allocated DATA slot files (`2..=256`).
    pub data_slots: usize,
    /// Sliding-window cap on unread outbound DATA batches (clamped to `data_slots`).
    pub max_inflight_batches: usize,
    /// Active polling interval when traffic is flowing.
    pub poll_interval: Duration,
    /// Relaxed polling interval when the channel is idle.
    pub idle_poll_interval: Duration,
    /// Grace window for transient torn mid-write reads before escalating to fatal corruption.
    pub corrupt_grace: Duration,
}

impl Default for DiskTransportConfig {
    fn default() -> Self {
        Self {
            batch_window: Duration::from_millis(5),
            max_batch_bytes: 512 * 1024,
            ctrl_slots: DEFAULT_CTRL_SLOTS,
            data_slots: DEFAULT_DATA_SLOTS,
            max_inflight_batches: 16,
            poll_interval: Duration::from_millis(10),
            idle_poll_interval: Duration::from_millis(40),
            corrupt_grace: DEFAULT_CORRUPT_GRACE,
        }
    }
}

impl DiskTransportConfig {
    /// Validate configuration invariants.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_RING_SLOTS..=MAX_RING_SLOTS).contains(&self.ctrl_slots) {
            return Err(format!(
                "ctrl_slots ({}) must be in {MIN_RING_SLOTS}..={MAX_RING_SLOTS}",
                self.ctrl_slots
            ));
        }
        if !(MIN_RING_SLOTS..=MAX_RING_SLOTS).contains(&self.data_slots) {
            return Err(format!(
                "data_slots ({}) must be in {MIN_RING_SLOTS}..={MAX_RING_SLOTS}",
                self.data_slots
            ));
        }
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
        if self.max_inflight_batches == 0 {
            return Err("max_inflight_batches must be >= 1".to_string());
        }
        if self.poll_interval.is_zero() {
            return Err("poll_interval must be > 0".to_string());
        }
        if self.idle_poll_interval < self.poll_interval {
            return Err(format!(
                "idle_poll_interval ({:?}) must be >= poll_interval ({:?})",
                self.idle_poll_interval, self.poll_interval
            ));
        }
        Ok(())
    }
}

/// Logical priority lane within a unidirectional slot directory (`slots/h2p/` or `slots/p2h/`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BatchKind {
    Ctrl,
    Data,
}

impl fmt::Display for BatchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ctrl => f.write_str("CTRL"),
            Self::Data => f.write_str("DATA"),
        }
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

/// Write the 40-byte CRC32-protected ACK file (`<dir>/ack.bin`) in-place via
/// [`disk_io::write_in_place_writethrough`].
///
/// Wire format:
/// `[8B "DSKACK01"][4B version LE][8B session_gen LE][8B acked_ctrl_seq LE][8B acked_data_seq LE][4B crc32 LE]`.
pub fn write_ack_file(
    dir: &Path,
    session_gen: u64,
    acked_ctrl_seq: u64,
    acked_data_seq: u64,
) -> io::Result<()> {
    let mut buf = [0u8; ACK_FILE_LEN];
    buf[0..8].copy_from_slice(&ACK_MAGIC);
    buf[8..12].copy_from_slice(&ACK_VERSION.to_le_bytes());
    buf[12..20].copy_from_slice(&session_gen.to_le_bytes());
    buf[20..28].copy_from_slice(&acked_ctrl_seq.to_le_bytes());
    buf[28..36].copy_from_slice(&acked_data_seq.to_le_bytes());
    let crc = crc32_ieee(&buf[..36]);
    buf[36..40].copy_from_slice(&crc.to_le_bytes());
    disk_io::write_in_place_writethrough(&disk_io::ack_file_path(dir), &buf)
}

/// Read and verify `<dir>/ack.bin` for `expected_gen`, returning `Ok(Some((acked_ctrl, acked_data)))`.
///
/// Returns `Ok(None)` if `ack.bin` does not exist, is zeroed, belongs to a different generation,
/// or fails CRC32 verification (with short retries for mid-write races).
pub fn read_ack_file(dir: &Path, expected_gen: u64) -> io::Result<Option<(u64, u64)>> {
    let path = disk_io::ack_file_path(dir);
    for attempt in 0..=ACK_READ_TORN_RETRIES {
        let buf = match disk_io::read_file_shared_prefix(&path, ACK_FILE_LEN) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        if buf.len() < ACK_FILE_LEN || buf[..8].iter().all(|&b| b == 0) {
            return Ok(None);
        }
        if buf[..8] != ACK_MAGIC {
            if attempt < ACK_READ_TORN_RETRIES {
                thread::sleep(Duration::from_millis(ACK_READ_TORN_DELAY_MS));
                continue;
            }
            return Ok(None);
        }

        let version = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let session_gen = u64::from_le_bytes([
            buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
        ]);
        let acked_ctrl_seq = u64::from_le_bytes([
            buf[20], buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27],
        ]);
        let acked_data_seq = u64::from_le_bytes([
            buf[28], buf[29], buf[30], buf[31], buf[32], buf[33], buf[34], buf[35],
        ]);
        let expected_crc = u32::from_le_bytes([buf[36], buf[37], buf[38], buf[39]]);
        let actual_crc = crc32_ieee(&buf[..36]);

        if version != ACK_VERSION || actual_crc != expected_crc {
            if attempt < ACK_READ_TORN_RETRIES {
                thread::sleep(Duration::from_millis(ACK_READ_TORN_DELAY_MS));
                continue;
            }
            return Ok(None);
        }

        if session_gen != expected_gen {
            return Ok(None);
        }

        return Ok(Some((acked_ctrl_seq, acked_data_seq)));
    }
    Ok(None)
}

/// Fixed pre-allocated slot ring writer (`c_slot_00..` & `d_slot_00..`) with ACK backpressure.
///
/// Hot path performs ZERO file creates, renames, deletes, or `read_dir` scans — only in-place
/// `WriteThrough` slot overwrites and on-demand `ack.bin` reads when the cached window fills.
pub struct SlotBatchWriter {
    dir: PathBuf,
    session_gen: u64,
    config: DiskTransportConfig,
    ctrl_slots: usize,
    data_slots: usize,
    data_window: usize,
    next_ctrl_seq: u64,
    next_data_seq: u64,
    cached_acked_ctrl_seq: u64,
    cached_acked_data_seq: u64,
}

impl SlotBatchWriter {
    /// Create a new slot ring batch writer targeting `dir` for `session_gen` (sequences start at 1).
    pub fn new(dir: PathBuf, session_gen: u64, config: DiskTransportConfig) -> Self {
        let ctrl_slots = config.ctrl_slots.clamp(MIN_RING_SLOTS, MAX_RING_SLOTS);
        let data_slots = config.data_slots.clamp(MIN_RING_SLOTS, MAX_RING_SLOTS);
        let data_window = data_slots.min(config.max_inflight_batches.max(1)).max(1);
        Self {
            dir,
            session_gen,
            config,
            ctrl_slots,
            data_slots,
            data_window,
            next_ctrl_seq: 1,
            next_data_seq: 1,
            cached_acked_ctrl_seq: 0,
            cached_acked_data_seq: 0,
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

    pub fn next_ctrl_seq(&self) -> u64 {
        self.next_ctrl_seq
    }

    pub fn next_data_seq(&self) -> u64 {
        self.next_data_seq
    }

    fn refresh_ack(&mut self) -> io::Result<()> {
        if let Some((acked_ctrl, acked_data)) = read_ack_file(&self.dir, self.session_gen)? {
            let max_written_ctrl = self.next_ctrl_seq.saturating_sub(1);
            let max_written_data = self.next_data_seq.saturating_sub(1);
            self.cached_acked_ctrl_seq = self
                .cached_acked_ctrl_seq
                .max(acked_ctrl.min(max_written_ctrl));
            self.cached_acked_data_seq = self
                .cached_acked_data_seq
                .max(acked_data.min(max_written_data));
        }
        Ok(())
    }

    /// Write the next CTRL batch into `c_slot_{(seq - 1) % ctrl_slots}.bin` in-place.
    ///
    /// Returns [`DiskWriteError::WindowFull`] if all `ctrl_slots` are still unacknowledged by the
    /// remote reader, guaranteeing an unread CTRL slot is never overwritten.
    pub fn write_ctrl_batch(&mut self, frames: &[Frame]) -> Result<u64, DiskWriteError> {
        let seq = self.next_ctrl_seq;
        let encoded = encode_batch(self.session_gen, seq, frames)?;

        let window = self.ctrl_slots as u64;
        if seq.saturating_sub(self.cached_acked_ctrl_seq) > window {
            self.refresh_ack()?;
            if seq.saturating_sub(self.cached_acked_ctrl_seq) > window {
                return Err(DiskWriteError::WindowFull);
            }
        }

        let slot_idx = ((seq - 1) as usize) % self.ctrl_slots;
        let path = disk_io::ctrl_slot_path(&self.dir, slot_idx);
        disk_io::write_in_place_writethrough(&path, &encoded)?;
        self.next_ctrl_seq = self
            .next_ctrl_seq
            .checked_add(1)
            .expect("ctrl batch sequence overflow");
        Ok(seq)
    }

    /// Write the next DATA batch into `d_slot_{(seq - 1) % data_slots}.bin` in-place.
    ///
    /// Returns [`DiskWriteError::WindowFull`] when `next_data_seq - cached_acked_data_seq > window`
    /// (`window = data_slots.min(max_inflight_batches)`), guaranteeing an unread DATA slot is never
    /// overwritten.
    pub fn try_write_data_batch(&mut self, frames: &[Frame]) -> Result<u64, DiskWriteError> {
        let seq = self.next_data_seq;
        let encoded = encode_batch(self.session_gen, seq, frames)?;

        let window = self.data_window as u64;
        if seq.saturating_sub(self.cached_acked_data_seq) > window {
            self.refresh_ack()?;
            if seq.saturating_sub(self.cached_acked_data_seq) > window {
                return Err(DiskWriteError::WindowFull);
            }
        }

        let slot_idx = ((seq - 1) as usize) % self.data_slots;
        let path = disk_io::data_slot_path(&self.dir, slot_idx);
        disk_io::write_in_place_writethrough(&path, &encoded)?;
        self.next_data_seq = self
            .next_data_seq
            .checked_add(1)
            .expect("data batch sequence overflow");
        Ok(seq)
    }
}

/// Fixed pre-allocated slot ring reader probing only the single next expected CTRL/DATA slot file.
///
/// Hot path performs ZERO `read_dir` calls and ZERO file deletes — only fresh shared reads of
/// `c_slot_{(expected_ctrl_seq - 1) % ctrl_slots}.bin`, `d_slot_{(expected_data_seq - 1) % data_slots}.bin`,
/// and in-place `WriteThrough` updates to `ack.bin`.
pub struct SlotBatchReader {
    dir: PathBuf,
    session_gen: u64,
    ctrl_slots: usize,
    data_slots: usize,
    corrupt_grace: Duration,
    expected_ctrl_seq: u64,
    expected_data_seq: u64,
    acked_ctrl_seq: u64,
    acked_data_seq: u64,
    prefetched_ctrl: Option<Vec<Frame>>,
    ctrl_error_pending: bool,
    ctrl_first_corrupt_at: Option<Instant>,
    data_first_corrupt_at: Option<Instant>,
}

impl SlotBatchReader {
    /// Create a new slot ring batch reader for `dir` expecting `session_gen` (sequences start at 1).
    pub fn new(dir: PathBuf, session_gen: u64, config: DiskTransportConfig) -> Self {
        let ctrl_slots = config.ctrl_slots.clamp(MIN_RING_SLOTS, MAX_RING_SLOTS);
        let data_slots = config.data_slots.clamp(MIN_RING_SLOTS, MAX_RING_SLOTS);
        Self {
            dir,
            session_gen,
            ctrl_slots,
            data_slots,
            corrupt_grace: config.corrupt_grace,
            expected_ctrl_seq: 1,
            expected_data_seq: 1,
            acked_ctrl_seq: 0,
            acked_data_seq: 0,
            prefetched_ctrl: None,
            ctrl_error_pending: false,
            ctrl_first_corrupt_at: None,
            data_first_corrupt_at: None,
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn session_gen(&self) -> u64 {
        self.session_gen
    }

    pub fn expected_ctrl_seq(&self) -> u64 {
        self.expected_ctrl_seq
    }

    pub fn expected_data_seq(&self) -> u64 {
        self.expected_data_seq
    }

    /// Return true if the next expected CTRL batch is already prefetched or has a pending
    /// fatal CTRL error that must be surfaced before any DATA is read or dispatched.
    pub fn has_pending_ctrl(&self) -> bool {
        self.prefetched_ctrl.is_some() || self.ctrl_error_pending
    }

    /// Return true if the next expected CTRL slot currently shows a transient torn mid-write
    /// within `corrupt_grace` (so DATA reading/dispatch must hold until CTRL resolves).
    pub fn is_ctrl_torn(&self) -> bool {
        self.ctrl_first_corrupt_at.is_some()
    }

    /// Probe the next expected CTRL slot file once and cache its decoded frames in `prefetched_ctrl`
    /// so a subsequent [`Self::try_read_ctrl_batch`] never issues a duplicate SMB read.
    pub fn refresh_ctrl_available(&mut self) -> io::Result<bool> {
        if self.prefetched_ctrl.is_some() || self.ctrl_error_pending {
            return Ok(true);
        }

        let expected_seq = self.expected_ctrl_seq;
        let slot_idx = ((expected_seq - 1) as usize) % self.ctrl_slots;
        let path = disk_io::ctrl_slot_path(&self.dir, slot_idx);
        let Some(raw) = disk_io::read_slot_batch_bytes(
            &path,
            self.session_gen,
            expected_seq,
            CTRL_SLOT_PROBE_LEN,
        )?
        else {
            self.ctrl_first_corrupt_at = None;
            self.ctrl_error_pending = false;
            return Ok(false);
        };

        match decode_batch(&raw, self.session_gen) {
            Ok(decoded) if decoded.header.batch_seq == expected_seq => {
                self.ctrl_first_corrupt_at = None;
                self.ctrl_error_pending = false;
                self.prefetched_ctrl = Some(decoded.frames);
                Ok(true)
            }
            Ok(_) => {
                // Valid CRC with an unexpected higher sequence number: mark pending so
                // `has_pending_ctrl()` stays true and `try_read_ctrl_batch` surfaces `SeqMismatch`.
                self.ctrl_first_corrupt_at = None;
                self.ctrl_error_pending = true;
                Ok(true)
            }
            Err(_) => {
                let first = self.ctrl_first_corrupt_at.get_or_insert_with(Instant::now);
                if first.elapsed() >= self.corrupt_grace {
                    self.ctrl_error_pending = true;
                    Ok(true)
                } else {
                    self.ctrl_error_pending = false;
                    Ok(false)
                }
            }
        }
    }

    /// Flush `ack.bin` immediately if any consumed CTRL or DATA batches have not yet been acked.
    ///
    /// Returns `Ok(true)` if `ack.bin` was written, `Ok(false)` if already up-to-date.
    pub fn flush_ack_if_dirty(&mut self) -> io::Result<bool> {
        let consumed_ctrl = self.expected_ctrl_seq.saturating_sub(1);
        let consumed_data = self.expected_data_seq.saturating_sub(1);
        if consumed_ctrl == self.acked_ctrl_seq && consumed_data == self.acked_data_seq {
            return Ok(false);
        }
        write_ack_file(&self.dir, self.session_gen, consumed_ctrl, consumed_data)?;
        self.acked_ctrl_seq = consumed_ctrl;
        self.acked_data_seq = consumed_data;
        Ok(true)
    }

    fn maybe_flush_ack_threshold(&mut self) -> io::Result<()> {
        let consumed_ctrl = self.expected_ctrl_seq.saturating_sub(1);
        let consumed_data = self.expected_data_seq.saturating_sub(1);
        let unacked_ctrl = consumed_ctrl.saturating_sub(self.acked_ctrl_seq);
        let unacked_data = consumed_data.saturating_sub(self.acked_data_seq);
        let ctrl_threshold = (self.ctrl_slots / 2).max(1) as u64;
        let data_threshold = (self.data_slots / 2).max(1) as u64;
        if unacked_ctrl >= ctrl_threshold || unacked_data >= data_threshold {
            let _ = self.flush_ack_if_dirty()?;
        }
        Ok(())
    }

    /// Try to read the next strictly ordered CTRL batch from its fixed ring slot.
    pub fn try_read_ctrl_batch(&mut self) -> Result<Option<Vec<Frame>>, DiskReadError> {
        self.ctrl_error_pending = false;
        if let Some(frames) = self.prefetched_ctrl.take() {
            self.ctrl_first_corrupt_at = None;
            self.expected_ctrl_seq = self
                .expected_ctrl_seq
                .checked_add(1)
                .expect("ctrl read sequence overflow");
            self.maybe_flush_ack_threshold()?;
            return Ok(Some(frames));
        }
        self.try_read_slot(BatchKind::Ctrl)
    }

    /// Try to read the next strictly ordered DATA batch from its fixed ring slot.
    pub fn try_read_data_batch(&mut self) -> Result<Option<Vec<Frame>>, DiskReadError> {
        self.try_read_slot(BatchKind::Data)
    }

    fn try_read_slot(&mut self, kind: BatchKind) -> Result<Option<Vec<Frame>>, DiskReadError> {
        let (expected_seq, slots, probe_len) = match kind {
            BatchKind::Ctrl => (self.expected_ctrl_seq, self.ctrl_slots, CTRL_SLOT_PROBE_LEN),
            BatchKind::Data => (self.expected_data_seq, self.data_slots, DATA_SLOT_PROBE_LEN),
        };
        let slot_idx = ((expected_seq - 1) as usize) % slots;
        let path = disk_io::slot_file_path(&self.dir, kind, slot_idx);

        let Some(raw) =
            disk_io::read_slot_batch_bytes(&path, self.session_gen, expected_seq, probe_len)?
        else {
            match kind {
                BatchKind::Ctrl => self.ctrl_first_corrupt_at = None,
                BatchKind::Data => self.data_first_corrupt_at = None,
            }
            return Ok(None);
        };

        let decoded = match decode_batch(&raw, self.session_gen) {
            Ok(d) => d,
            Err(source) => {
                // In-place overwrite on SMB is not atomic across multi-packet writes: tolerate
                // transient CRC/truncation errors up to `corrupt_grace` before escalating.
                let first_slot = match kind {
                    BatchKind::Ctrl => &mut self.ctrl_first_corrupt_at,
                    BatchKind::Data => &mut self.data_first_corrupt_at,
                };
                let first = first_slot.get_or_insert_with(Instant::now);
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

        match kind {
            BatchKind::Ctrl => {
                self.ctrl_first_corrupt_at = None;
                self.expected_ctrl_seq = self
                    .expected_ctrl_seq
                    .checked_add(1)
                    .expect("ctrl read sequence overflow");
            }
            BatchKind::Data => {
                self.data_first_corrupt_at = None;
                self.expected_data_seq = self
                    .expected_data_seq
                    .checked_add(1)
                    .expect("data read sequence overflow");
            }
        }
        self.maybe_flush_ack_threshold()?;

        Ok(Some(decoded.frames))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::protocol::{CloseReason, MsgType};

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

    fn preallocate_slot_dir(dir: &Path, ctrl_slots: usize, data_slots: usize, gen_num: u64) {
        for i in 0..ctrl_slots {
            disk_io::ensure_preallocated_file(
                &disk_io::ctrl_slot_path(dir, i),
                DEFAULT_SLOT_PREALLOC_LEN,
            )
            .unwrap();
        }
        for i in 0..data_slots {
            disk_io::ensure_preallocated_file(
                &disk_io::data_slot_path(dir, i),
                DEFAULT_SLOT_PREALLOC_LEN,
            )
            .unwrap();
        }
        disk_io::ensure_preallocated_file(&disk_io::ack_file_path(dir), ACK_FILE_LEN).unwrap();
        write_ack_file(dir, gen_num, 0, 0).unwrap();
    }

    #[test]
    fn test_config_default_and_validation() {
        let cfg = DiskTransportConfig::default();
        assert_eq!(cfg.ctrl_slots, DEFAULT_CTRL_SLOTS);
        assert_eq!(cfg.data_slots, DEFAULT_DATA_SLOTS);
        assert_eq!(cfg.corrupt_grace, Duration::from_secs(3));
        assert_eq!(cfg.batch_window, Duration::from_millis(5));
        assert_eq!(cfg.max_batch_bytes, 512 * 1024);
        assert_eq!(cfg.max_inflight_batches, 16);
        assert_eq!(cfg.poll_interval, Duration::from_millis(10));
        assert_eq!(cfg.idle_poll_interval, Duration::from_millis(40));
        assert!(cfg.validate().is_ok());

        let mut bad = cfg.clone();
        bad.ctrl_slots = 1;
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.ctrl_slots = MAX_RING_SLOTS + 1;
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.data_slots = 1;
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.corrupt_grace = Duration::ZERO;
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.max_inflight_batches = 0;
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.max_batch_bytes = FRAME_HEADER_LEN - 1;
        assert!(bad.validate().is_err());

        let mut bad = cfg.clone();
        bad.poll_interval = Duration::ZERO;
        assert!(bad.validate().is_err());

        let mut bad = cfg;
        bad.idle_poll_interval = Duration::from_millis(5);
        assert!(bad.validate().is_err());
    }

    #[test]
    fn test_ack_file_roundtrip_gen_mismatch_and_corrupt() {
        let tmp = TempDir::new("slot_ack");
        let dir = tmp.path();

        assert!(read_ack_file(dir, 1).unwrap().is_none());
        disk_io::ensure_preallocated_file(&disk_io::ack_file_path(dir), ACK_FILE_LEN).unwrap();
        assert!(read_ack_file(dir, 1).unwrap().is_none());

        write_ack_file(dir, 7, 12, 34).unwrap();
        assert_eq!(read_ack_file(dir, 7).unwrap(), Some((12, 34)));
        assert!(read_ack_file(dir, 8).unwrap().is_none());

        // Corrupted CRC returns None cleanly without panicking.
        let mut raw = fs::read(disk_io::ack_file_path(dir)).unwrap();
        raw[39] ^= 0xFF;
        disk_io::write_in_place_writethrough(&disk_io::ack_file_path(dir), &raw).unwrap();
        assert!(read_ack_file(dir, 7).unwrap().is_none());
    }

    #[test]
    fn test_slot_wraparound_with_ack_backpressure_and_large_payload() {
        let tmp = TempDir::new("slot_wraparound");
        let dir = tmp.path().to_path_buf();
        let cfg = DiskTransportConfig {
            ctrl_slots: 4,
            data_slots: 4,
            max_inflight_batches: 4,
            ..DiskTransportConfig::default()
        };
        preallocate_slot_dir(&dir, cfg.ctrl_slots, cfg.data_slots, 1);

        let mut writer = SlotBatchWriter::new(dir.clone(), 1, cfg.clone());
        let mut reader = SlotBatchReader::new(dir.clone(), 1, cfg);

        // Fill all 4 DATA slots.
        for seq in 1u64..=4 {
            let payload = if seq == 3 {
                // Force >16 KiB multi-chunk read from same handle.
                vec![(seq as u8).wrapping_mul(13); 48 * 1024]
            } else {
                format!("batch-{seq}").into_bytes()
            };
            assert_eq!(
                writer
                    .try_write_data_batch(&[Frame::new(1, MsgType::Data, payload)])
                    .unwrap(),
                seq
            );
        }

        // 5th DATA batch MUST hit WindowFull — never overwriting unread slot 0!
        assert!(matches!(
            writer.try_write_data_batch(&[Frame::new(1, MsgType::Data, b"batch-5".as_slice())]),
            Err(DiskWriteError::WindowFull)
        ));
        assert_eq!(writer.next_data_seq(), 5);

        // Consume 2 batches -> threshold (4 / 2 = 2) flushes ack.bin automatically!
        let f1 = reader.try_read_data_batch().unwrap().unwrap();
        assert_eq!(f1[0].payload.as_ref(), b"batch-1");
        let f2 = reader.try_read_data_batch().unwrap().unwrap();
        assert_eq!(f2[0].payload.as_ref(), b"batch-2");
        assert_eq!(read_ack_file(&dir, 1).unwrap(), Some((0, 2)));

        // Now writer can wrap around into slots 0 & 1 (seq 5 & 6), then blocks again at seq 7!
        assert_eq!(
            writer
                .try_write_data_batch(&[Frame::new(1, MsgType::Data, b"batch-5".as_slice())])
                .unwrap(),
            5
        );
        assert_eq!(
            writer
                .try_write_data_batch(&[Frame::new(1, MsgType::Data, b"batch-6".as_slice())])
                .unwrap(),
            6
        );
        assert!(matches!(
            writer.try_write_data_batch(&[Frame::new(1, MsgType::Data, b"batch-7".as_slice())]),
            Err(DiskWriteError::WindowFull)
        ));

        // Verify batch 3 (48 KiB multi-chunk) + 4 + 5 + 6 drain in exact order.
        let f3 = reader.try_read_data_batch().unwrap().unwrap();
        assert_eq!(f3[0].payload.as_ref(), vec![39u8; 48 * 1024].as_slice());
        assert_eq!(
            reader.try_read_data_batch().unwrap().unwrap()[0]
                .payload
                .as_ref(),
            b"batch-4"
        );
        assert_eq!(
            reader.try_read_data_batch().unwrap().unwrap()[0]
                .payload
                .as_ref(),
            b"batch-5"
        );
        assert_eq!(
            reader.try_read_data_batch().unwrap().unwrap()[0]
                .payload
                .as_ref(),
            b"batch-6"
        );
        assert!(reader.try_read_data_batch().unwrap().is_none());
        assert!(!reader.flush_ack_if_dirty().unwrap());

        // Push 10 more batches sequentially verifying > data_slots wrap-around & explicit end-of-step ACK.
        for seq in 7u64..=16 {
            let msg = format!("wrap-{seq}").into_bytes();
            assert_eq!(
                writer
                    .try_write_data_batch(&[Frame::new(1, MsgType::Data, msg.clone())])
                    .unwrap(),
                seq
            );
            let got = reader.try_read_data_batch().unwrap().unwrap();
            assert_eq!(got[0].payload.as_ref(), msg.as_slice());
            let _ = reader.flush_ack_if_dirty().unwrap();
        }
        assert_eq!(read_ack_file(&dir, 1).unwrap(), Some((0, 16)));
    }

    #[test]
    fn test_slot_ctrl_bypasses_data_window_full() {
        let tmp = TempDir::new("slot_ctrl_bypass");
        let dir = tmp.path().to_path_buf();
        let cfg = DiskTransportConfig {
            ctrl_slots: 4,
            data_slots: 2,
            max_inflight_batches: 2,
            ..DiskTransportConfig::default()
        };
        preallocate_slot_dir(&dir, cfg.ctrl_slots, cfg.data_slots, 1);

        let mut writer = SlotBatchWriter::new(dir.clone(), 1, cfg.clone());
        let mut reader = SlotBatchReader::new(dir, 1, cfg);

        assert_eq!(
            writer
                .try_write_data_batch(&[Frame::new(1, MsgType::Data, b"d1".as_slice())])
                .unwrap(),
            1
        );
        assert_eq!(
            writer
                .try_write_data_batch(&[Frame::new(1, MsgType::Data, b"d2".as_slice())])
                .unwrap(),
            2
        );
        assert!(matches!(
            writer.try_write_data_batch(&[Frame::new(1, MsgType::Data, b"d3".as_slice())]),
            Err(DiskWriteError::WindowFull)
        ));

        // CTRL lane remains completely open while DATA window is saturated.
        let ctrl = vec![Frame::new(
            1,
            MsgType::Close,
            CloseReason::Normal.to_payload(),
        )];
        assert_eq!(writer.write_ctrl_batch(&ctrl).unwrap(), 1);
        assert!(reader.refresh_ctrl_available().unwrap());
        assert_eq!(reader.try_read_ctrl_batch().unwrap().unwrap(), ctrl);
    }

    #[test]
    fn test_slot_ctrl_window_backpressure_and_prefetch_dedup() {
        let tmp = TempDir::new("slot_ctrl_bp");
        let dir = tmp.path().to_path_buf();
        let cfg = DiskTransportConfig {
            ctrl_slots: 3,
            data_slots: 4,
            ..DiskTransportConfig::default()
        };
        preallocate_slot_dir(&dir, cfg.ctrl_slots, cfg.data_slots, 2);

        let mut writer = SlotBatchWriter::new(dir.clone(), 2, cfg.clone());
        let mut reader = SlotBatchReader::new(dir.clone(), 2, cfg);

        for seq in 1u64..=3 {
            let frame = Frame::new(
                seq as u32,
                MsgType::Connect,
                format!("127.0.0.1:{seq}").into_bytes(),
            );
            assert_eq!(writer.write_ctrl_batch(&[frame]).unwrap(), seq);
        }
        // 4th CTRL batch hits ctrl_slots window full -> must NOT overwrite slot 0!
        assert!(matches!(
            writer.write_ctrl_batch(&[Frame::new(4, MsgType::Connect, b"127.0.0.1:4".as_slice())]),
            Err(DiskWriteError::WindowFull)
        ));

        // `refresh_ctrl_available` prefetches seq 1 into `prefetched_ctrl`.
        assert!(!reader.has_pending_ctrl());
        assert!(reader.refresh_ctrl_available().unwrap());
        assert!(reader.has_pending_ctrl());

        // Consume seq 1 via prefetch without re-reading disk (even if file were overwritten later).
        let c1 = reader.try_read_ctrl_batch().unwrap().unwrap();
        assert_eq!(c1[0].conn_id, 1);
        assert!(!reader.has_pending_ctrl());
        // With ctrl_slots=3, threshold = (3/2).max(1) = 1 -> ack flushed immediately!
        assert_eq!(read_ack_file(&dir, 2).unwrap(), Some((1, 0)));

        // Writer can now publish seq 4 into slot 0 cleanly.
        assert_eq!(
            writer
                .write_ctrl_batch(&[Frame::new(4, MsgType::Connect, b"127.0.0.1:4".as_slice())])
                .unwrap(),
            4
        );
        for expected_id in 2u32..=4 {
            let got = reader.try_read_ctrl_batch().unwrap().unwrap();
            assert_eq!(got[0].conn_id, expected_id);
        }
        assert!(reader.try_read_ctrl_batch().unwrap().is_none());
    }

    #[test]
    fn test_slot_torn_read_recovery_and_corrupt_grace_escalation() {
        let tmp = TempDir::new("slot_torn");
        let dir = tmp.path().to_path_buf();
        let cfg = DiskTransportConfig {
            ctrl_slots: 4,
            data_slots: 4,
            corrupt_grace: Duration::from_millis(60),
            ..DiskTransportConfig::default()
        };
        preallocate_slot_dir(&dir, cfg.ctrl_slots, cfg.data_slots, 3);

        let mut reader = SlotBatchReader::new(dir.clone(), 3, cfg);
        let frame = vec![Frame::new(
            1,
            MsgType::Data,
            b"recovered-payload".as_slice(),
        )];
        let valid_raw = encode_batch(3, 1, &frame).unwrap();

        // Simulate transient torn write (bad CRC) on slot 0: must return Ok(None) during grace.
        let mut torn = valid_raw.clone();
        *torn.last_mut().unwrap() ^= 0xFF;
        let slot0 = disk_io::data_slot_path(&dir, 0);
        disk_io::write_in_place_writethrough(&slot0, &torn).unwrap();
        assert!(reader.try_read_data_batch().unwrap().is_none());
        assert_eq!(reader.expected_data_seq(), 1);

        // Writer finishes writing valid batch before corrupt_grace expires -> recovers cleanly!
        disk_io::write_in_place_writethrough(&slot0, &valid_raw).unwrap();
        assert_eq!(reader.try_read_data_batch().unwrap().unwrap(), frame);
        assert_eq!(reader.expected_data_seq(), 2);

        // Persistent corruption on seq 2 past corrupt_grace -> escalates to DiskReadError::Corrupt.
        let valid2 = encode_batch(3, 2, &frame).unwrap();
        let mut corrupt2 = valid2;
        *corrupt2.last_mut().unwrap() ^= 0xAA;
        let slot1 = disk_io::data_slot_path(&dir, 1);
        disk_io::write_in_place_writethrough(&slot1, &corrupt2).unwrap();

        assert!(reader.try_read_data_batch().unwrap().is_none());
        thread::sleep(Duration::from_millis(75));
        let err = reader.try_read_data_batch().unwrap_err();
        assert!(matches!(
            err,
            DiskReadError::Corrupt {
                source: BatchDecodeError::CrcMismatch { .. },
                ..
            }
        ));
        assert_eq!(reader.expected_data_seq(), 2);

        // CTRL torn-write state (`is_ctrl_torn`) and `ctrl_error_pending` via `refresh_ctrl_available`.
        let ctrl_frame = vec![Frame::new(1, MsgType::Connect, b"127.0.0.1:80".as_slice())];
        let mut torn_ctrl = encode_batch(3, 1, &ctrl_frame).unwrap();
        *torn_ctrl.last_mut().unwrap() ^= 0xFF;
        let cslot0 = disk_io::ctrl_slot_path(&dir, 0);
        disk_io::write_in_place_writethrough(&cslot0, &torn_ctrl).unwrap();

        assert!(!reader.refresh_ctrl_available().unwrap());
        assert!(reader.is_ctrl_torn());
        assert!(!reader.has_pending_ctrl());

        thread::sleep(Duration::from_millis(75));
        assert!(reader.refresh_ctrl_available().unwrap());
        assert!(reader.has_pending_ctrl());
        assert!(matches!(
            reader.try_read_ctrl_batch().unwrap_err(),
            DiskReadError::Corrupt {
                source: BatchDecodeError::CrcMismatch { .. },
                ..
            }
        ));
        assert!(!reader.has_pending_ctrl());

        // Unexpected valid-CRC sequence jump in CTRL sets `has_pending_ctrl()` via `refresh_ctrl_available`.
        let wrong_seq_ctrl = encode_batch(3, 9, &ctrl_frame).unwrap();
        disk_io::write_in_place_writethrough(&cslot0, &wrong_seq_ctrl).unwrap();
        assert!(reader.refresh_ctrl_available().unwrap());
        assert!(reader.has_pending_ctrl());
        assert!(matches!(
            reader.try_read_ctrl_batch().unwrap_err(),
            DiskReadError::SeqMismatch {
                expected: 1,
                actual: 9,
                ..
            }
        ));
    }

    #[test]
    fn test_slot_gen_reuse_across_takeover_without_deleting_files() {
        let tmp = TempDir::new("slot_gen_reuse");
        let dir = tmp.path().to_path_buf();
        let cfg = DiskTransportConfig {
            ctrl_slots: 4,
            data_slots: 4,
            ..DiskTransportConfig::default()
        };
        preallocate_slot_dir(&dir, cfg.ctrl_slots, cfg.data_slots, 1);

        // Gen 1 writes batches into slots 0 & 1 without deleting files.
        let mut w1 = SlotBatchWriter::new(dir.clone(), 1, cfg.clone());
        w1.try_write_data_batch(&[Frame::new(1, MsgType::Data, b"gen1-data".as_slice())])
            .unwrap();
        w1.write_ctrl_batch(&[Frame::new(1, MsgType::Connect, b"127.0.0.1:1".as_slice())])
            .unwrap();

        // Takeover to gen 2 resets ONLY ack.bin, keeping all slot files in-place!
        write_ack_file(&dir, 2, 0, 0).unwrap();
        let mut r2 = SlotBatchReader::new(dir.clone(), 2, cfg.clone());
        assert!(r2.try_read_ctrl_batch().unwrap().is_none());
        assert!(r2.try_read_data_batch().unwrap().is_none());

        // Gen 2 writer overwrites the same slot files in-place; gen 2 reader reads them cleanly.
        let mut w2 = SlotBatchWriter::new(dir, 2, cfg);
        w2.write_ctrl_batch(&[Frame::new(2, MsgType::Connect, b"127.0.0.1:2".as_slice())])
            .unwrap();
        w2.try_write_data_batch(&[Frame::new(2, MsgType::Data, b"gen2-data".as_slice())])
            .unwrap();

        let ctrl = r2.try_read_ctrl_batch().unwrap().unwrap();
        assert_eq!(ctrl[0].conn_id, 2);
        let data = r2.try_read_data_batch().unwrap().unwrap();
        assert_eq!(data[0].payload.as_ref(), b"gen2-data");
    }
}
