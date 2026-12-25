use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::disk_io;
use crate::protocol::{
    BatchDecodeError, BatchEncodeError, FRAME_HEADER_LEN, Frame, MAX_BATCH_PAYLOAD_LEN,
    crc32_ieee, decode_batch, encode_batch,
};

/// Default CTRL ring slot count in [`TransportMode::Slot`].
pub const DEFAULT_CTRL_SLOTS: usize = 8;
/// Default DATA ring slot count in [`TransportMode::Slot`].
pub const DEFAULT_DATA_SLOTS: usize = 16;
/// Minimum allowed ring slot count for CTRL and DATA lanes.
pub const MIN_RING_SLOTS: usize = 2;
/// Maximum allowed ring slot count for CTRL and DATA lanes.
pub const MAX_RING_SLOTS: usize = 256;
/// Default torn-read grace period before escalating Slot-mode decode errors to fatal corruption.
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

/// Disk/SMB transport layout mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    /// Pre-allocated fixed slot ring (`slots/{h2p,p2h}/{c_slot_*,d_slot_*,ack.bin}`):
    /// ~60ms RTT on dual-node SMB NAS, zero create/rename/delete/read_dir on hot path.
    #[default]
    Slot,
    /// Dynamic spool files (`g<gen>/{h2p,p2h}/{c_*,d_*}.bin`):
    /// fallback for filesystems without reliable in-place overwrite semantics.
    Spool,
}

impl fmt::Display for TransportMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Slot => f.write_str("slot"),
            Self::Spool => f.write_str("spool"),
        }
    }
}

/// Tuning parameters for the unidirectional disk/SMB batch transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskTransportConfig {
    /// Transport layout mode (`slot` preferred on SMB NAS, `spool` fallback).
    pub mode: TransportMode,
    /// Number of pre-allocated CTRL slot files in `Slot` mode (`2..=256`).
    pub ctrl_slots: usize,
    /// Number of pre-allocated DATA slot files in `Slot` mode (`2..=256`).
    pub data_slots: usize,
    /// Grace window for transient torn mid-write reads in `Slot` mode before fatal corruption.
    pub corrupt_grace: Duration,
    /// Coalescing window for batching outbound frames before publishing a batch.
    pub batch_window: Duration,
    /// Soft byte cap per published batch.
    pub max_batch_bytes: usize,
    /// Sliding-window cap on unread outbound DATA batches.
    pub max_inflight_batches: usize,
    /// Sliding-window cap on unread outbound DATA bytes (used by `Spool` mode).
    pub max_inflight_bytes: usize,
    /// Active polling interval when traffic is flowing.
    pub poll_interval: Duration,
    /// Relaxed polling interval when the channel is idle.
    pub idle_poll_interval: Duration,
    /// Whether to enable OS directory-change notifications (`Spool` mode on Windows only).
    pub enable_change_notify: bool,
}

impl Default for DiskTransportConfig {
    fn default() -> Self {
        Self {
            mode: TransportMode::Slot,
            ctrl_slots: DEFAULT_CTRL_SLOTS,
            data_slots: DEFAULT_DATA_SLOTS,
            corrupt_grace: DEFAULT_CORRUPT_GRACE,
            batch_window: Duration::from_millis(5),
            max_batch_bytes: 512 * 1024,
            max_inflight_batches: 16,
            max_inflight_bytes: 16 * 1024 * 1024,
            poll_interval: Duration::from_millis(10),
            idle_poll_interval: Duration::from_millis(40),
            enable_change_notify: true,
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
        if self.max_inflight_bytes == 0 {
            return Err("max_inflight_bytes must be >= 1".to_string());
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

/// Logical priority lane within a unidirectional spool directory (`h2p/` or `p2h/`).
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

/// Format the canonical spool filename (`c_{seq:016}.bin` or `d_{seq:016}.bin`).
pub fn format_batch_filename(kind: BatchKind, seq: u64) -> String {
    match kind {
        BatchKind::Ctrl => format!("c_{seq:016}.bin"),
        BatchKind::Data => format!("d_{seq:016}.bin"),
    }
}

/// Parse a spool batch filename into `(BatchKind, seq)` (1-based).
///
/// Ignores `.tmp` files, non-canonical filenames, `seq == 0`, and unrelated entries.
pub fn parse_batch_filename(name: &str) -> Option<(BatchKind, u64)> {
    let stem = name.strip_suffix(".bin")?;
    let (kind, digits) = if let Some(rest) = stem.strip_prefix("c_") {
        (BatchKind::Ctrl, rest)
    } else {
        let rest = stem.strip_prefix("d_")?;
        (BatchKind::Data, rest)
    };

    if digits.len() != 16 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }

    let seq = digits.parse::<u64>().ok()?;
    if seq == 0 {
        return None;
    }

    Some((kind, seq))
}

/// Errors produced when publishing a batch file.
#[derive(Debug)]
pub enum DiskWriteError {
    /// Sliding window (DATA spool cap or Slot ring unacked cap) is full.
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

/// Errors produced when reading or validating a batch file.
#[derive(Debug)]
pub enum DiskReadError {
    /// Batch file failed protocol/CRC32/session_gen validation (not consumed or deleted).
    Corrupt {
        path: PathBuf,
        source: BatchDecodeError,
    },
    /// Batch header `batch_seq` did not match the filename's expected sequence number.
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

/// Unidirectional spool writer publishing atomic `c_*.bin` (CTRL) and `d_*.bin` (DATA) batches.
pub struct DiskBatchWriter {
    dir: PathBuf,
    session_gen: u64,
    config: DiskTransportConfig,
    next_ctrl_seq: u64,
    next_data_seq: u64,
    estimated_inflight_batches: usize,
    estimated_inflight_bytes: usize,
}

impl DiskBatchWriter {
    /// Create a new batch writer targeting `dir` for `session_gen` (sequences start at 1).
    pub fn new(dir: PathBuf, session_gen: u64, config: DiskTransportConfig) -> Self {
        Self {
            dir,
            session_gen,
            config,
            next_ctrl_seq: 1,
            next_data_seq: 1,
            estimated_inflight_batches: 0,
            estimated_inflight_bytes: 0,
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

    /// Publish a CTRL batch (`c_{seq:016}.bin`) atomically.
    ///
    /// CTRL batches are never blocked by the DATA sliding window so control-plane frames
    /// (`Close`, `ConfigSync`, `Connect`, `Connected`, `Fin`) remain responsive under backpressure.
    pub fn write_ctrl_batch(&mut self, frames: &[Frame]) -> Result<u64, DiskWriteError> {
        let seq = self.next_ctrl_seq;
        let encoded = encode_batch(self.session_gen, seq, frames)?;
        let path = self.dir.join(format_batch_filename(BatchKind::Ctrl, seq));
        disk_io::write_atomic(&path, &encoded)?;
        self.next_ctrl_seq = self
            .next_ctrl_seq
            .checked_add(1)
            .expect("ctrl batch sequence overflow");
        Ok(seq)
    }

    /// Attempt to publish a DATA batch (`d_{seq:016}.bin`) atomically if the sliding window allows.
    ///
    /// When the local in-flight estimate reaches `max_inflight_batches` or `max_inflight_bytes`,
    /// scans `dir` via `read_dir` (never probing nonexistent filenames by `open`, avoiding Windows
    /// SMB `FileNotFoundCache`) to check whether the reader has freed window space.
    pub fn try_write_data_batch(&mut self, frames: &[Frame]) -> Result<u64, DiskWriteError> {
        let seq = self.next_data_seq;
        let encoded = encode_batch(self.session_gen, seq, frames)?;
        let batch_bytes = encoded.len();

        if self.would_exceed_window(batch_bytes) {
            self.refresh_inflight_data()?;
            if self.would_exceed_window(batch_bytes) {
                return Err(DiskWriteError::WindowFull);
            }
        }

        let path = self.dir.join(format_batch_filename(BatchKind::Data, seq));
        disk_io::write_atomic(&path, &encoded)?;
        self.next_data_seq = self
            .next_data_seq
            .checked_add(1)
            .expect("data batch sequence overflow");
        self.estimated_inflight_batches = self.estimated_inflight_batches.saturating_add(1);
        self.estimated_inflight_bytes = self.estimated_inflight_bytes.saturating_add(batch_bytes);
        Ok(seq)
    }

    fn would_exceed_window(&self, next_batch_bytes: usize) -> bool {
        if self.estimated_inflight_batches >= self.config.max_inflight_batches {
            return true;
        }
        // Always allow at least one batch when the spool is empty to prevent livelock if a
        // single encoded batch exceeds `max_inflight_bytes`.
        self.estimated_inflight_batches > 0
            && self
                .estimated_inflight_bytes
                .saturating_add(next_batch_bytes)
                > self.config.max_inflight_bytes
    }

    /// Refresh in-flight DATA batch count and total bytes via `read_dir` (ignoring CTRL & `.tmp`).
    fn refresh_inflight_data(&mut self) -> io::Result<()> {
        let mut batches = 0usize;
        let mut total_bytes = 0usize;

        for entry_res in fs::read_dir(&self.dir)? {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if !matches!(parse_batch_filename(name), Some((BatchKind::Data, _))) {
                continue;
            }
            match entry.metadata() {
                Ok(meta) => {
                    batches = batches.saturating_add(1);
                    total_bytes = total_bytes.saturating_add(meta.len() as usize);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    // Consumed and deleted by the reader between directory listing and stat.
                }
                Err(err) => return Err(err),
            }
        }

        self.estimated_inflight_batches = batches;
        self.estimated_inflight_bytes = total_bytes;
        Ok(())
    }
}

/// Unidirectional spool reader discovering batches strictly via `read_dir` and delivering frames
/// in strict sequence order (`front.seq == expected_seq`) with separate CTRL and DATA queues.
pub struct DiskBatchReader {
    dir: PathBuf,
    session_gen: u64,
    expected_ctrl_seq: u64,
    expected_data_seq: u64,
    pending_ctrl: BTreeMap<u64, PathBuf>,
    pending_data: BTreeMap<u64, PathBuf>,
}

impl DiskBatchReader {
    /// Create a new batch reader for `dir` expecting `session_gen` (sequences start at 1).
    pub fn new(dir: PathBuf, session_gen: u64) -> Self {
        Self {
            dir,
            session_gen,
            expected_ctrl_seq: 1,
            expected_data_seq: 1,
            pending_ctrl: BTreeMap::new(),
            pending_data: BTreeMap::new(),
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

    /// Return true if the next expected in-order CTRL batch is already queued locally.
    pub fn has_pending_ctrl(&self) -> bool {
        self.pending_ctrl.contains_key(&self.expected_ctrl_seq)
    }

    /// Scan `dir` via `read_dir` and report whether the next expected CTRL batch is available.
    pub fn refresh_ctrl_available(&mut self) -> io::Result<bool> {
        self.scan_dir()?;
        Ok(self.has_pending_ctrl())
    }

    /// Try to read and consume the next strictly ordered CTRL batch (`expected_ctrl_seq`).
    ///
    /// Returns `Ok(None)` if `expected_ctrl_seq` is not yet visible (even if higher sequence files
    /// have already appeared). On corruption or sequence/gen mismatch, returns `Err` without
    /// advancing `expected_ctrl_seq` or deleting the file.
    pub fn try_read_ctrl_batch(&mut self) -> Result<Option<Vec<Frame>>, DiskReadError> {
        self.try_read_kind(BatchKind::Ctrl)
    }

    /// Try to read and consume the next strictly ordered DATA batch (`expected_data_seq`).
    ///
    /// Returns `Ok(None)` if `expected_data_seq` is not yet visible (preventing out-of-order
    /// TCP frame delivery under dual-node SMB metadata lag). On corruption or sequence/gen
    /// mismatch, returns `Err` without advancing `expected_data_seq` or deleting the file.
    pub fn try_read_data_batch(&mut self) -> Result<Option<Vec<Frame>>, DiskReadError> {
        self.try_read_kind(BatchKind::Data)
    }

    /// Discover pending `c_*.bin` and `d_*.bin` files strictly via `read_dir` (never guessing paths).
    pub fn scan_dir(&mut self) -> io::Result<()> {
        for entry_res in fs::read_dir(&self.dir)? {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some((kind, seq)) = parse_batch_filename(name) else {
                continue;
            };

            match kind {
                BatchKind::Ctrl if seq >= self.expected_ctrl_seq => {
                    self.pending_ctrl.entry(seq).or_insert_with(|| entry.path());
                }
                BatchKind::Data if seq >= self.expected_data_seq => {
                    self.pending_data.entry(seq).or_insert_with(|| entry.path());
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn try_read_kind(&mut self, kind: BatchKind) -> Result<Option<Vec<Frame>>, DiskReadError> {
        let expected_seq = match kind {
            BatchKind::Ctrl => self.expected_ctrl_seq,
            BatchKind::Data => self.expected_data_seq,
        };
        let has_next = match kind {
            BatchKind::Ctrl => self.pending_ctrl.contains_key(&expected_seq),
            BatchKind::Data => self.pending_data.contains_key(&expected_seq),
        };

        if !has_next {
            self.scan_dir()?;
        }

        let path = match kind {
            BatchKind::Ctrl => self.pending_ctrl.get(&expected_seq).cloned(),
            BatchKind::Data => self.pending_data.get(&expected_seq).cloned(),
        };
        let Some(path) = path else {
            return Ok(None);
        };

        let raw = disk_io::read_file_retry(&path)?;
        let decoded = decode_batch(&raw, self.session_gen).map_err(|source| {
            DiskReadError::Corrupt {
                path: path.clone(),
                source,
            }
        })?;
        if decoded.header.batch_seq != expected_seq {
            return Err(DiskReadError::SeqMismatch {
                path,
                expected: expected_seq,
                actual: decoded.header.batch_seq,
            });
        }

        // Delete the consumed file before advancing the cursor so we never leave consumed data behind.
        disk_io::remove_file_ignore_not_found(&path)?;
        match kind {
            BatchKind::Ctrl => {
                self.pending_ctrl.remove(&expected_seq);
                self.expected_ctrl_seq = self
                    .expected_ctrl_seq
                    .checked_add(1)
                    .expect("ctrl read sequence overflow");
            }
            BatchKind::Data => {
                self.pending_data.remove(&expected_seq);
                self.expected_data_seq = self
                    .expected_data_seq
                    .checked_add(1)
                    .expect("data read sequence overflow");
            }
        }

        Ok(Some(decoded.frames))
    }
}

/// Write the 40-byte CRC32-protected Slot-mode ACK file (`<dir>/ack.bin`) in-place via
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
    /// Create a new Slot-mode batch writer targeting `dir` for `session_gen` (sequences start at 1).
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
    /// Create a new Slot-mode batch reader for `dir` expecting `session_gen` (sequences start at 1).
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
        let Some(raw) =
            disk_io::read_slot_batch_bytes(&path, self.session_gen, expected_seq, CTRL_SLOT_PROBE_LEN)?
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

/// Unified unidirectional batch writer supporting both [`TransportMode::Spool`] and [`TransportMode::Slot`].
pub enum BatchWriter {
    Spool(DiskBatchWriter),
    Slot(SlotBatchWriter),
}

impl BatchWriter {
    /// Construct a unified writer for `mode`.
    pub fn new(
        mode: TransportMode,
        dir: PathBuf,
        session_gen: u64,
        config: DiskTransportConfig,
    ) -> Self {
        match mode {
            TransportMode::Spool => Self::Spool(DiskBatchWriter::new(dir, session_gen, config)),
            TransportMode::Slot => Self::Slot(SlotBatchWriter::new(dir, session_gen, config)),
        }
    }

    pub fn dir(&self) -> &Path {
        match self {
            Self::Spool(w) => w.dir(),
            Self::Slot(w) => w.dir(),
        }
    }

    pub fn session_gen(&self) -> u64 {
        match self {
            Self::Spool(w) => w.session_gen(),
            Self::Slot(w) => w.session_gen(),
        }
    }

    pub fn config(&self) -> &DiskTransportConfig {
        match self {
            Self::Spool(w) => w.config(),
            Self::Slot(w) => w.config(),
        }
    }

    pub fn next_ctrl_seq(&self) -> u64 {
        match self {
            Self::Spool(w) => w.next_ctrl_seq(),
            Self::Slot(w) => w.next_ctrl_seq(),
        }
    }

    pub fn next_data_seq(&self) -> u64 {
        match self {
            Self::Spool(w) => w.next_data_seq(),
            Self::Slot(w) => w.next_data_seq(),
        }
    }

    pub fn write_ctrl_batch(&mut self, frames: &[Frame]) -> Result<u64, DiskWriteError> {
        match self {
            Self::Spool(w) => w.write_ctrl_batch(frames),
            Self::Slot(w) => w.write_ctrl_batch(frames),
        }
    }

    pub fn try_write_data_batch(&mut self, frames: &[Frame]) -> Result<u64, DiskWriteError> {
        match self {
            Self::Spool(w) => w.try_write_data_batch(frames),
            Self::Slot(w) => w.try_write_data_batch(frames),
        }
    }
}

/// Unified unidirectional batch reader supporting both [`TransportMode::Spool`] and [`TransportMode::Slot`].
pub enum BatchReader {
    Spool(DiskBatchReader),
    Slot(SlotBatchReader),
}

impl BatchReader {
    /// Construct a unified reader for `mode`.
    pub fn new(
        mode: TransportMode,
        dir: PathBuf,
        session_gen: u64,
        config: DiskTransportConfig,
    ) -> Self {
        match mode {
            TransportMode::Spool => Self::Spool(DiskBatchReader::new(dir, session_gen)),
            TransportMode::Slot => Self::Slot(SlotBatchReader::new(dir, session_gen, config)),
        }
    }

    pub fn dir(&self) -> &Path {
        match self {
            Self::Spool(r) => r.dir(),
            Self::Slot(r) => r.dir(),
        }
    }

    pub fn session_gen(&self) -> u64 {
        match self {
            Self::Spool(r) => r.session_gen(),
            Self::Slot(r) => r.session_gen(),
        }
    }

    pub fn expected_ctrl_seq(&self) -> u64 {
        match self {
            Self::Spool(r) => r.expected_ctrl_seq(),
            Self::Slot(r) => r.expected_ctrl_seq(),
        }
    }

    pub fn expected_data_seq(&self) -> u64 {
        match self {
            Self::Spool(r) => r.expected_data_seq(),
            Self::Slot(r) => r.expected_data_seq(),
        }
    }

    /// Scan spool directory (`Spool` mode) or no-op (`Slot` mode — zero `read_dir` calls).
    pub fn scan_dir(&mut self) -> io::Result<()> {
        match self {
            Self::Spool(r) => r.scan_dir(),
            Self::Slot(_) => Ok(()),
        }
    }

    pub fn has_pending_ctrl(&self) -> bool {
        match self {
            Self::Spool(r) => r.has_pending_ctrl(),
            Self::Slot(r) => r.has_pending_ctrl(),
        }
    }

    /// Return true if a Slot-mode CTRL slot currently shows a transient torn mid-write within
    /// `corrupt_grace` (`Spool` mode always returns `false`).
    pub fn is_ctrl_torn(&self) -> bool {
        match self {
            Self::Spool(_) => false,
            Self::Slot(r) => r.is_ctrl_torn(),
        }
    }

    pub fn refresh_ctrl_available(&mut self) -> io::Result<bool> {
        match self {
            Self::Spool(r) => r.refresh_ctrl_available(),
            Self::Slot(r) => r.refresh_ctrl_available(),
        }
    }

    pub fn try_read_ctrl_batch(&mut self) -> Result<Option<Vec<Frame>>, DiskReadError> {
        match self {
            Self::Spool(r) => r.try_read_ctrl_batch(),
            Self::Slot(r) => r.try_read_ctrl_batch(),
        }
    }

    pub fn try_read_data_batch(&mut self) -> Result<Option<Vec<Frame>>, DiskReadError> {
        match self {
            Self::Spool(r) => r.try_read_data_batch(),
            Self::Slot(r) => r.try_read_data_batch(),
        }
    }

    /// Flush consumed Slot-mode ACKs to `ack.bin` if dirty (`Spool` mode returns `Ok(false)`).
    pub fn flush_ack_if_dirty(&mut self) -> io::Result<bool> {
        match self {
            Self::Spool(_) => Ok(false),
            Self::Slot(r) => r.flush_ack_if_dirty(),
        }
    }
}

#[cfg(windows)]
mod dir_watch {
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use tokio::sync::Notify;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_OPERATION_ABORTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY,
        FILE_NOTIFY_CHANGE_CREATION, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        ReadDirectoryChangesW,
    };
    use windows_sys::Win32::System::IO::CancelIoEx;

    // 16 KiB DWORD-aligned buffer (safely under Windows SMB's 64 KiB ReadDirectoryChangesW cap).
    const NOTIFY_BUF_DWORDS: usize = 4096;

    struct SendHandle(HANDLE);

    // SAFETY: Windows kernel HANDLEs are process-wide and safe to send across threads when
    // CloseHandle is strictly synchronized to run only after all users have exited.
    unsafe impl Send for SendHandle {}

    struct WindowsWatcher {
        handle: SendHandle,
        stop: Arc<AtomicBool>,
        join_handle: Option<JoinHandle<()>>,
    }

    /// RAII guard for OS-level directory change notifications (`ReadDirectoryChangesW` on Windows).
    ///
    /// Degrades gracefully to polling-only if disabled or if the OS/SMB server rejects watching.
    pub struct DirChangeNotifier {
        watcher: Option<WindowsWatcher>,
    }

    impl DirChangeNotifier {
        /// Start watching `dir` (if `enabled` is true) and return `(guard, notify)`.
        pub fn start(dir: &Path, enabled: bool) -> (Self, Arc<Notify>) {
            let notify = Arc::new(Notify::new());
            if !enabled {
                return (Self { watcher: None }, notify);
            }

            let wide: Vec<u16> = dir
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: `wide` is a valid null-terminated UTF-16 path; null security attributes and
            // template handle are permitted by CreateFileW.
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_LIST_DIRECTORY,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    std::ptr::null_mut(),
                )
            };

            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                // SAFETY: GetLastError has no preconditions.
                let err = unsafe { GetLastError() };
                log::warn!(
                    "DirChangeNotifier: CreateFileW failed for '{}' (win32 err={err}), falling back to polling",
                    dir.display()
                );
                return (Self { watcher: None }, notify);
            }

            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = Arc::clone(&stop);
            let notify_bg = Arc::clone(&notify);
            let dir_label = dir.display().to_string();
            // The worker thread borrows this handle for ReadDirectoryChangesW; Drop closes it
            // only after `join_handle.join()` completes.
            let worker_handle = SendHandle(handle);

            let spawn_res = thread::Builder::new()
                .name("disk-dir-watch".to_string())
                .spawn(move || {
                    let worker_handle = worker_handle;
                    let mut buf = vec![0u32; NOTIFY_BUF_DWORDS];
                    let buf_bytes = (buf.len() * std::mem::size_of::<u32>()) as u32;
                    let filter = FILE_NOTIFY_CHANGE_FILE_NAME
                        | FILE_NOTIFY_CHANGE_LAST_WRITE
                        | FILE_NOTIFY_CHANGE_CREATION;

                    while !stop_bg.load(Ordering::Acquire) {
                        let mut bytes_returned = 0u32;
                        // SAFETY: `worker_handle.0` stays open until after this thread exits;
                        // `buf` is u32-aligned and valid for `buf_bytes` bytes.
                        let ok = unsafe {
                            ReadDirectoryChangesW(
                                worker_handle.0,
                                buf.as_mut_ptr().cast(),
                                buf_bytes,
                                0,
                                filter,
                                &mut bytes_returned,
                                std::ptr::null_mut(),
                                None,
                            )
                        };

                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }

                        if ok != 0 {
                            notify_bg.notify_one();
                        } else {
                            // SAFETY: GetLastError reads this thread's last Win32 error code.
                            let err = unsafe { GetLastError() };
                            if err == ERROR_OPERATION_ABORTED {
                                break;
                            }
                            log::warn!(
                                "DirChangeNotifier: ReadDirectoryChangesW failed for '{}' (win32 err={err}), falling back to polling",
                                dir_label
                            );
                            break;
                        }
                    }
                });

            match spawn_res {
                Ok(join_handle) => (
                    Self {
                        watcher: Some(WindowsWatcher {
                            handle: SendHandle(handle),
                            stop,
                            join_handle: Some(join_handle),
                        }),
                    },
                    notify,
                ),
                Err(err) => {
                    // SAFETY: thread failed to spawn, so `handle` is exclusively owned here.
                    unsafe {
                        CloseHandle(handle);
                    }
                    log::warn!(
                        "DirChangeNotifier: failed to spawn watcher thread for '{}': {err}, falling back to polling",
                        dir.display()
                    );
                    (Self { watcher: None }, notify)
                }
            }
        }

        /// Return true if the OS directory watcher thread is currently active.
        pub fn is_active(&self) -> bool {
            self.watcher
                .as_ref()
                .and_then(|w| w.join_handle.as_ref())
                .is_some_and(|jh| !jh.is_finished())
        }
    }

    impl Drop for DirChangeNotifier {
        fn drop(&mut self) {
            if let Some(mut watcher) = self.watcher.take() {
                watcher.stop.store(true, Ordering::Release);
                if let Some(jh) = watcher.join_handle.take() {
                    // Loop CancelIoEx while the thread is still alive so we cannot miss the narrow
                    // window between `stop.load()` and entering `ReadDirectoryChangesW`.
                    while !jh.is_finished() {
                        // SAFETY: `watcher.handle.0` remains open until after `jh.join()`.
                        unsafe {
                            CancelIoEx(watcher.handle.0, std::ptr::null());
                        }
                        if jh.is_finished() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                    let _ = jh.join();
                }
                // SAFETY: the watcher thread has exited; `watcher.handle.0` has no remaining users.
                unsafe {
                    CloseHandle(watcher.handle.0);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod dir_watch {
    use std::path::Path;
    use std::sync::Arc;

    use tokio::sync::Notify;

    /// Non-Windows no-op guard; polling fallback drives directory reads.
    pub struct DirChangeNotifier {
        _private: (),
    }

    impl DirChangeNotifier {
        /// Return a no-op guard and an idle `Notify` handle on non-Windows platforms.
        pub fn start(_dir: &Path, _enabled: bool) -> (Self, Arc<Notify>) {
            (Self { _private: () }, Arc::new(Notify::new()))
        }

        /// Return false on non-Windows platforms (polling-only mode).
        pub fn is_active(&self) -> bool {
            false
        }
    }
}

pub use dir_watch::DirChangeNotifier;

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use bytes::Bytes;

    use super::*;
    use crate::protocol::{CONFIG_SYNC_CONN_ID, CloseReason, MsgType};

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

    #[test]
    fn test_config_default_and_validation() {
        let cfg = DiskTransportConfig::default();
        assert_eq!(cfg.mode, TransportMode::Slot);
        assert_eq!(cfg.ctrl_slots, DEFAULT_CTRL_SLOTS);
        assert_eq!(cfg.data_slots, DEFAULT_DATA_SLOTS);
        assert_eq!(cfg.corrupt_grace, Duration::from_secs(3));
        assert_eq!(cfg.batch_window, Duration::from_millis(5));
        assert_eq!(cfg.max_batch_bytes, 512 * 1024);
        assert_eq!(cfg.max_inflight_batches, 16);
        assert_eq!(cfg.max_inflight_bytes, 16 * 1024 * 1024);
        assert_eq!(cfg.poll_interval, Duration::from_millis(10));
        assert_eq!(cfg.idle_poll_interval, Duration::from_millis(40));
        assert!(cfg.enable_change_notify);
        assert!(cfg.validate().is_ok());

        assert_eq!(TransportMode::Slot.to_string(), "slot");
        assert_eq!(TransportMode::Spool.to_string(), "spool");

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
        bad.max_inflight_bytes = 0;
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
    fn test_parse_and_format_batch_filename() {
        assert_eq!(
            format_batch_filename(BatchKind::Ctrl, 1),
            "c_0000000000000001.bin"
        );
        assert_eq!(
            format_batch_filename(BatchKind::Data, 42),
            "d_0000000000000042.bin"
        );

        assert_eq!(
            parse_batch_filename("c_0000000000000001.bin"),
            Some((BatchKind::Ctrl, 1))
        );
        assert_eq!(
            parse_batch_filename("d_0000000000000042.bin"),
            Some((BatchKind::Data, 42))
        );

        // Reject seq 0, tmp files, short/long digits, unknown prefixes, and unrelated files.
        for ignored in [
            "c_0000000000000000.bin",
            "d_0000000000000000.bin",
            "d_0000000000000001.bin.123.1.tmp",
            "c_0000000000000001.tmp",
            "d_1.bin",
            "d_00000000000000001.bin",
            "x_0000000000000001.bin",
            "session.json",
            "hb_host.json",
            "d_000000000000000a.bin",
        ] {
            assert_eq!(parse_batch_filename(ignored), None, "should ignore {ignored}");
        }
    }

    #[test]
    fn test_basic_roundtrip_and_ignores_tmp_and_unrelated_files() {
        let tmp = TempDir::new("basic_rt");
        let dir = tmp.path().to_path_buf();

        // Plant stray .tmp and unrelated files before starting.
        fs::write(dir.join("d_0000000000000001.bin.999.1.tmp"), b"incomplete").unwrap();
        fs::write(dir.join("notes.txt"), b"unrelated").unwrap();

        let mut writer = DiskBatchWriter::new(dir.clone(), 5, DiskTransportConfig::default());
        let mut reader = DiskBatchReader::new(dir.clone(), 5);

        assert!(!reader.has_pending_ctrl());
        assert!(!reader.refresh_ctrl_available().unwrap());
        assert!(reader.try_read_ctrl_batch().unwrap().is_none());
        assert!(reader.try_read_data_batch().unwrap().is_none());

        let ctrl_frames = vec![Frame::new(
            CONFIG_SYNC_CONN_ID,
            MsgType::ConfigSync,
            b"{}".as_slice(),
        )];
        let data_frames = vec![
            Frame::new(1, MsgType::Data, b"chunk-1".as_slice()),
            Frame::new(1, MsgType::Data, b"chunk-2".as_slice()),
        ];

        assert_eq!(writer.write_ctrl_batch(&ctrl_frames).unwrap(), 1);
        assert_eq!(writer.try_write_data_batch(&data_frames).unwrap(), 1);

        assert!(reader.refresh_ctrl_available().unwrap());
        assert!(reader.has_pending_ctrl());
        assert_eq!(reader.try_read_ctrl_batch().unwrap().unwrap(), ctrl_frames);
        assert!(!reader.has_pending_ctrl());
        assert!(reader.try_read_ctrl_batch().unwrap().is_none());

        assert_eq!(reader.try_read_data_batch().unwrap().unwrap(), data_frames);
        assert!(reader.try_read_data_batch().unwrap().is_none());

        // Consumed .bin files must be deleted; unrelated files untouched.
        assert!(!dir.join(format_batch_filename(BatchKind::Ctrl, 1)).exists());
        assert!(!dir.join(format_batch_filename(BatchKind::Data, 1)).exists());
        assert!(dir.join("notes.txt").exists());
    }

    #[test]
    fn test_ctrl_bypasses_data_window_full_and_backpressure_releases() {
        let tmp = TempDir::new("window_bp");
        let dir = tmp.path().to_path_buf();

        let cfg = DiskTransportConfig {
            max_inflight_batches: 2,
            max_inflight_bytes: 1024 * 1024,
            ..DiskTransportConfig::default()
        };
        let mut writer = DiskBatchWriter::new(dir.clone(), 3, cfg);
        let mut reader = DiskBatchReader::new(dir, 3);

        let d1 = vec![Frame::new(1, MsgType::Data, b"one".as_slice())];
        let d2 = vec![Frame::new(1, MsgType::Data, b"two".as_slice())];
        let d3 = vec![Frame::new(1, MsgType::Data, b"three".as_slice())];

        assert_eq!(writer.try_write_data_batch(&d1).unwrap(), 1);
        assert_eq!(writer.try_write_data_batch(&d2).unwrap(), 2);

        // 3rd DATA batch hits max_inflight_batches == 2.
        assert!(matches!(
            writer.try_write_data_batch(&d3),
            Err(DiskWriteError::WindowFull)
        ));
        assert_eq!(writer.next_data_seq(), 3);

        // CTRL batch MUST succeed even while DATA window is full, and be readable while DATA is paused.
        let ctrl = vec![Frame::new(1, MsgType::Close, CloseReason::Normal.to_payload())];
        assert_eq!(writer.write_ctrl_batch(&ctrl).unwrap(), 1);
        assert!(reader.refresh_ctrl_available().unwrap());
        assert_eq!(reader.try_read_ctrl_batch().unwrap().unwrap(), ctrl);

        // Reader consumes one DATA batch -> window opens up for d3.
        assert_eq!(reader.try_read_data_batch().unwrap().unwrap(), d1);
        assert_eq!(writer.try_write_data_batch(&d3).unwrap(), 3);

        assert_eq!(reader.try_read_data_batch().unwrap().unwrap(), d2);
        assert_eq!(reader.try_read_data_batch().unwrap().unwrap(), d3);
        assert!(reader.try_read_data_batch().unwrap().is_none());
    }

    #[test]
    fn test_data_window_byte_cap_backpressure() {
        let tmp = TempDir::new("window_bytes");
        let dir = tmp.path().to_path_buf();

        let payload = vec![0xABu8; 200];
        let frame = vec![Frame::new(1, MsgType::Data, payload)];
        let encoded_len = encode_batch(1, 1, &frame).unwrap().len();

        let cfg = DiskTransportConfig {
            max_inflight_batches: 16,
            // Allow 1 batch, reject 2nd until consumed.
            max_inflight_bytes: encoded_len + 10,
            ..DiskTransportConfig::default()
        };
        let mut writer = DiskBatchWriter::new(dir.clone(), 1, cfg);
        let mut reader = DiskBatchReader::new(dir, 1);

        assert_eq!(writer.try_write_data_batch(&frame).unwrap(), 1);
        assert!(matches!(
            writer.try_write_data_batch(&frame),
            Err(DiskWriteError::WindowFull)
        ));

        assert_eq!(reader.try_read_data_batch().unwrap().unwrap(), frame);
        assert_eq!(writer.try_write_data_batch(&frame).unwrap(), 2);
    }

    #[test]
    fn test_strict_in_order_delivery_when_higher_seq_appears_first() {
        let tmp = TempDir::new("in_order");
        let dir = tmp.path().to_path_buf();

        let f1 = vec![Frame::new(1, MsgType::Data, b"first".as_slice())];
        let f2 = vec![Frame::new(1, MsgType::Data, b"second".as_slice())];
        let f3 = vec![Frame::new(1, MsgType::Data, b"third".as_slice())];

        // Simulate SMB metadata visibility lag: d_2 and d_3 appear before d_1.
        disk_io::write_atomic(
            &dir.join(format_batch_filename(BatchKind::Data, 2)),
            &encode_batch(9, 2, &f2).unwrap(),
        )
        .unwrap();
        disk_io::write_atomic(
            &dir.join(format_batch_filename(BatchKind::Data, 3)),
            &encode_batch(9, 3, &f3).unwrap(),
        )
        .unwrap();

        let mut reader = DiskBatchReader::new(dir.clone(), 9);
        assert!(
            reader.try_read_data_batch().unwrap().is_none(),
            "must NOT deliver d_2 before d_1"
        );
        assert_eq!(reader.expected_data_seq(), 1);

        // Once d_1 becomes visible, all three drain in strict order 1 -> 2 -> 3.
        disk_io::write_atomic(
            &dir.join(format_batch_filename(BatchKind::Data, 1)),
            &encode_batch(9, 1, &f1).unwrap(),
        )
        .unwrap();

        assert_eq!(reader.try_read_data_batch().unwrap().unwrap(), f1);
        assert_eq!(reader.try_read_data_batch().unwrap().unwrap(), f2);
        assert_eq!(reader.try_read_data_batch().unwrap().unwrap(), f3);
        assert_eq!(reader.expected_data_seq(), 4);
        assert!(reader.try_read_data_batch().unwrap().is_none());
    }

    #[test]
    fn test_corrupt_or_wrong_gen_batch_does_not_advance_or_delete() {
        let tmp = TempDir::new("corrupt");
        let dir = tmp.path().to_path_buf();

        // Case 1: corrupted CRC32 on DATA batch 1.
        let mut raw = encode_batch(4, 1, &[Frame::new(1, MsgType::Data, b"abc".as_slice())])
            .unwrap();
        *raw.last_mut().unwrap() ^= 0xFF;
        let data_path = dir.join(format_batch_filename(BatchKind::Data, 1));
        disk_io::write_atomic(&data_path, &raw).unwrap();

        let mut reader = DiskBatchReader::new(dir.clone(), 4);
        let err = reader.try_read_data_batch().unwrap_err();
        assert!(matches!(
            err,
            DiskReadError::Corrupt {
                source: BatchDecodeError::CrcMismatch { .. },
                ..
            }
        ));
        assert_eq!(reader.expected_data_seq(), 1);
        assert!(data_path.exists(), "corrupt file must not be deleted");

        // Case 2: wrong session_gen on CTRL batch 1.
        let stale_ctrl = encode_batch(3, 1, &[Frame::new(1, MsgType::Fin, Bytes::new())]).unwrap();
        let ctrl_path = dir.join(format_batch_filename(BatchKind::Ctrl, 1));
        disk_io::write_atomic(&ctrl_path, &stale_ctrl).unwrap();

        let err = reader.try_read_ctrl_batch().unwrap_err();
        assert!(matches!(
            err,
            DiskReadError::Corrupt {
                source: BatchDecodeError::SessionGenMismatch {
                    expected: 4,
                    actual: 3
                },
                ..
            }
        ));
        assert_eq!(reader.expected_ctrl_seq(), 1);
        assert!(ctrl_path.exists(), "stale-gen file must not be deleted");

        // Case 3: header batch_seq does not match filename seq.
        let mismatched_seq =
            encode_batch(4, 99, &[Frame::new(1, MsgType::Data, b"xyz".as_slice())]).unwrap();
        disk_io::write_atomic(&data_path, &mismatched_seq).unwrap();
        let err = reader.try_read_data_batch().unwrap_err();
        assert!(matches!(
            err,
            DiskReadError::SeqMismatch {
                expected: 1,
                actual: 99,
                ..
            }
        ));
        assert_eq!(reader.expected_data_seq(), 1);
        assert!(data_path.exists());
    }

    #[test]
    fn test_dir_change_notifier_start_and_drop() {
        let tmp = TempDir::new("notifier");
        {
            let (guard_disabled, _notify_disabled) = DirChangeNotifier::start(tmp.path(), false);
            assert!(!guard_disabled.is_active());
        }
        {
            let (guard_enabled, _notify_enabled) = DirChangeNotifier::start(tmp.path(), true);
            #[cfg(not(windows))]
            assert!(!guard_enabled.is_active());
            #[cfg(windows)]
            let _ = guard_enabled.is_active();
        }
    }

    fn preallocate_slot_dir(dir: &Path, ctrl_slots: usize, data_slots: usize, gen_num: u64) {
        for i in 0..ctrl_slots {
            disk_io::ensure_preallocated_file(&disk_io::ctrl_slot_path(dir, i), DEFAULT_SLOT_PREALLOC_LEN)
                .unwrap();
        }
        for i in 0..data_slots {
            disk_io::ensure_preallocated_file(&disk_io::data_slot_path(dir, i), DEFAULT_SLOT_PREALLOC_LEN)
                .unwrap();
        }
        disk_io::ensure_preallocated_file(&disk_io::ack_file_path(dir), ACK_FILE_LEN).unwrap();
        write_ack_file(dir, gen_num, 0, 0).unwrap();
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
            mode: TransportMode::Slot,
            ctrl_slots: 4,
            data_slots: 4,
            max_inflight_batches: 4,
            ..DiskTransportConfig::default()
        };
        preallocate_slot_dir(&dir, cfg.ctrl_slots, cfg.data_slots, 1);

        let mut writer = BatchWriter::new(TransportMode::Slot, dir.clone(), 1, cfg.clone());
        let mut reader = BatchReader::new(TransportMode::Slot, dir.clone(), 1, cfg);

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

        // Verify batch 3 (48 KiB multi-chunk) + 4 + 5 + 6 drain in exact order across 12 total cycles.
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
    fn test_slot_ctrl_window_backpressure_and_prefetch_dedup() {
        let tmp = TempDir::new("slot_ctrl_bp");
        let dir = tmp.path().to_path_buf();
        let cfg = DiskTransportConfig {
            mode: TransportMode::Slot,
            ctrl_slots: 3,
            data_slots: 4,
            ..DiskTransportConfig::default()
        };
        preallocate_slot_dir(&dir, cfg.ctrl_slots, cfg.data_slots, 2);

        let mut writer = SlotBatchWriter::new(dir.clone(), 2, cfg.clone());
        let mut reader = SlotBatchReader::new(dir.clone(), 2, cfg);

        for seq in 1u64..=3 {
            let frame = Frame::new(seq as u32, MsgType::Connect, format!("127.0.0.1:{seq}").into_bytes());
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
            mode: TransportMode::Slot,
            ctrl_slots: 4,
            data_slots: 4,
            corrupt_grace: Duration::from_millis(60),
            ..DiskTransportConfig::default()
        };
        preallocate_slot_dir(&dir, cfg.ctrl_slots, cfg.data_slots, 3);

        let mut reader = SlotBatchReader::new(dir.clone(), 3, cfg);
        let frame = vec![Frame::new(1, MsgType::Data, b"recovered-payload".as_slice())];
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
            mode: TransportMode::Slot,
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
