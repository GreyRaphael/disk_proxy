use std::error::Error;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};

use bytes::Bytes;

/// Default namespace and zone name used when omitted in single-zone deployments.
pub const DEFAULT_NAMESPACE: &str = "default";
pub const DEFAULT_ZONE_NAME: &str = "default";
pub const MAX_NAMESPACE_LEN: usize = 32;
pub const MAX_ZONE_NAME_LEN: usize = 64;

/// Reserved connection ID for control-plane `ConfigSync` frames (`next_conn_id` never allocates 0).
pub const CONFIG_SYNC_CONN_ID: u32 = 0;

/// Connection ID partition bases:
/// - Host allocates from `[HOST_CONN_ID_BASE, PEER_CONN_ID_BASE)` (MSB = 0, skipping 0).
/// - Peer allocates from `[PEER_CONN_ID_BASE, u32::MAX]` (MSB = 1).
pub const HOST_CONN_ID_BASE: u32 = 1;
pub const PEER_CONN_ID_BASE: u32 = 1 << 31;
const CONN_ID_OFFSET_MASK: u32 = PEER_CONN_ID_BASE - 1;

/// Batch file magic bytes.
pub const PROTOCOL_MAGIC: [u8; 8] = *b"DSKPROXY";
/// Batch wire format version.
pub const PROTOCOL_VERSION: u32 = 2;
/// Fixed batch header size in bytes:
/// `[8B magic][4B version LE][8B session_gen LE][8B batch_seq LE][4B payload_len LE][4B crc32 LE]`.
pub const BATCH_HEADER_LEN: usize = 36;
/// Fixed per-frame header size in bytes: `[4B frame_len LE][4B conn_id LE][1B msg_type]`.
pub const FRAME_HEADER_LEN: usize = 9;
/// Maximum payload length for a single frame (16 MiB).
pub const MAX_FRAME_PAYLOAD_LEN: usize = 16 * 1024 * 1024;
/// Maximum concatenated payload length for a single batch file (64 MiB).
pub const MAX_BATCH_PAYLOAD_LEN: usize = 64 * 1024 * 1024;

const BATCH_CRC_PREFIX_LEN: usize = 32;
const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;

const _: () = {
    assert!(BATCH_HEADER_LEN == 36);
    assert!(BATCH_CRC_PREFIX_LEN + 4 == BATCH_HEADER_LEN);
    assert!(FRAME_HEADER_LEN == 9);
    assert!(HOST_CONN_ID_BASE == 1);
    assert!(PEER_CONN_ID_BASE == (1u32 << 31));
    assert!(MAX_FRAME_PAYLOAD_LEN + FRAME_HEADER_LEN <= MAX_BATCH_PAYLOAD_LEN);
    assert!(MAX_BATCH_PAYLOAD_LEN <= u32::MAX as usize);
};

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32_IEEE_POLY;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Incrementally update an IEEE 802.3 CRC32 checksum with `data`.
/// Pass `0` as `crc` for the initial chunk.
pub fn crc32_ieee_update(crc: u32, data: &[u8]) -> u32 {
    let mut state = !crc;
    for &byte in data {
        let idx = ((state ^ u32::from(byte)) & 0xFF) as usize;
        state = (state >> 8) ^ CRC32_TABLE[idx];
    }
    !state
}

/// Compute the IEEE 802.3 CRC32 checksum of `data`.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crc32_ieee_update(0, data)
}

/// Validate and normalize an identifier (namespace or zone name) to lowercase ASCII `[a-z0-9_-]`.
fn normalize_identifier(raw: &str, max_len: usize, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if trimmed.len() > max_len {
        return Err(format!(
            "{label} length exceeds limit ({} > {max_len}): {trimmed}",
            trimmed.len()
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "{label} may only contain ASCII letters, digits, '-' or '_': {trimmed}"
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validate and normalize a namespace (`1..=32` ASCII alphanumeric/`-`/`_`, lowercased).
pub fn normalize_namespace(raw: &str) -> Result<String, String> {
    normalize_identifier(raw, MAX_NAMESPACE_LEN, "namespace")
}

/// Validate and normalize a zone name (`1..=64` ASCII alphanumeric/`-`/`_`, lowercased).
pub fn normalize_zone_name(raw: &str) -> Result<String, String> {
    normalize_identifier(raw, MAX_ZONE_NAME_LEN, "zone")
}

/// Endpoint role in the dual-node disk transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Host,
    Peer,
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => f.write_str("Host"),
            Self::Peer => f.write_str("Peer"),
        }
    }
}

/// Wire frame message type.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MsgType {
    Connect = 0,
    Data = 1,
    Close = 2,
    Connected = 3,
    Fin = 4,
    ConfigSync = 5,
}

impl TryFrom<u8> for MsgType {
    type Error = u8;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Connect),
            1 => Ok(Self::Data),
            2 => Ok(Self::Close),
            3 => Ok(Self::Connected),
            4 => Ok(Self::Fin),
            5 => Ok(Self::ConfigSync),
            other => Err(other),
        }
    }
}

impl fmt::Display for MsgType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect => f.write_str("CONNECT"),
            Self::Data => f.write_str("DATA"),
            Self::Close => f.write_str("CLOSE"),
            Self::Connected => f.write_str("CONNECTED"),
            Self::Fin => f.write_str("FIN"),
            Self::ConfigSync => f.write_str("CONFIG_SYNC"),
        }
    }
}

/// Transport-layer connection close reason decoupled from upper application protocols.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CloseReason {
    Normal = 0,
    GeneralFailure = 1,
    ConnectionRefused = 2,
    TimedOut = 3,
    Unreachable = 4,
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Normal => f.write_str("NORMAL"),
            Self::GeneralFailure => f.write_str("GENERAL_FAILURE"),
            Self::ConnectionRefused => f.write_str("CONNECTION_REFUSED"),
            Self::TimedOut => f.write_str("TIMED_OUT"),
            Self::Unreachable => f.write_str("UNREACHABLE"),
        }
    }
}

impl CloseReason {
    /// Map a standard I/O error to a wire close reason code.
    pub fn from_io_error(err: &io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::ConnectionRefused => Self::ConnectionRefused,
            io::ErrorKind::TimedOut => Self::TimedOut,
            io::ErrorKind::HostUnreachable | io::ErrorKind::NetworkUnreachable => Self::Unreachable,
            _ => Self::GeneralFailure,
        }
    }

    /// Encode this close reason into a `Close` frame payload.
    pub fn to_payload(self) -> Bytes {
        match self {
            Self::Normal => Bytes::new(),
            Self::GeneralFailure => Bytes::from_static(&[Self::GeneralFailure as u8]),
            Self::ConnectionRefused => Bytes::from_static(&[Self::ConnectionRefused as u8]),
            Self::TimedOut => Bytes::from_static(&[Self::TimedOut as u8]),
            Self::Unreachable => Bytes::from_static(&[Self::Unreachable as u8]),
        }
    }

    /// Decode a `Close` frame payload into a close reason.
    pub fn from_payload(payload: &[u8]) -> Self {
        match payload.first().copied() {
            None | Some(0) => Self::Normal,
            Some(2) => Self::ConnectionRefused,
            Some(3) => Self::TimedOut,
            Some(4) => Self::Unreachable,
            _ => Self::GeneralFailure,
        }
    }
}

/// Variable-length multiplexed protocol frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub conn_id: u32,
    pub msg_type: MsgType,
    pub payload: Bytes,
}

impl Frame {
    /// Construct a new frame.
    pub fn new(conn_id: u32, msg_type: MsgType, payload: impl Into<Bytes>) -> Self {
        Self {
            conn_id,
            msg_type,
            payload: payload.into(),
        }
    }

    /// Encoded wire length in bytes (`FRAME_HEADER_LEN + payload.len()`).
    pub fn encoded_len(&self) -> usize {
        FRAME_HEADER_LEN + self.payload.len()
    }
}

/// Allocate the next connection ID from the role's 31-bit partition.
///
/// Host IDs stay in `[HOST_CONN_ID_BASE, PEER_CONN_ID_BASE)` and skip `0` (`CONFIG_SYNC_CONN_ID`).
/// Peer IDs stay in `[PEER_CONN_ID_BASE, u32::MAX]`.
pub fn next_conn_id(counter: &AtomicU32, role: Role) -> u32 {
    match role {
        Role::Host => loop {
            let id = counter.fetch_add(1, Ordering::Relaxed) & CONN_ID_OFFSET_MASK;
            if id != 0 {
                return id;
            }
        },
        Role::Peer => {
            PEER_CONN_ID_BASE | (counter.fetch_add(1, Ordering::Relaxed) & CONN_ID_OFFSET_MASK)
        }
    }
}

/// Compute the next non-zero session generation from `previous`.
pub fn next_generation(previous: u64) -> u64 {
    previous.wrapping_add(1).max(1)
}

/// Parsed 36-byte batch file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchHeader {
    pub version: u32,
    pub session_gen: u64,
    pub batch_seq: u64,
    pub payload_len: u32,
    pub crc32: u32,
}

/// Validated and decoded batch file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedBatch {
    pub header: BatchHeader,
    pub frames: Vec<Frame>,
}

/// Errors produced when encoding a batch file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchEncodeError {
    /// Session generation must be non-zero.
    InvalidSessionGen,
    /// A single frame payload exceeds `MAX_FRAME_PAYLOAD_LEN`.
    FramePayloadTooLarge {
        frame_index: usize,
        payload_len: usize,
        max: usize,
    },
    /// Total encoded frame bytes exceed `MAX_BATCH_PAYLOAD_LEN`.
    BatchPayloadTooLarge { total_len: usize, max: usize },
}

impl fmt::Display for BatchEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSessionGen => f.write_str("batch session_gen must be non-zero"),
            Self::FramePayloadTooLarge {
                frame_index,
                payload_len,
                max,
            } => write!(
                f,
                "frame[{frame_index}] payload length {payload_len} exceeds limit {max}"
            ),
            Self::BatchPayloadTooLarge { total_len, max } => {
                write!(f, "batch payload length {total_len} exceeds limit {max}")
            }
        }
    }
}

impl Error for BatchEncodeError {}

/// Errors produced when validating or decoding a batch file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchDecodeError {
    /// Input is shorter than `BATCH_HEADER_LEN` (36 bytes).
    TruncatedHeader { actual: usize },
    /// Magic bytes do not match `PROTOCOL_MAGIC`.
    InvalidMagic([u8; 8]),
    /// Protocol version does not match `PROTOCOL_VERSION`.
    UnsupportedVersion { expected: u32, actual: u32 },
    /// Session generation is zero (uninitialized / reserved).
    InvalidSessionGen,
    /// Session generation does not match the expected active session.
    SessionGenMismatch { expected: u64, actual: u64 },
    /// Header declares a payload length exceeding `MAX_BATCH_PAYLOAD_LEN`.
    PayloadTooLarge { actual: usize, max: usize },
    /// Input contains fewer payload bytes than declared in the header.
    TruncatedPayload { expected: usize, actual: usize },
    /// Input contains trailing bytes past `BATCH_HEADER_LEN + payload_len`.
    TrailingBytes { trailing: usize },
    /// IEEE 802.3 CRC32 verification failed.
    CrcMismatch { expected: u32, actual: u32 },
    /// Fewer than `FRAME_HEADER_LEN` bytes remain inside the batch payload.
    TruncatedFrameHeader { offset: usize, remaining: usize },
    /// A frame declares `frame_len < FRAME_HEADER_LEN`.
    InvalidFrameLength { offset: usize, frame_len: usize },
    /// A frame's payload length exceeds `MAX_FRAME_PAYLOAD_LEN`.
    FramePayloadTooLarge {
        offset: usize,
        payload_len: usize,
        max: usize,
    },
    /// A frame's declared length extends beyond the end of the batch payload.
    TruncatedFrame {
        offset: usize,
        frame_len: usize,
        remaining: usize,
    },
    /// A frame contains an unknown `MsgType` discriminant.
    UnknownMsgType {
        offset: usize,
        conn_id: u32,
        raw_type: u8,
    },
}

impl fmt::Display for BatchDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { actual } => write!(
                f,
                "truncated batch header: got {actual} bytes, need {BATCH_HEADER_LEN}"
            ),
            Self::InvalidMagic(magic) => write!(
                f,
                "invalid batch magic: {magic:?} (expected {PROTOCOL_MAGIC:?})"
            ),
            Self::UnsupportedVersion { expected, actual } => write!(
                f,
                "unsupported protocol version: {actual} (expected {expected})"
            ),
            Self::InvalidSessionGen => f.write_str("invalid batch session_gen: 0"),
            Self::SessionGenMismatch { expected, actual } => write!(
                f,
                "batch session_gen mismatch: got {actual}, expected {expected}"
            ),
            Self::PayloadTooLarge { actual, max } => {
                write!(f, "batch payload length {actual} exceeds limit {max}")
            }
            Self::TruncatedPayload { expected, actual } => write!(
                f,
                "truncated batch payload: got {actual} bytes, expected {expected}"
            ),
            Self::TrailingBytes { trailing } => {
                write!(f, "batch contains {trailing} unexpected trailing bytes")
            }
            Self::CrcMismatch { expected, actual } => write!(
                f,
                "batch CRC32 mismatch: computed 0x{actual:08X}, header has 0x{expected:08X}"
            ),
            Self::TruncatedFrameHeader { offset, remaining } => write!(
                f,
                "truncated frame header at payload offset {offset}: only {remaining} bytes left"
            ),
            Self::InvalidFrameLength { offset, frame_len } => write!(
                f,
                "invalid frame length {frame_len} at payload offset {offset} (minimum {FRAME_HEADER_LEN})"
            ),
            Self::FramePayloadTooLarge {
                offset,
                payload_len,
                max,
            } => write!(
                f,
                "frame payload length {payload_len} at payload offset {offset} exceeds limit {max}"
            ),
            Self::TruncatedFrame {
                offset,
                frame_len,
                remaining,
            } => write!(
                f,
                "truncated frame at payload offset {offset}: need {frame_len} bytes, only {remaining} left"
            ),
            Self::UnknownMsgType {
                offset,
                conn_id,
                raw_type,
            } => write!(
                f,
                "unknown msg_type {raw_type} at payload offset {offset} (conn_id={conn_id})"
            ),
        }
    }
}

impl Error for BatchDecodeError {}

/// Encode `frames` into a self-contained, CRC32-protected batch byte vector.
///
/// Wire layout:
/// - Header (36 bytes): `[8B magic][4B version LE][8B session_gen LE][8B batch_seq LE][4B payload_len LE][4B crc32 LE]`
/// - Payload (`payload_len` bytes): concatenated frames `[4B frame_len LE][4B conn_id LE][1B msg_type][payload]`
///   where `frame_len = FRAME_HEADER_LEN + payload.len()`.
/// - `crc32` covers header bytes `[0..32]` followed by all `payload_len` payload bytes.
pub fn encode_batch(
    session_gen: u64,
    batch_seq: u64,
    frames: &[Frame],
) -> Result<Vec<u8>, BatchEncodeError> {
    if session_gen == 0 {
        return Err(BatchEncodeError::InvalidSessionGen);
    }

    let mut total_payload_len = 0usize;
    for (frame_index, frame) in frames.iter().enumerate() {
        let payload_len = frame.payload.len();
        if payload_len > MAX_FRAME_PAYLOAD_LEN {
            return Err(BatchEncodeError::FramePayloadTooLarge {
                frame_index,
                payload_len,
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }
        let frame_len = FRAME_HEADER_LEN + payload_len;
        total_payload_len = total_payload_len
            .checked_add(frame_len)
            .filter(|&len| len <= MAX_BATCH_PAYLOAD_LEN)
            .ok_or(BatchEncodeError::BatchPayloadTooLarge {
                total_len: total_payload_len.saturating_add(frame_len),
                max: MAX_BATCH_PAYLOAD_LEN,
            })?;
    }

    let mut buf = Vec::with_capacity(BATCH_HEADER_LEN + total_payload_len);
    buf.extend_from_slice(&PROTOCOL_MAGIC);
    buf.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    buf.extend_from_slice(&session_gen.to_le_bytes());
    buf.extend_from_slice(&batch_seq.to_le_bytes());
    buf.extend_from_slice(&(total_payload_len as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // CRC32 placeholder

    for frame in frames {
        let frame_len = (FRAME_HEADER_LEN + frame.payload.len()) as u32;
        buf.extend_from_slice(&frame_len.to_le_bytes());
        buf.extend_from_slice(&frame.conn_id.to_le_bytes());
        buf.push(frame.msg_type as u8);
        if !frame.payload.is_empty() {
            buf.extend_from_slice(&frame.payload);
        }
    }

    let crc = crc32_ieee_update(
        crc32_ieee(&buf[..BATCH_CRC_PREFIX_LEN]),
        &buf[BATCH_HEADER_LEN..],
    );
    buf[BATCH_CRC_PREFIX_LEN..BATCH_HEADER_LEN].copy_from_slice(&crc.to_le_bytes());

    Ok(buf)
}

/// Parse the fixed 36-byte batch header and validate magic and version.
pub fn parse_batch_header(data: &[u8]) -> Result<BatchHeader, BatchDecodeError> {
    if data.len() < BATCH_HEADER_LEN {
        return Err(BatchDecodeError::TruncatedHeader { actual: data.len() });
    }

    let mut magic = [0u8; 8];
    magic.copy_from_slice(&data[0..8]);
    if magic != PROTOCOL_MAGIC {
        return Err(BatchDecodeError::InvalidMagic(magic));
    }

    let version = u32::from_le_bytes([data[8], data[9], data[10], data[11]]);
    if version != PROTOCOL_VERSION {
        return Err(BatchDecodeError::UnsupportedVersion {
            expected: PROTOCOL_VERSION,
            actual: version,
        });
    }

    let session_gen = u64::from_le_bytes([
        data[12], data[13], data[14], data[15], data[16], data[17], data[18], data[19],
    ]);
    let batch_seq = u64::from_le_bytes([
        data[20], data[21], data[22], data[23], data[24], data[25], data[26], data[27],
    ]);
    let payload_len = u32::from_le_bytes([data[28], data[29], data[30], data[31]]);
    let crc32 = u32::from_le_bytes([data[32], data[33], data[34], data[35]]);

    Ok(BatchHeader {
        version,
        session_gen,
        batch_seq,
        payload_len,
        crc32,
    })
}

/// Validate and decode a complete batch file for `expected_session_gen`.
pub fn decode_batch(
    data: &[u8],
    expected_session_gen: u64,
) -> Result<DecodedBatch, BatchDecodeError> {
    let header = parse_batch_header(data)?;

    if header.session_gen != expected_session_gen {
        return Err(BatchDecodeError::SessionGenMismatch {
            expected: expected_session_gen,
            actual: header.session_gen,
        });
    }
    if header.session_gen == 0 {
        return Err(BatchDecodeError::InvalidSessionGen);
    }

    let payload_len = header.payload_len as usize;
    if payload_len > MAX_BATCH_PAYLOAD_LEN {
        return Err(BatchDecodeError::PayloadTooLarge {
            actual: payload_len,
            max: MAX_BATCH_PAYLOAD_LEN,
        });
    }

    let expected_total =
        BATCH_HEADER_LEN
            .checked_add(payload_len)
            .ok_or(BatchDecodeError::PayloadTooLarge {
                actual: payload_len,
                max: MAX_BATCH_PAYLOAD_LEN,
            })?;

    if data.len() < expected_total {
        return Err(BatchDecodeError::TruncatedPayload {
            expected: payload_len,
            actual: data.len() - BATCH_HEADER_LEN,
        });
    }
    if data.len() > expected_total {
        return Err(BatchDecodeError::TrailingBytes {
            trailing: data.len() - expected_total,
        });
    }

    let payload = &data[BATCH_HEADER_LEN..expected_total];
    let computed_crc = crc32_ieee_update(crc32_ieee(&data[..BATCH_CRC_PREFIX_LEN]), payload);
    if computed_crc != header.crc32 {
        return Err(BatchDecodeError::CrcMismatch {
            expected: header.crc32,
            actual: computed_crc,
        });
    }

    let mut frames = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let remaining = payload.len() - offset;
        if remaining < FRAME_HEADER_LEN {
            return Err(BatchDecodeError::TruncatedFrameHeader { offset, remaining });
        }

        let frame_len = u32::from_le_bytes([
            payload[offset],
            payload[offset + 1],
            payload[offset + 2],
            payload[offset + 3],
        ]) as usize;
        let conn_id = u32::from_le_bytes([
            payload[offset + 4],
            payload[offset + 5],
            payload[offset + 6],
            payload[offset + 7],
        ]);
        let raw_type = payload[offset + 8];

        if frame_len < FRAME_HEADER_LEN {
            return Err(BatchDecodeError::InvalidFrameLength { offset, frame_len });
        }
        let frame_payload_len = frame_len - FRAME_HEADER_LEN;
        if frame_payload_len > MAX_FRAME_PAYLOAD_LEN {
            return Err(BatchDecodeError::FramePayloadTooLarge {
                offset,
                payload_len: frame_payload_len,
                max: MAX_FRAME_PAYLOAD_LEN,
            });
        }
        if frame_len > remaining {
            return Err(BatchDecodeError::TruncatedFrame {
                offset,
                frame_len,
                remaining,
            });
        }

        let msg_type =
            MsgType::try_from(raw_type).map_err(|raw| BatchDecodeError::UnknownMsgType {
                offset,
                conn_id,
                raw_type: raw,
            })?;

        let body_start = offset + FRAME_HEADER_LEN;
        let body_end = offset + frame_len;
        let frame_payload = if frame_payload_len == 0 {
            Bytes::new()
        } else {
            Bytes::copy_from_slice(&payload[body_start..body_end])
        };

        frames.push(Frame {
            conn_id,
            msg_type,
            payload: frame_payload,
        });
        offset = body_end;
    }

    Ok(DecodedBatch { header, frames })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_raw_batch(session_gen: u64, batch_seq: u64, raw_payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::with_capacity(BATCH_HEADER_LEN + raw_payload.len());
        buf.extend_from_slice(&PROTOCOL_MAGIC);
        buf.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        buf.extend_from_slice(&session_gen.to_le_bytes());
        buf.extend_from_slice(&batch_seq.to_le_bytes());
        buf.extend_from_slice(&(raw_payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(raw_payload);

        let crc = crc32_ieee_update(
            crc32_ieee(&buf[..BATCH_CRC_PREFIX_LEN]),
            &buf[BATCH_HEADER_LEN..],
        );
        buf[BATCH_CRC_PREFIX_LEN..BATCH_HEADER_LEN].copy_from_slice(&crc.to_le_bytes());
        buf
    }

    #[test]
    fn test_crc32_ieee_known_vectors() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(crc32_ieee(b"a"), 0xE8B7_BE43);

        // Incremental hashing must match single-shot across all split points.
        let sample = b"123456789";
        for split in 0..=sample.len() {
            let partial = crc32_ieee(&sample[..split]);
            let combined = crc32_ieee_update(partial, &sample[split..]);
            assert_eq!(combined, 0xCBF4_3926, "split={split}");
        }
    }

    #[test]
    fn test_identifier_normalization() {
        assert_eq!(normalize_namespace("Default").unwrap(), "default");
        assert_eq!(normalize_namespace("  prod_01-US  ").unwrap(), "prod_01-us");
        assert_eq!(
            normalize_namespace(&"a".repeat(MAX_NAMESPACE_LEN)).unwrap(),
            "a".repeat(MAX_NAMESPACE_LEN)
        );
        assert!(normalize_namespace("").is_err());
        assert!(normalize_namespace("   ").is_err());
        assert!(normalize_namespace("bad/ns").is_err());
        assert!(normalize_namespace("bad\\ns").is_err());
        assert!(normalize_namespace("bad.ns").is_err());
        assert!(normalize_namespace("bad ns").is_err());
        assert!(normalize_namespace(&"n".repeat(MAX_NAMESPACE_LEN + 1)).is_err());

        assert_eq!(normalize_zone_name("Work").unwrap(), "work");
        assert_eq!(normalize_zone_name("  dev_01-cn ").unwrap(), "dev_01-cn");
        assert_eq!(
            normalize_zone_name(&"z".repeat(MAX_ZONE_NAME_LEN)).unwrap(),
            "z".repeat(MAX_ZONE_NAME_LEN)
        );
        assert!(normalize_zone_name("").is_err());
        assert!(normalize_zone_name("zone/a").is_err());
        assert!(normalize_zone_name("zone a").is_err());
        assert!(normalize_zone_name(&"z".repeat(MAX_ZONE_NAME_LEN + 1)).is_err());
    }

    #[test]
    fn test_role_msg_type_and_close_reason() {
        assert_eq!(Role::Host.to_string(), "Host");
        assert_eq!(Role::Peer.to_string(), "Peer");

        let types = [
            (0u8, MsgType::Connect, "CONNECT"),
            (1, MsgType::Data, "DATA"),
            (2, MsgType::Close, "CLOSE"),
            (3, MsgType::Connected, "CONNECTED"),
            (4, MsgType::Fin, "FIN"),
            (5, MsgType::ConfigSync, "CONFIG_SYNC"),
        ];
        for (raw, expected, label) in types {
            assert_eq!(MsgType::try_from(raw), Ok(expected));
            assert_eq!(expected.to_string(), label);
        }
        assert_eq!(MsgType::try_from(6), Err(6));
        assert_eq!(MsgType::try_from(u8::MAX), Err(u8::MAX));

        for (reason, label) in [
            (CloseReason::Normal, "NORMAL"),
            (CloseReason::GeneralFailure, "GENERAL_FAILURE"),
            (CloseReason::ConnectionRefused, "CONNECTION_REFUSED"),
            (CloseReason::TimedOut, "TIMED_OUT"),
            (CloseReason::Unreachable, "UNREACHABLE"),
        ] {
            assert_eq!(reason.to_string(), label);
            assert_eq!(CloseReason::from_payload(&reason.to_payload()), reason);
        }
        assert!(CloseReason::Normal.to_payload().is_empty());
        assert_eq!(CloseReason::from_payload(&[0]), CloseReason::Normal);
        assert_eq!(
            CloseReason::from_payload(&[0xFF]),
            CloseReason::GeneralFailure
        );

        assert_eq!(
            CloseReason::from_io_error(&io::Error::from(io::ErrorKind::ConnectionRefused)),
            CloseReason::ConnectionRefused
        );
        assert_eq!(
            CloseReason::from_io_error(&io::Error::from(io::ErrorKind::TimedOut)),
            CloseReason::TimedOut
        );
        assert_eq!(
            CloseReason::from_io_error(&io::Error::from(io::ErrorKind::HostUnreachable)),
            CloseReason::Unreachable
        );
        assert_eq!(
            CloseReason::from_io_error(&io::Error::from(io::ErrorKind::NetworkUnreachable)),
            CloseReason::Unreachable
        );
        assert_eq!(
            CloseReason::from_io_error(&io::Error::from(io::ErrorKind::BrokenPipe)),
            CloseReason::GeneralFailure
        );
    }

    #[test]
    fn test_next_conn_id_partitioning_and_wraparound() {
        // Host starts at HOST_CONN_ID_BASE and skips 0 even if counter starts at 0.
        let zero_counter = AtomicU32::new(0);
        assert_eq!(next_conn_id(&zero_counter, Role::Host), 1);
        assert_eq!(next_conn_id(&zero_counter, Role::Host), 2);

        // Host wraps around the 31-bit boundary without ever yielding 0 or setting MSB.
        let host_wrap = AtomicU32::new(PEER_CONN_ID_BASE - 1);
        assert_eq!(next_conn_id(&host_wrap, Role::Host), PEER_CONN_ID_BASE - 1);
        assert_eq!(next_conn_id(&host_wrap, Role::Host), 1);
        assert_eq!(next_conn_id(&host_wrap, Role::Host), 2);

        // Host also wraps cleanly across u32::MAX -> 0 -> 1.
        let host_u32_wrap = AtomicU32::new(u32::MAX);
        assert_eq!(
            next_conn_id(&host_u32_wrap, Role::Host),
            PEER_CONN_ID_BASE - 1
        );
        assert_eq!(next_conn_id(&host_u32_wrap, Role::Host), 1);

        // Peer IDs always have MSB set and never collide with 0 or Host IDs.
        let peer_counter = AtomicU32::new(PEER_CONN_ID_BASE);
        assert_eq!(next_conn_id(&peer_counter, Role::Peer), PEER_CONN_ID_BASE);
        assert_eq!(
            next_conn_id(&peer_counter, Role::Peer),
            PEER_CONN_ID_BASE + 1
        );

        let peer_wrap = AtomicU32::new(u32::MAX);
        assert_eq!(next_conn_id(&peer_wrap, Role::Peer), u32::MAX);
        assert_eq!(next_conn_id(&peer_wrap, Role::Peer), PEER_CONN_ID_BASE);
        assert_eq!(next_conn_id(&peer_wrap, Role::Peer), PEER_CONN_ID_BASE + 1);
    }

    #[test]
    fn test_next_generation() {
        assert_eq!(next_generation(0), 1);
        assert_eq!(next_generation(1), 2);
        assert_eq!(next_generation(u64::MAX), 1);
    }

    #[test]
    fn test_encode_decode_batch_roundtrip_and_wire_layout() {
        assert_eq!(PROTOCOL_VERSION, 2);
        // Empty batch roundtrip.
        let empty_raw = encode_batch(7, 0, &[]).unwrap();
        assert_eq!(empty_raw.len(), BATCH_HEADER_LEN);
        let decoded_empty = decode_batch(&empty_raw, 7).unwrap();
        assert_eq!(decoded_empty.header.version, PROTOCOL_VERSION);
        assert_eq!(decoded_empty.header.session_gen, 7);
        assert_eq!(decoded_empty.header.batch_seq, 0);
        assert_eq!(decoded_empty.header.payload_len, 0);
        assert!(decoded_empty.frames.is_empty());

        // Multi-frame batch covering all MsgType variants.
        let frames = vec![
            Frame::new(
                CONFIG_SYNC_CONN_ID,
                MsgType::ConfigSync,
                b"{\"zones\":[]}".as_slice(),
            ),
            Frame::new(1, MsgType::Connect, b"127.0.0.1:8080".as_slice()),
            Frame::new(1, MsgType::Connected, Bytes::new()),
            Frame::new(1, MsgType::Data, vec![0x00, 0xFF, 0x10, 0x20]),
            Frame::new(PEER_CONN_ID_BASE | 42, MsgType::Fin, Bytes::new()),
            Frame::new(
                PEER_CONN_ID_BASE | 42,
                MsgType::Close,
                CloseReason::ConnectionRefused.to_payload(),
            ),
        ];

        let encoded = encode_batch(42, 99, &frames).unwrap();
        let expected_payload_len: usize = frames.iter().map(Frame::encoded_len).sum();
        assert_eq!(encoded.len(), BATCH_HEADER_LEN + expected_payload_len);

        // Verify exact wire header layout.
        assert_eq!(&encoded[0..8], &PROTOCOL_MAGIC);
        assert_eq!(
            u32::from_le_bytes(encoded[8..12].try_into().unwrap()),
            PROTOCOL_VERSION
        );
        assert_eq!(u64::from_le_bytes(encoded[12..20].try_into().unwrap()), 42);
        assert_eq!(u64::from_le_bytes(encoded[20..28].try_into().unwrap()), 99);
        assert_eq!(
            u32::from_le_bytes(encoded[28..32].try_into().unwrap()) as usize,
            expected_payload_len
        );
        // Verify first frame header layout.
        assert_eq!(
            u32::from_le_bytes(encoded[36..40].try_into().unwrap()) as usize,
            frames[0].encoded_len()
        );
        assert_eq!(
            u32::from_le_bytes(encoded[40..44].try_into().unwrap()),
            CONFIG_SYNC_CONN_ID
        );
        assert_eq!(encoded[44], MsgType::ConfigSync as u8);

        let decoded = decode_batch(&encoded, 42).unwrap();
        assert_eq!(decoded.header.session_gen, 42);
        assert_eq!(decoded.header.batch_seq, 99);
        assert_eq!(decoded.header.payload_len as usize, expected_payload_len);
        assert_eq!(decoded.frames, frames);
    }

    #[test]
    fn test_encode_batch_errors() {
        assert_eq!(
            encode_batch(0, 1, &[]),
            Err(BatchEncodeError::InvalidSessionGen)
        );

        let oversized_frame = Frame::new(1, MsgType::Data, vec![0u8; MAX_FRAME_PAYLOAD_LEN + 1]);
        assert_eq!(
            encode_batch(1, 1, &[oversized_frame]),
            Err(BatchEncodeError::FramePayloadTooLarge {
                frame_index: 0,
                payload_len: MAX_FRAME_PAYLOAD_LEN + 1,
                max: MAX_FRAME_PAYLOAD_LEN,
            })
        );

        // Reuse one 16 MiB Bytes buffer across 5 frames to exceed MAX_BATCH_PAYLOAD_LEN (64 MiB).
        let chunk = Bytes::from(vec![0x5Au8; MAX_FRAME_PAYLOAD_LEN]);
        let frames: Vec<Frame> = (0..5)
            .map(|i| Frame::new(i + 1, MsgType::Data, chunk.clone()))
            .collect();
        assert!(matches!(
            encode_batch(1, 1, &frames),
            Err(BatchEncodeError::BatchPayloadTooLarge { max, .. }) if max == MAX_BATCH_PAYLOAD_LEN
        ));
    }

    #[test]
    fn test_decode_batch_header_and_integrity_errors() {
        let valid =
            encode_batch(10, 5, &[Frame::new(1, MsgType::Data, b"hello".as_slice())]).unwrap();

        // Truncated header.
        for len in [0usize, 8, BATCH_HEADER_LEN - 1] {
            assert_eq!(
                decode_batch(&valid[..len], 10),
                Err(BatchDecodeError::TruncatedHeader { actual: len })
            );
        }

        // Invalid magic.
        let mut bad_magic = valid.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            decode_batch(&bad_magic, 10),
            Err(BatchDecodeError::InvalidMagic(_))
        ));

        // Unsupported version.
        let mut bad_ver = valid.clone();
        bad_ver[8..12].copy_from_slice(&(PROTOCOL_VERSION + 1).to_le_bytes());
        assert_eq!(
            decode_batch(&bad_ver, 10),
            Err(BatchDecodeError::UnsupportedVersion {
                expected: PROTOCOL_VERSION,
                actual: PROTOCOL_VERSION + 1,
            })
        );

        // Wrong session generation.
        assert_eq!(
            decode_batch(&valid, 11),
            Err(BatchDecodeError::SessionGenMismatch {
                expected: 11,
                actual: 10,
            })
        );

        // Zero session generation is always rejected.
        let zero_gen = build_raw_batch(0, 0, &[]);
        assert_eq!(
            decode_batch(&zero_gen, 0),
            Err(BatchDecodeError::InvalidSessionGen)
        );
        assert_eq!(
            decode_batch(&zero_gen, 10),
            Err(BatchDecodeError::SessionGenMismatch {
                expected: 10,
                actual: 0,
            })
        );

        // Declared payload_len > MAX_BATCH_PAYLOAD_LEN.
        let mut huge_len = valid.clone();
        huge_len[28..32].copy_from_slice(&((MAX_BATCH_PAYLOAD_LEN as u32) + 1).to_le_bytes());
        assert_eq!(
            decode_batch(&huge_len, 10),
            Err(BatchDecodeError::PayloadTooLarge {
                actual: MAX_BATCH_PAYLOAD_LEN + 1,
                max: MAX_BATCH_PAYLOAD_LEN,
            })
        );

        // Truncated payload.
        assert_eq!(
            decode_batch(&valid[..valid.len() - 1], 10),
            Err(BatchDecodeError::TruncatedPayload {
                expected: FRAME_HEADER_LEN + 5,
                actual: FRAME_HEADER_LEN + 4,
            })
        );

        // Trailing bytes after a valid batch.
        let mut with_trailing = valid.clone();
        with_trailing.extend_from_slice(&[0xDE, 0xAD]);
        assert_eq!(
            decode_batch(&with_trailing, 10),
            Err(BatchDecodeError::TrailingBytes { trailing: 2 })
        );

        // Bit flip in header (batch_seq) caught by CRC32.
        let mut flipped_seq = valid.clone();
        flipped_seq[20] ^= 0x01;
        assert!(matches!(
            decode_batch(&flipped_seq, 10),
            Err(BatchDecodeError::CrcMismatch { .. })
        ));

        // Bit flip in payload caught by CRC32.
        let mut flipped_payload = valid.clone();
        *flipped_payload.last_mut().unwrap() ^= 0x01;
        assert!(matches!(
            decode_batch(&flipped_payload, 10),
            Err(BatchDecodeError::CrcMismatch { .. })
        ));

        // Bit flip in CRC32 field caught by CRC32.
        let mut flipped_crc = valid.clone();
        flipped_crc[32] ^= 0x80;
        assert!(matches!(
            decode_batch(&flipped_crc, 10),
            Err(BatchDecodeError::CrcMismatch { .. })
        ));
    }

    #[test]
    fn test_decode_batch_frame_corruption_with_valid_crc() {
        // 1. Trailing partial frame header inside payload (valid frame + 3 leftover bytes).
        let mut payload = Vec::new();
        payload.extend_from_slice(&(FRAME_HEADER_LEN as u32).to_le_bytes());
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.push(MsgType::Fin as u8);
        payload.extend_from_slice(&[1, 2, 3]);
        let raw = build_raw_batch(1, 1, &payload);
        assert_eq!(
            decode_batch(&raw, 1),
            Err(BatchDecodeError::TruncatedFrameHeader {
                offset: FRAME_HEADER_LEN,
                remaining: 3,
            })
        );

        // 2. frame_len < FRAME_HEADER_LEN.
        for bad_len in [0u32, 4, (FRAME_HEADER_LEN - 1) as u32] {
            let mut p = Vec::new();
            p.extend_from_slice(&bad_len.to_le_bytes());
            p.extend_from_slice(&1u32.to_le_bytes());
            p.push(MsgType::Data as u8);
            let raw = build_raw_batch(1, 2, &p);
            assert_eq!(
                decode_batch(&raw, 1),
                Err(BatchDecodeError::InvalidFrameLength {
                    offset: 0,
                    frame_len: bad_len as usize,
                })
            );
        }

        // 3. frame_len exceeds MAX_FRAME_PAYLOAD_LEN.
        let too_big = (FRAME_HEADER_LEN + MAX_FRAME_PAYLOAD_LEN + 1) as u32;
        let mut p = Vec::new();
        p.extend_from_slice(&too_big.to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes());
        p.push(MsgType::Data as u8);
        let raw = build_raw_batch(1, 3, &p);
        assert_eq!(
            decode_batch(&raw, 1),
            Err(BatchDecodeError::FramePayloadTooLarge {
                offset: 0,
                payload_len: MAX_FRAME_PAYLOAD_LEN + 1,
                max: MAX_FRAME_PAYLOAD_LEN,
            })
        );

        // 4. Truncated frame body (frame_len > remaining).
        let mut p = Vec::new();
        p.extend_from_slice(&((FRAME_HEADER_LEN + 10) as u32).to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes());
        p.push(MsgType::Data as u8);
        p.extend_from_slice(&[0u8; 4]);
        let raw = build_raw_batch(1, 4, &p);
        assert_eq!(
            decode_batch(&raw, 1),
            Err(BatchDecodeError::TruncatedFrame {
                offset: 0,
                frame_len: FRAME_HEADER_LEN + 10,
                remaining: FRAME_HEADER_LEN + 4,
            })
        );

        // 5. Unknown msg_type.
        let mut p = Vec::new();
        p.extend_from_slice(&(FRAME_HEADER_LEN as u32).to_le_bytes());
        p.extend_from_slice(&77u32.to_le_bytes());
        p.push(99);
        let raw = build_raw_batch(1, 5, &p);
        assert_eq!(
            decode_batch(&raw, 1),
            Err(BatchDecodeError::UnknownMsgType {
                offset: 0,
                conn_id: 77,
                raw_type: 99,
            })
        );
    }
}
