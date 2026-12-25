use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use log::{info, warn};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::disk_io;
use crate::disk_transport::{
    ACK_FILE_LEN, DEFAULT_CTRL_SLOTS, DEFAULT_DATA_SLOTS, DEFAULT_SLOT_PREALLOC_LEN,
    MAX_RING_SLOTS, MIN_RING_SLOTS, write_ack_file,
};
use crate::protocol::{
    PROTOCOL_MAGIC, PROTOCOL_VERSION, Role, next_generation, normalize_namespace,
    normalize_zone_name,
};

/// Expected magic string stored in `session.bin` (matches [`PROTOCOL_MAGIC`]).
pub const SESSION_MAGIC: &str = "DSKPROXY";

const _: () = {
    let expected = SESSION_MAGIC.as_bytes();
    assert!(expected.len() == PROTOCOL_MAGIC.len());
    let mut i = 0;
    while i < PROTOCOL_MAGIC.len() {
        assert!(expected[i] == PROTOCOL_MAGIC[i]);
        i += 1;
    }
};

/// Session status: active and ready for Peer attach and data exchange.
pub const STATUS_READY: u32 = 1;
/// Session status: Host is resetting/taking over or shutting down; peers must detach.
pub const STATUS_RESETTING: u32 = 2;

/// Peer lifecycle status: no Peer is attached to the current generation.
pub const PEER_OFFLINE: u32 = 0;
/// Peer lifecycle status: a Peer is attached and active.
pub const PEER_ONLINE: u32 = 1;
/// Peer lifecycle status: Peer is shutting down gracefully.
pub const PEER_STOPPING: u32 = 2;
/// Peer lifecycle status: a new Peer saw stale state and requests a fast Host generation reset.
pub const PEER_RECONNECT_REQ: u32 = 3;

/// Default interval between periodic heartbeat updates.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
/// Default liveness timeout for monotonic heartbeat progression.
pub const DEFAULT_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(6);
/// Default quiesce window after publishing `STATUS_RESETTING` during Host takeover.
pub const DEFAULT_TAKEOVER_QUIESCE: Duration = Duration::from_millis(150);

fn default_ctrl_slots() -> usize {
    DEFAULT_CTRL_SLOTS
}

fn default_data_slots() -> usize {
    DEFAULT_DATA_SLOTS
}

/// Host-owned session metadata written as CRC32-framed JSON into `session.bin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionMeta {
    pub magic: String,
    pub version: u32,
    pub session_gen: u64,
    pub status: u32,
    pub host_epoch: u64,
    #[serde(default = "default_ctrl_slots")]
    pub ctrl_slots: usize,
    #[serde(default = "default_data_slots")]
    pub data_slots: usize,
}

/// Host-owned heartbeat file written as CRC32-framed JSON into `hb_host.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostHeartbeat {
    pub session_gen: u64,
    pub host_epoch: u64,
    pub hb_seq: u64,
}

/// Peer-owned heartbeat and lifecycle state written as CRC32-framed JSON into `hb_peer.bin`.
///
/// During normal runtime only Peer writes this file; Host resets it to `PEER_OFFLINE`
/// exclusively during generation initialization/takeover after `STATUS_RESETTING`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerHeartbeat {
    pub session_gen: u64,
    pub peer_epoch: u64,
    pub status: u32,
    pub hb_seq: u64,
}

/// Generate a monotonic, non-zero, process-unique epoch identifier.
///
/// The wall-clock nanoseconds are only mixed with the PID as an opaque uniqueness seed;
/// epochs are never compared as timestamps across machines.
pub fn generate_epoch() -> u64 {
    static LAST_EPOCH: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let seed = (nanos ^ (u64::from(std::process::id()) << 32)).max(1);
    let mut prev = LAST_EPOCH.load(Ordering::Relaxed);
    loop {
        let next = seed.max(prev.wrapping_add(1)).max(1);
        match LAST_EPOCH.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

/// Cross-machine clock-skew-immune heartbeat liveness tracker.
///
/// Tracks strictly increasing remote `hb_seq` values using only the local monotonic
/// [`Instant`] clock, never comparing wall-clock timestamps across hosts.
#[derive(Debug, Clone)]
pub struct HeartbeatTracker {
    session_gen: u64,
    baseline_seq: Option<u64>,
    last_seq: Option<u64>,
    last_change_at: Option<Instant>,
    progressed: bool,
    timeout: Duration,
}

impl HeartbeatTracker {
    /// Create a new tracker with the given liveness timeout.
    pub fn new(timeout: Duration) -> Self {
        Self {
            session_gen: 0,
            baseline_seq: None,
            last_seq: None,
            last_change_at: None,
            progressed: false,
            timeout,
        }
    }

    /// Clear all observed generation/sequence state while keeping the configured timeout.
    pub fn reset(&mut self) {
        self.session_gen = 0;
        self.baseline_seq = None;
        self.last_seq = None;
        self.last_change_at = None;
        self.progressed = false;
    }

    /// Observe a remote `(session_gen, hb_seq)` sample at local monotonic time `now`.
    ///
    /// - A change in `session_gen` resets prior state to the new generation.
    /// - The first non-zero `hb_seq` establishes the baseline without marking progression.
    /// - Any strictly higher `hb_seq` refreshes `last_change_at` and marks `progressed = true`.
    pub fn observe(&mut self, session_gen: u64, hb_seq: u64, now: Instant) {
        if session_gen == 0 {
            self.reset();
            return;
        }

        if self.session_gen != session_gen {
            self.session_gen = session_gen;
            self.baseline_seq = None;
            self.last_seq = None;
            self.last_change_at = None;
            self.progressed = false;
        }

        if hb_seq == 0 {
            return;
        }

        match self.last_seq {
            None => {
                self.baseline_seq = Some(hb_seq);
                self.last_seq = Some(hb_seq);
                self.last_change_at = Some(now);
                self.progressed = false;
            }
            Some(prev) if hb_seq > prev => {
                self.last_seq = Some(hb_seq);
                self.last_change_at = Some(now);
                self.progressed = true;
            }
            Some(_) => {}
        }
    }

    /// Returns `true` if `hb_seq` has strictly advanced at least once in the tracked generation.
    pub fn has_progressed(&self) -> bool {
        self.progressed
    }

    /// Returns `true` if a non-zero heartbeat was observed within `timeout` of `now`.
    pub fn is_alive(&self, now: Instant) -> bool {
        self.last_change_at
            .is_some_and(|ts| now.saturating_duration_since(ts) <= self.timeout)
    }

    /// Returns `true` only when `hb_seq` has strictly progressed AND stayed fresh within `timeout`.
    pub fn is_confirmed_live(&self, now: Instant) -> bool {
        self.has_progressed() && self.is_alive(now)
    }

    /// Returns the most recently observed non-zero `hb_seq`, if any.
    pub fn last_seq(&self) -> Option<u64> {
        self.last_seq
    }

    /// Returns the currently tracked session generation (`0` if uninitialized/reset).
    pub fn session_gen(&self) -> u64 {
        self.session_gen
    }

    /// Returns the initial non-zero `hb_seq` observed for the tracked generation, if any.
    pub fn baseline_seq(&self) -> Option<u64> {
        self.baseline_seq
    }

    /// Returns the configured heartbeat liveness timeout.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

fn status_label(status: u32) -> &'static str {
    match status {
        STATUS_READY => "READY",
        STATUS_RESETTING => "RESETTING",
        _ => "UNKNOWN",
    }
}

/// Check whether `parent` contains a subdirectory named `expected_name` using `read_dir` only
/// (avoiding Windows SMB negative-lookup cache penalties on nonexistent paths).
fn dir_has_subdir(parent: &Path, expected_name: &str) -> io::Result<bool> {
    match std::fs::read_dir(parent) {
        Ok(entries) => {
            for entry in entries.flatten() {
                if entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.eq_ignore_ascii_case(expected_name))
                    && entry.file_type().is_ok_and(|ft| ft.is_dir())
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

fn write_json_framed<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let data = serde_json::to_vec(value)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    disk_io::write_framed_meta(path, &data)
}

fn read_json_framed<T: DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    let Some(bytes) = disk_io::read_framed_meta_retry(path)? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

fn validate_slot_counts(ctrl_slots: usize, data_slots: usize) -> Result<(), String> {
    if !(MIN_RING_SLOTS..=MAX_RING_SLOTS).contains(&ctrl_slots) {
        return Err(format!(
            "ctrl_slots ({ctrl_slots}) must be in {MIN_RING_SLOTS}..={MAX_RING_SLOTS}"
        ));
    }
    if !(MIN_RING_SLOTS..=MAX_RING_SLOTS).contains(&data_slots) {
        return Err(format!(
            "data_slots ({data_slots}) must be in {MIN_RING_SLOTS}..={MAX_RING_SLOTS}"
        ));
    }
    Ok(())
}

fn preallocate_slot_lane_files(
    dir: &Path,
    ctrl_slots: usize,
    data_slots: usize,
) -> Result<(), String> {
    std::fs::create_dir_all(dir)
        .map_err(|err| format!("Failed to create slot directory {}: {err}", dir.display()))?;
    for idx in 0..ctrl_slots {
        let p = disk_io::ctrl_slot_path(dir, idx);
        disk_io::ensure_preallocated_file(&p, DEFAULT_SLOT_PREALLOC_LEN).map_err(|err| {
            format!("Failed to pre-allocate CTRL slot {}: {err}", p.display())
        })?;
    }
    for idx in 0..data_slots {
        let p = disk_io::data_slot_path(dir, idx);
        disk_io::ensure_preallocated_file(&p, DEFAULT_SLOT_PREALLOC_LEN).map_err(|err| {
            format!("Failed to pre-allocate DATA slot {}: {err}", p.display())
        })?;
    }
    let ack = disk_io::ack_file_path(dir);
    disk_io::ensure_preallocated_file(&ack, ACK_FILE_LEN)
        .map_err(|err| format!("Failed to pre-allocate ACK file {}: {err}", ack.display()))?;
    Ok(())
}

fn validate_ready_session(zone_dir: &Path, stale_gen: u64) -> Result<SessionMeta, String> {
    let meta = DiskSession::read_session_meta(zone_dir)
        .map_err(|err| format!("Failed to read session.bin in {}: {err}", zone_dir.display()))?
        .ok_or_else(|| format!("session.bin not found in {}", zone_dir.display()))?;

    if meta.magic != SESSION_MAGIC {
        return Err(format!(
            "Session magic mismatch in {}: got '{}', expected '{SESSION_MAGIC}'",
            zone_dir.display(),
            meta.magic
        ));
    }
    if meta.version != PROTOCOL_VERSION {
        return Err(format!(
            "Session version mismatch in {}: got {}, expected {PROTOCOL_VERSION}",
            zone_dir.display(),
            meta.version
        ));
    }
    if meta.status != STATUS_READY {
        return Err(format!(
            "Session status is not READY in {}: {} ({})",
            zone_dir.display(),
            meta.status,
            status_label(meta.status)
        ));
    }
    if meta.session_gen == 0 {
        return Err(format!(
            "Session generation is 0 (uninitialized) in {}",
            zone_dir.display()
        ));
    }
    if stale_gen != 0 && meta.session_gen == stale_gen {
        return Err(format!(
            "Session in {} is still on stale generation {stale_gen}, waiting for Host takeover",
            zone_dir.display()
        ));
    }

    validate_slot_counts(meta.ctrl_slots, meta.data_slots)?;

    let slot_root = disk_io::slot_root_dir(zone_dir);
    let has_slots = dir_has_subdir(zone_dir, "slots")
        .map_err(|err| format!("Failed to scan {}: {err}", zone_dir.display()))?;
    if !has_slots {
        return Err(format!(
            "Slot directory 'slots' missing in {}",
            zone_dir.display()
        ));
    }
    let has_h2p = dir_has_subdir(&slot_root, "h2p")
        .map_err(|err| format!("Failed to scan {}: {err}", slot_root.display()))?;
    let has_p2h = dir_has_subdir(&slot_root, "p2h")
        .map_err(|err| format!("Failed to scan {}: {err}", slot_root.display()))?;
    if !has_h2p || !has_p2h {
        return Err(format!(
            "Slot subdirectories h2p/p2h missing in {}",
            slot_root.display()
        ));
    }

    Ok(meta)
}

/// Cross-machine disk/SMB fixed-slot session handle managing generation isolation and split-file heartbeats.
#[derive(Debug)]
pub struct DiskSession {
    zone_dir: PathBuf,
    pub session_gen: u64,
    pub role: Role,
    host_epoch: u64,
    local_epoch: u64,
    hb_seq: AtomicU64,
    ctrl_slots: usize,
    data_slots: usize,
}

impl DiskSession {
    /// Initialize a new Host session using the default slot counts (`8` CTRL / `16` DATA).
    pub fn new_host(
        root: &Path,
        namespace: &str,
        zone: &str,
        takeover_quiesce: Duration,
    ) -> Result<Self, String> {
        Self::new_host_with_slots(
            root,
            namespace,
            zone,
            takeover_quiesce,
            DEFAULT_CTRL_SLOTS,
            DEFAULT_DATA_SLOTS,
        )
    }

    /// Initialize a new Host session or take over an existing valid zone directory with explicit
    /// `(ctrl_slots, data_slots)`.
    ///
    /// Writes CRC32-framed `session.bin`/`hb_*.bin` in-place, pre-allocates
    /// `slots/{h2p,p2h}/{c_slot_*,d_slot_*,ack.bin}` without truncating or deleting existing files,
    /// and resets both `ack.bin` files to `(next_gen, 0, 0)` after `STATUS_RESETTING` + `takeover_quiesce`.
    pub fn new_host_with_slots(
        root: &Path,
        namespace: &str,
        zone: &str,
        takeover_quiesce: Duration,
        ctrl_slots: usize,
        data_slots: usize,
    ) -> Result<Self, String> {
        validate_slot_counts(ctrl_slots, data_slots)?;

        let ns = normalize_namespace(namespace)?;
        let z = normalize_zone_name(zone)?;
        let zone_dir = disk_io::zone_dir(root, &ns, &z);
        std::fs::create_dir_all(&zone_dir).map_err(|err| {
            format!(
                "Failed to create zone directory {}: {err}",
                zone_dir.display()
            )
        })?;

        let existing = Self::read_session_meta(&zone_dir).map_err(|err| {
            format!(
                "Refusing to overwrite invalid session.bin in {}: {err}",
                zone_dir.display()
            )
        })?;

        let (old_gen, takeover) = match existing {
            None => (0, false),
            Some(meta) => {
                if meta.magic != SESSION_MAGIC {
                    return Err(format!(
                        "Refusing takeover in {}: foreign session magic '{}' (expected '{SESSION_MAGIC}')",
                        zone_dir.display(),
                        meta.magic
                    ));
                }
                if meta.version > PROTOCOL_VERSION {
                    return Err(format!(
                        "Refusing takeover in {}: newer protocol version {} > supported {PROTOCOL_VERSION}",
                        zone_dir.display(),
                        meta.version
                    ));
                }
                if meta.version == 0 {
                    return Err(format!(
                        "Refusing takeover in {}: invalid protocol version 0",
                        zone_dir.display()
                    ));
                }
                (meta.session_gen, true)
            }
        };

        let session_gen = next_generation(old_gen);
        let host_epoch = generate_epoch();

        if takeover {
            let resetting_meta = SessionMeta {
                magic: SESSION_MAGIC.to_string(),
                version: PROTOCOL_VERSION,
                session_gen: old_gen,
                status: STATUS_RESETTING,
                host_epoch,
                ctrl_slots,
                data_slots,
            };
            write_json_framed(&disk_io::session_meta_path(&zone_dir), &resetting_meta).map_err(
                |err| {
                    format!(
                        "Failed to publish STATUS_RESETTING in {}: {err}",
                        zone_dir.display()
                    )
                },
            )?;

            if !takeover_quiesce.is_zero() {
                std::thread::sleep(takeover_quiesce);
            }
        }

        // Pre-allocate metadata & fixed slot ring files without truncating/deleting existing ones.
        for meta_file in [
            disk_io::session_meta_path(&zone_dir),
            disk_io::host_heartbeat_path(&zone_dir),
            disk_io::peer_heartbeat_path(&zone_dir),
        ] {
            disk_io::ensure_preallocated_file(&meta_file, DEFAULT_SLOT_PREALLOC_LEN).map_err(
                |err| {
                    format!(
                        "Failed to pre-allocate metadata file {}: {err}",
                        meta_file.display()
                    )
                },
            )?;
        }

        let h2p = disk_io::h2p_slot_dir(&zone_dir);
        let p2h = disk_io::p2h_slot_dir(&zone_dir);
        preallocate_slot_lane_files(&h2p, ctrl_slots, data_slots)?;
        preallocate_slot_lane_files(&p2h, ctrl_slots, data_slots)?;

        // Reset both ACK files for the new generation after takeover_quiesce.
        write_ack_file(&h2p, session_gen, 0, 0)
            .map_err(|err| format!("Failed to reset h2p ack.bin in {}: {err}", h2p.display()))?;
        write_ack_file(&p2h, session_gen, 0, 0)
            .map_err(|err| format!("Failed to reset p2h ack.bin in {}: {err}", p2h.display()))?;

        let initial_peer_hb = PeerHeartbeat {
            session_gen,
            peer_epoch: 0,
            status: PEER_OFFLINE,
            hb_seq: 0,
        };
        write_json_framed(&disk_io::peer_heartbeat_path(&zone_dir), &initial_peer_hb).map_err(
            |err| {
                format!(
                    "Failed to reset hb_peer.bin in {}: {err}",
                    zone_dir.display()
                )
            },
        )?;

        let initial_host_hb = HostHeartbeat {
            session_gen,
            host_epoch,
            hb_seq: 1,
        };
        write_json_framed(&disk_io::host_heartbeat_path(&zone_dir), &initial_host_hb).map_err(
            |err| {
                format!(
                    "Failed to write initial host heartbeat in {}: {err}",
                    zone_dir.display()
                )
            },
        )?;

        let ready_meta = SessionMeta {
            magic: SESSION_MAGIC.to_string(),
            version: PROTOCOL_VERSION,
            session_gen,
            status: STATUS_READY,
            host_epoch,
            ctrl_slots,
            data_slots,
        };
        write_json_framed(&disk_io::session_meta_path(&zone_dir), &ready_meta).map_err(|err| {
            format!(
                "Failed to publish STATUS_READY in {}: {err}",
                zone_dir.display()
            )
        })?;

        info!(
            "Host disk session initialized in {} (gen={session_gen}, slots={ctrl_slots}/{data_slots}{})",
            zone_dir.display(),
            if takeover { ", takeover" } else { "" }
        );

        Ok(Self {
            zone_dir,
            session_gen,
            role: Role::Host,
            host_epoch,
            local_epoch: host_epoch,
            hb_seq: AtomicU64::new(1),
            ctrl_slots,
            data_slots,
        })
    }

    /// Lightweight Peer attach for tests: validates `session.bin` (magic, version, READY,
    /// `session_gen != stale_gen`) and `slots/{h2p,p2h}` directories, automatically inheriting
    /// `ctrl_slots` and `data_slots` from Host metadata without modifying `hb_peer.bin`.
    pub fn attach(
        root: &Path,
        namespace: &str,
        zone: &str,
        stale_gen: u64,
    ) -> Result<Self, String> {
        let ns = normalize_namespace(namespace)?;
        let z = normalize_zone_name(zone)?;
        let zone_dir = disk_io::zone_dir(root, &ns, &z);
        let meta = validate_ready_session(&zone_dir, stale_gen)?;

        info!(
            "Peer attached to disk session in {} (gen={}, slots={}/{})",
            zone_dir.display(),
            meta.session_gen,
            meta.ctrl_slots,
            meta.data_slots
        );

        Ok(Self {
            zone_dir,
            session_gen: meta.session_gen,
            role: Role::Peer,
            host_epoch: meta.host_epoch,
            local_epoch: generate_epoch(),
            hb_seq: AtomicU64::new(0),
            ctrl_slots: meta.ctrl_slots,
            data_slots: meta.data_slots,
        })
    }

    /// Managed production Peer attach:
    /// - Validates `session.bin` and `slots/{h2p,p2h}` directories.
    /// - Automatically inherits `ctrl_slots` and `data_slots` from Host metadata (zero-config Peer).
    /// - Requires `host_hb` to confirm live monotonic heartbeat progression for this exact `session_gen`.
    /// - Checks `hb_peer.bin`: if a crashed peer left status != `PEER_OFFLINE`, publishes
    ///   `PEER_RECONNECT_REQ` + `peer_epoch` and returns a retryable error so Host advances to `gen + 1`.
    /// - Otherwise publishes `PEER_ONLINE` + `peer_epoch` + `hb_seq = 1` and re-verifies `session.bin`.
    pub fn attach_managed(
        root: &Path,
        namespace: &str,
        zone: &str,
        stale_gen: u64,
        peer_epoch: u64,
        host_hb: &HeartbeatTracker,
        now: Instant,
    ) -> Result<Self, String> {
        if peer_epoch == 0 {
            return Err("peer_epoch must be non-zero".to_string());
        }

        let ns = normalize_namespace(namespace)?;
        let z = normalize_zone_name(zone)?;
        let zone_dir = disk_io::zone_dir(root, &ns, &z);
        let meta = validate_ready_session(&zone_dir, stale_gen)?;

        if host_hb.session_gen() != meta.session_gen || !host_hb.is_confirmed_live(now) {
            return Err(format!(
                "Host heartbeat not confirmed live for gen={} in {} (tracked_gen={}, progressed={}, alive={})",
                meta.session_gen,
                zone_dir.display(),
                host_hb.session_gen(),
                host_hb.has_progressed(),
                host_hb.is_alive(now),
            ));
        }

        let peer_state = Self::read_peer_heartbeat_at(&zone_dir).map_err(|err| {
            format!(
                "Failed to read hb_peer.bin in {}: {err}",
                zone_dir.display()
            )
        })?;

        let is_clean_offline = matches!(
            peer_state,
            Some(peer) if peer.session_gen == meta.session_gen && peer.status == PEER_OFFLINE
        );

        if !is_clean_offline {
            let already_requested = matches!(
                peer_state,
                Some(peer)
                    if peer.session_gen == meta.session_gen
                        && peer.status == PEER_RECONNECT_REQ
                        && peer.peer_epoch == peer_epoch
            );
            if !already_requested {
                let req = PeerHeartbeat {
                    session_gen: meta.session_gen,
                    peer_epoch,
                    status: PEER_RECONNECT_REQ,
                    hb_seq: 0,
                };
                write_json_framed(&disk_io::peer_heartbeat_path(&zone_dir), &req).map_err(
                    |err| {
                        format!(
                            "Failed to write PEER_RECONNECT_REQ in {}: {err}",
                            zone_dir.display()
                        )
                    },
                )?;
            }

            let detail = match peer_state {
                None => format!("hb_peer.bin missing on gen={}", meta.session_gen),
                Some(peer) if peer.session_gen != meta.session_gen => format!(
                    "hb_peer.bin generation mismatch (expected {}, got {}, status={})",
                    meta.session_gen, peer.session_gen, peer.status
                ),
                Some(peer) => format!(
                    "Stale peer state (status={}, epoch={}) on gen={}",
                    peer.status, peer.peer_epoch, meta.session_gen
                ),
            };
            return Err(format!(
                "{detail} in {}; requested Host reconnect reset",
                zone_dir.display()
            ));
        }

        let online_hb = PeerHeartbeat {
            session_gen: meta.session_gen,
            peer_epoch,
            status: PEER_ONLINE,
            hb_seq: 1,
        };
        write_json_framed(&disk_io::peer_heartbeat_path(&zone_dir), &online_hb).map_err(|err| {
            format!(
                "Failed to publish PEER_ONLINE in {}: {err}",
                zone_dir.display()
            )
        })?;

        // Re-verify session.bin in case Host started a takeover simultaneously.
        let confirm = Self::read_session_meta(&zone_dir)
            .map_err(|err| {
                format!(
                    "Failed to re-read session.bin in {}: {err}",
                    zone_dir.display()
                )
            })?
            .ok_or_else(|| {
                format!(
                    "session.bin disappeared during attach in {}",
                    zone_dir.display()
                )
            })?;
        if confirm.magic != SESSION_MAGIC
            || confirm.version != PROTOCOL_VERSION
            || confirm.status != STATUS_READY
            || confirm.session_gen != meta.session_gen
            || confirm.host_epoch != meta.host_epoch
            || confirm.ctrl_slots != meta.ctrl_slots
            || confirm.data_slots != meta.data_slots
        {
            return Err(format!(
                "Session changed during attach in {} (expected gen={}, status=READY; got gen={}, status={})",
                zone_dir.display(),
                meta.session_gen,
                confirm.session_gen,
                confirm.status
            ));
        }

        info!(
            "Peer attached to disk session (managed) in {} (gen={}, slots={}/{}, epoch={peer_epoch})",
            zone_dir.display(),
            meta.session_gen,
            meta.ctrl_slots,
            meta.data_slots
        );

        Ok(Self {
            zone_dir,
            session_gen: meta.session_gen,
            role: Role::Peer,
            host_epoch: meta.host_epoch,
            local_epoch: peer_epoch,
            hb_seq: AtomicU64::new(1),
            ctrl_slots: meta.ctrl_slots,
            data_slots: meta.data_slots,
        })
    }

    fn next_hb_seq(&self) -> u64 {
        loop {
            let cur = self.hb_seq.load(Ordering::Relaxed);
            let next = cur.wrapping_add(1).max(1);
            if self
                .hb_seq
                .compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return next;
            }
        }
    }

    /// CTRL slot count negotiated for this session (Host configured / Peer inherited).
    pub fn ctrl_slots(&self) -> usize {
        self.ctrl_slots
    }

    /// DATA slot count negotiated for this session (Host configured / Peer inherited).
    pub fn data_slots(&self) -> usize {
        self.data_slots
    }

    /// Outbound slot directory for this endpoint (`slots/h2p` for Host, `slots/p2h` for Peer).
    pub fn outbound_dir(&self) -> PathBuf {
        match self.role {
            Role::Host => disk_io::h2p_slot_dir(&self.zone_dir),
            Role::Peer => disk_io::p2h_slot_dir(&self.zone_dir),
        }
    }

    /// Inbound slot directory for this endpoint (`slots/p2h` for Host, `slots/h2p` for Peer).
    pub fn inbound_dir(&self) -> PathBuf {
        match self.role {
            Role::Host => disk_io::p2h_slot_dir(&self.zone_dir),
            Role::Peer => disk_io::h2p_slot_dir(&self.zone_dir),
        }
    }

    /// Zone root directory (`<root>/<namespace>/<zone>`).
    pub fn zone_dir(&self) -> &Path {
        &self.zone_dir
    }

    /// Returns `true` if this session handle belongs to the Host role.
    pub fn is_host(&self) -> bool {
        self.role == Role::Host
    }

    /// Returns the Host epoch that owns this session generation.
    pub fn host_epoch(&self) -> u64 {
        self.host_epoch
    }

    /// Returns the local process epoch (`host_epoch` for Host, `peer_epoch` for Peer).
    pub fn local_epoch(&self) -> u64 {
        self.local_epoch
    }

    /// Host-side: increment and publish the Host heartbeat (`hb_host.bin`).
    ///
    /// Fails without writing if `session.bin` is no longer valid for this Host generation/epoch.
    pub fn touch_host_heartbeat(&self) -> io::Result<u64> {
        if self.role != Role::Host {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "touch_host_heartbeat can only be called on a Host session",
            ));
        }
        if !self.check_session_validity() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!(
                    "Refusing to touch host heartbeat: session gen={} is no longer valid",
                    self.session_gen
                ),
            ));
        }
        let hb_seq = self.next_hb_seq();
        let hb = HostHeartbeat {
            session_gen: self.session_gen,
            host_epoch: self.local_epoch,
            hb_seq,
        };
        write_json_framed(&disk_io::host_heartbeat_path(&self.zone_dir), &hb)?;
        Ok(hb_seq)
    }

    /// Peer-side: increment and publish the Peer heartbeat (`hb_peer.bin`) with `PEER_ONLINE`.
    ///
    /// Guards against straggler overwrites by verifying that `session.bin` is still valid for
    /// this session's `(session_gen, host_epoch)` and that `hb_peer.bin` has not been superseded
    /// by another Peer epoch on the same generation.
    pub fn touch_peer_heartbeat(&self) -> io::Result<u64> {
        if self.role != Role::Peer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "touch_peer_heartbeat can only be called on a Peer session",
            ));
        }
        if !self.check_session_validity() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!(
                    "Refusing to touch peer heartbeat: session gen={} is no longer valid",
                    self.session_gen
                ),
            ));
        }
        if let Ok(Some(current)) = Self::read_peer_heartbeat_at(&self.zone_dir)
            && (current.session_gen != self.session_gen
                || (current.peer_epoch != 0 && current.peer_epoch != self.local_epoch))
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                format!(
                    "Refusing to touch peer heartbeat: hb_peer.bin superseded (gen={}, epoch={})",
                    current.session_gen, current.peer_epoch
                ),
            ));
        }
        let hb_seq = self.next_hb_seq();
        let hb = PeerHeartbeat {
            session_gen: self.session_gen,
            peer_epoch: self.local_epoch,
            status: PEER_ONLINE,
            hb_seq,
        };
        write_json_framed(&disk_io::peer_heartbeat_path(&self.zone_dir), &hb)?;
        Ok(hb_seq)
    }

    /// Read `hb_host.bin` for this session's zone directory.
    pub fn read_host_heartbeat(&self) -> io::Result<Option<HostHeartbeat>> {
        Self::read_host_heartbeat_at(&self.zone_dir)
    }

    /// Read `hb_peer.bin` for this session's zone directory.
    pub fn read_peer_heartbeat(&self) -> io::Result<Option<PeerHeartbeat>> {
        Self::read_peer_heartbeat_at(&self.zone_dir)
    }

    /// Read `hb_host.bin` from an arbitrary `zone_dir`.
    pub fn read_host_heartbeat_at(zone_dir: &Path) -> io::Result<Option<HostHeartbeat>> {
        read_json_framed(&disk_io::host_heartbeat_path(zone_dir))
    }

    /// Read `hb_peer.bin` from an arbitrary `zone_dir`.
    pub fn read_peer_heartbeat_at(zone_dir: &Path) -> io::Result<Option<PeerHeartbeat>> {
        read_json_framed(&disk_io::peer_heartbeat_path(zone_dir))
    }

    /// Read `session.bin` from an arbitrary `zone_dir`.
    pub fn read_session_meta(zone_dir: &Path) -> io::Result<Option<SessionMeta>> {
        read_json_framed(&disk_io::session_meta_path(zone_dir))
    }

    /// Host-side: mark `session.bin` as `STATUS_RESETTING` to notify attached peers to exit.
    ///
    /// No-ops safely if a newer Host generation/epoch has already taken over the zone.
    pub fn mark_resetting(&self) -> io::Result<()> {
        if self.role != Role::Host {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mark_resetting can only be called on a Host session",
            ));
        }
        if let Ok(Some(current)) = Self::read_session_meta(&self.zone_dir)
            && (current.session_gen != self.session_gen || current.host_epoch != self.host_epoch)
        {
            return Ok(());
        }
        let meta = SessionMeta {
            magic: SESSION_MAGIC.to_string(),
            version: PROTOCOL_VERSION,
            session_gen: self.session_gen,
            status: STATUS_RESETTING,
            host_epoch: self.host_epoch,
            ctrl_slots: self.ctrl_slots,
            data_slots: self.data_slots,
        };
        write_json_framed(&disk_io::session_meta_path(&self.zone_dir), &meta)
    }

    /// Peer-side: mark `hb_peer.bin` as `PEER_STOPPING` during graceful shutdown.
    ///
    /// No-ops safely if Host has moved to a newer generation/epoch or another Peer epoch owns it.
    pub fn mark_peer_stopping(&self) -> io::Result<()> {
        if self.role != Role::Peer {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "mark_peer_stopping can only be called on a Peer session",
            ));
        }
        if let Ok(Some(meta)) = Self::read_session_meta(&self.zone_dir)
            && (meta.session_gen != self.session_gen || meta.host_epoch != self.host_epoch)
        {
            return Ok(());
        }
        if let Ok(Some(current)) = Self::read_peer_heartbeat_at(&self.zone_dir)
            && (current.session_gen != self.session_gen
                || (current.peer_epoch != 0 && current.peer_epoch != self.local_epoch))
        {
            return Ok(());
        }
        let hb = PeerHeartbeat {
            session_gen: self.session_gen,
            peer_epoch: self.local_epoch,
            status: PEER_STOPPING,
            hb_seq: self.hb_seq.load(Ordering::Relaxed),
        };
        write_json_framed(&disk_io::peer_heartbeat_path(&self.zone_dir), &hb)
    }

    /// Check whether `session.bin` is still valid (`STATUS_READY`) for this session's
    /// `(session_gen, host_epoch, ctrl_slots, data_slots)`.
    pub fn check_session_validity(&self) -> bool {
        match Self::read_session_meta(&self.zone_dir) {
            Ok(Some(meta)) => {
                let valid = meta.magic == SESSION_MAGIC
                    && meta.version == PROTOCOL_VERSION
                    && meta.session_gen == self.session_gen
                    && meta.status == STATUS_READY
                    && meta.host_epoch == self.host_epoch
                    && meta.ctrl_slots == self.ctrl_slots
                    && meta.data_slots == self.data_slots;
                if !valid {
                    warn!(
                        "Session invalid or reset detected in {}! local=(gen={}, host_epoch={}, slots={}/{}), disk=(gen={}, host_epoch={}, status={}, slots={}/{})",
                        self.zone_dir.display(),
                        self.session_gen,
                        self.host_epoch,
                        self.ctrl_slots,
                        self.data_slots,
                        meta.session_gen,
                        meta.host_epoch,
                        meta.status,
                        meta.ctrl_slots,
                        meta.data_slots
                    );
                }
                valid
            }
            Ok(None) => {
                warn!(
                    "Session invalid: session.bin missing in {} (local_gen={})",
                    self.zone_dir.display(),
                    self.session_gen
                );
                false
            }
            Err(err) => {
                warn!(
                    "Session invalid: failed to read session.bin in {} (local_gen={}): {err}",
                    self.zone_dir.display(),
                    self.session_gen
                );
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_transport::read_ack_file;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "disk_proxy_session_test_{label}_{}_{seq}_{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create test temp dir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_generate_epoch_monotonic_and_nonzero() {
        let mut prev = 0u64;
        for _ in 0..16 {
            let next = generate_epoch();
            assert_ne!(next, 0);
            assert!(next > prev, "expected {next} > {prev}");
            prev = next;
        }
    }

    #[test]
    fn test_heartbeat_tracker_progression_timeout_and_gen_change() {
        let timeout = Duration::from_secs(6);
        let t0 = Instant::now();
        let mut tracker = HeartbeatTracker::new(timeout);

        assert_eq!(tracker.session_gen(), 0);
        assert_eq!(tracker.baseline_seq(), None);
        assert_eq!(tracker.last_seq(), None);
        assert_eq!(tracker.timeout(), timeout);
        assert!(!tracker.has_progressed());
        assert!(!tracker.is_alive(t0));
        assert!(!tracker.is_confirmed_live(t0));

        // Zero hb_seq does not establish baseline or liveness.
        tracker.observe(1, 0, t0);
        assert_eq!(tracker.session_gen(), 1);
        assert_eq!(tracker.last_seq(), None);
        assert!(!tracker.is_alive(t0));

        // First non-zero sample sets baseline but does not confirm live progression yet.
        tracker.observe(1, 10, t0);
        assert_eq!(tracker.baseline_seq(), Some(10));
        assert_eq!(tracker.last_seq(), Some(10));
        assert!(!tracker.has_progressed());
        assert!(tracker.is_alive(t0));
        assert!(!tracker.is_confirmed_live(t0));

        // Unchanged or regressed hb_seq must not mark progression or refresh timestamp.
        let t1 = t0 + Duration::from_secs(3);
        tracker.observe(1, 10, t1);
        tracker.observe(1, 9, t1);
        assert!(!tracker.has_progressed());
        assert_eq!(tracker.last_seq(), Some(10));
        assert!(tracker.is_alive(t0 + timeout));
        assert!(!tracker.is_alive(t0 + timeout + Duration::from_millis(1)));

        // Strictly higher hb_seq confirms live progression and refreshes local monotonic timestamp.
        let t2 = t0 + Duration::from_secs(2);
        tracker.observe(1, 11, t2);
        assert_eq!(tracker.last_seq(), Some(11));
        assert!(tracker.has_progressed());
        assert!(tracker.is_alive(t2));
        assert!(tracker.is_confirmed_live(t2));
        assert!(tracker.is_confirmed_live(t2 + timeout));
        assert!(!tracker.is_alive(t2 + timeout + Duration::from_millis(1)));
        assert!(!tracker.is_confirmed_live(t2 + timeout + Duration::from_millis(1)));

        // Switching session_gen resets progression until the new generation itself advances.
        let t3 = t2 + Duration::from_secs(1);
        tracker.observe(2, 1, t3);
        assert_eq!(tracker.session_gen(), 2);
        assert_eq!(tracker.baseline_seq(), Some(1));
        assert_eq!(tracker.last_seq(), Some(1));
        assert!(!tracker.has_progressed());
        assert!(tracker.is_alive(t3));
        assert!(!tracker.is_confirmed_live(t3));

        let t4 = t3 + Duration::from_secs(1);
        tracker.observe(2, 2, t4);
        assert!(tracker.has_progressed());
        assert!(tracker.is_confirmed_live(t4));

        // Explicit reset clears state while preserving timeout.
        tracker.reset();
        assert_eq!(tracker.session_gen(), 0);
        assert_eq!(tracker.last_seq(), None);
        assert_eq!(tracker.timeout(), timeout);
        assert!(!tracker.has_progressed());
        assert!(!tracker.is_alive(t4));
    }

    #[test]
    fn test_slot_session_fresh_init_takeover_reuses_preallocated_files() {
        let dir = TestDir::new("slot_init_takeover");
        let host1 = DiskSession::new_host_with_slots(
            dir.path(),
            "prod",
            "zone_slot",
            Duration::ZERO,
            4,
            6,
        )
        .expect("slot host init should succeed");
        assert_eq!(host1.session_gen, 1);
        assert!(host1.is_host());
        assert_eq!(host1.role, Role::Host);
        assert_eq!(host1.ctrl_slots(), 4);
        assert_eq!(host1.data_slots(), 6);
        assert_eq!(host1.outbound_dir(), disk_io::h2p_slot_dir(host1.zone_dir()));
        assert_eq!(host1.inbound_dir(), disk_io::p2h_slot_dir(host1.zone_dir()));
        assert!(host1.check_session_validity());

        let meta1 = DiskSession::read_session_meta(host1.zone_dir())
            .unwrap()
            .expect("session.bin must exist");
        assert_eq!(meta1.magic, SESSION_MAGIC);
        assert_eq!(meta1.version, PROTOCOL_VERSION);
        assert_eq!(meta1.session_gen, 1);
        assert_eq!(meta1.status, STATUS_READY);
        assert_eq!(meta1.host_epoch, host1.local_epoch());
        assert_eq!(meta1.ctrl_slots, 4);
        assert_eq!(meta1.data_slots, 6);

        let hhb1 = host1
            .read_host_heartbeat()
            .unwrap()
            .expect("hb_host.bin must exist");
        assert_eq!(hhb1.session_gen, 1);
        assert_eq!(hhb1.hb_seq, 1);
        let phb1 = host1
            .read_peer_heartbeat()
            .unwrap()
            .expect("hb_peer.bin must exist");
        assert_eq!(phb1.session_gen, 1);
        assert_eq!(phb1.status, PEER_OFFLINE);
        assert_eq!(phb1.hb_seq, 0);

        // Verify fixed metadata files and pre-allocated slot ring files exist.
        assert!(disk_io::session_meta_path(host1.zone_dir()).is_file());
        assert!(disk_io::host_heartbeat_path(host1.zone_dir()).is_file());
        assert!(disk_io::peer_heartbeat_path(host1.zone_dir()).is_file());
        for lane in [host1.outbound_dir(), host1.inbound_dir()] {
            for i in 0..4 {
                assert!(disk_io::ctrl_slot_path(&lane, i).is_file());
            }
            for i in 0..6 {
                assert!(disk_io::data_slot_path(&lane, i).is_file());
            }
            assert_eq!(read_ack_file(&lane, 1).unwrap(), Some((0, 0)));
        }

        // Peer automatically learns ctrl_slots & data_slots from session.bin (zero-config Peer).
        let peer1 = DiskSession::attach(dir.path(), "prod", "zone_slot", 0)
            .expect("slot peer attach");
        assert_eq!(peer1.session_gen, 1);
        assert!(!peer1.is_host());
        assert_eq!(peer1.ctrl_slots(), 4);
        assert_eq!(peer1.data_slots(), 6);
        assert_eq!(peer1.outbound_dir(), host1.inbound_dir());
        assert_eq!(peer1.inbound_dir(), host1.outbound_dir());
        assert!(peer1.check_session_validity());

        // Write sentinel payload (>4096B) into d_slot_00.bin and advance ack.bin in gen 1.
        let sentinel = vec![0x77u8; 8192];
        let slot0 = disk_io::data_slot_path(&host1.outbound_dir(), 0);
        disk_io::write_in_place_writethrough(&slot0, &sentinel).unwrap();
        write_ack_file(&host1.outbound_dir(), 1, 3, 5).unwrap();

        // Takeover to gen 2 must reuse existing slot files WITHOUT truncating/deleting them,
        // while resetting ack.bin to (gen=2, 0, 0) and invalidating old handles.
        let host2 = DiskSession::new_host_with_slots(
            dir.path(),
            "prod",
            "zone_slot",
            Duration::from_millis(5),
            4,
            6,
        )
        .expect("slot host takeover");
        assert_eq!(host2.session_gen, 2);
        assert!(host2.check_session_validity());
        assert!(!host1.check_session_validity());
        assert!(!peer1.check_session_validity());
        assert_eq!(std::fs::metadata(&slot0).unwrap().len(), 8192);
        assert_eq!(read_ack_file(&host2.outbound_dir(), 2).unwrap(), Some((0, 0)));
        assert_eq!(read_ack_file(&host2.inbound_dir(), 2).unwrap(), Some((0, 0)));

        // Stale gen attach rejected; attaching with old stale_gen succeeds on new gen.
        let err = DiskSession::attach(dir.path(), "prod", "zone_slot", 2).unwrap_err();
        assert!(err.contains("stale generation 2"), "{err}");
        let peer2 = DiskSession::attach(dir.path(), "prod", "zone_slot", 1)
            .expect("attach to new gen should succeed");
        assert_eq!(peer2.session_gen, 2);
        assert!(peer2.check_session_validity());

        // Zero stray `.tmp` files anywhere in zone_dir.
        let tmps: Vec<_> = std::fs::read_dir(host2.zone_dir())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(tmps.is_empty(), "Slot session must create zero .tmp files: {tmps:?}");
    }

    #[test]
    fn test_host_rejects_foreign_magic_newer_version_and_corrupt_meta() {
        let dir = TestDir::new("foreign_meta");
        let zdir = disk_io::zone_dir(dir.path(), "default", "work");
        std::fs::create_dir_all(&zdir).unwrap();
        let meta_path = disk_io::session_meta_path(&zdir);

        // 1. Foreign magic must be rejected without clobbering.
        let foreign = SessionMeta {
            magic: "FOREIGN!".to_string(),
            version: PROTOCOL_VERSION,
            session_gen: 1,
            status: STATUS_READY,
            host_epoch: 1,
            ctrl_slots: DEFAULT_CTRL_SLOTS,
            data_slots: DEFAULT_DATA_SLOTS,
        };
        write_json_framed(&meta_path, &foreign).unwrap();
        let err = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap_err();
        assert!(err.contains("foreign session magic"), "{err}");
        assert_eq!(
            DiskSession::read_session_meta(&zdir).unwrap().unwrap(),
            foreign
        );

        // 2. Newer protocol version must be rejected without clobbering.
        let newer = SessionMeta {
            magic: SESSION_MAGIC.to_string(),
            version: PROTOCOL_VERSION + 1,
            session_gen: 5,
            status: STATUS_READY,
            host_epoch: 2,
            ctrl_slots: DEFAULT_CTRL_SLOTS,
            data_slots: DEFAULT_DATA_SLOTS,
        };
        write_json_framed(&meta_path, &newer).unwrap();
        let err = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap_err();
        assert!(err.contains("newer protocol version"), "{err}");
        assert_eq!(
            DiskSession::read_session_meta(&zdir).unwrap().unwrap(),
            newer
        );

        // 3. Corrupt / non-framed session.bin must be rejected without clobbering.
        disk_io::write_in_place_writethrough(&meta_path, b"not-valid-framed-meta-record").unwrap();
        let err = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap_err();
        assert!(err.contains("invalid session.bin"), "{err}");
        assert_eq!(
            disk_io::read_file_shared_prefix(&meta_path, 28).unwrap(),
            b"not-valid-framed-meta-record"
        );
    }

    #[test]
    fn test_attach_rejects_bad_magic_version_status_and_missing_dirs() {
        let dir = TestDir::new("attach_validate");
        let host = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap();
        let meta_path = disk_io::session_meta_path(host.zone_dir());
        let valid_meta = DiskSession::read_session_meta(host.zone_dir())
            .unwrap()
            .unwrap();

        // Bad magic
        let mut bad_magic = valid_meta.clone();
        bad_magic.magic = "BADMAGIC".to_string();
        write_json_framed(&meta_path, &bad_magic).unwrap();
        let err = DiskSession::attach(dir.path(), "default", "work", 0).unwrap_err();
        assert!(err.contains("magic mismatch"), "{err}");

        // Bad version
        let mut bad_ver = valid_meta.clone();
        bad_ver.version = PROTOCOL_VERSION + 99;
        write_json_framed(&meta_path, &bad_ver).unwrap();
        let err = DiskSession::attach(dir.path(), "default", "work", 0).unwrap_err();
        assert!(err.contains("version mismatch"), "{err}");

        // Non-READY status
        let mut resetting = valid_meta.clone();
        resetting.status = STATUS_RESETTING;
        write_json_framed(&meta_path, &resetting).unwrap();
        let err = DiskSession::attach(dir.path(), "default", "work", 0).unwrap_err();
        assert!(err.contains("not READY"), "{err}");

        // Restore valid meta, then remove p2h subdir
        write_json_framed(&meta_path, &valid_meta).unwrap();
        std::fs::remove_dir_all(host.inbound_dir()).unwrap();
        let err = DiskSession::attach(dir.path(), "default", "work", 0).unwrap_err();
        assert!(err.contains("h2p/p2h missing"), "{err}");
    }

    #[test]
    fn test_attach_managed_requires_confirmed_live_host_heartbeat() {
        let dir = TestDir::new("managed_hb_gate");
        let host = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap();
        let t0 = Instant::now();
        let timeout = DEFAULT_HEARTBEAT_TIMEOUT;
        let mut host_hb = HeartbeatTracker::new(timeout);
        let peer_epoch = generate_epoch();

        // Observing only the initial hb_seq=1 is NOT enough (could be crashed Host leftover).
        let hb1 = DiskSession::read_host_heartbeat_at(host.zone_dir())
            .unwrap()
            .unwrap();
        host_hb.observe(hb1.session_gen, hb1.hb_seq, t0);
        let err = DiskSession::attach_managed(
            dir.path(),
            "default",
            "work",
            0,
            peer_epoch,
            &host_hb,
            t0,
        )
        .unwrap_err();
        assert!(err.contains("not confirmed live"), "{err}");

        // Wrong generation in tracker must also be rejected even if progressed.
        let mut wrong_gen_hb = HeartbeatTracker::new(timeout);
        wrong_gen_hb.observe(99, 1, t0);
        wrong_gen_hb.observe(99, 2, t0 + Duration::from_secs(1));
        let err = DiskSession::attach_managed(
            dir.path(),
            "default",
            "work",
            0,
            peer_epoch,
            &wrong_gen_hb,
            t0 + Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(err.contains("not confirmed live"), "{err}");

        // Host touches heartbeat -> hb_seq advances to 2 -> tracker confirms liveness.
        let seq2 = host.touch_host_heartbeat().unwrap();
        assert_eq!(seq2, 2);
        let hb2 = DiskSession::read_host_heartbeat_at(host.zone_dir())
            .unwrap()
            .unwrap();
        let t1 = t0 + Duration::from_secs(1);
        host_hb.observe(hb2.session_gen, hb2.hb_seq, t1);
        assert!(host_hb.is_confirmed_live(t1));

        // Stale `now` beyond timeout must still be rejected.
        let expired = t1 + timeout + Duration::from_secs(1);
        let err = DiskSession::attach_managed(
            dir.path(),
            "default",
            "work",
            0,
            peer_epoch,
            &host_hb,
            expired,
        )
        .unwrap_err();
        assert!(err.contains("not confirmed live"), "{err}");

        // Fresh `now` with confirmed progression succeeds.
        let peer = DiskSession::attach_managed(
            dir.path(),
            "default",
            "work",
            0,
            peer_epoch,
            &host_hb,
            t1,
        )
        .expect("managed attach should succeed once host hb progressed");
        assert_eq!(peer.session_gen, host.session_gen);
        assert_eq!(peer.local_epoch(), peer_epoch);

        let phb = host.read_peer_heartbeat().unwrap().unwrap();
        assert_eq!(phb.session_gen, host.session_gen);
        assert_eq!(phb.peer_epoch, peer_epoch);
        assert_eq!(phb.status, PEER_ONLINE);
        assert_eq!(phb.hb_seq, 1);
    }

    #[test]
    fn test_fast_reconnect_req_and_graceful_peer_stopping() {
        let dir = TestDir::new("fast_reconnect");
        let host1 = DiskSession::new_host_with_slots(
            dir.path(),
            "prod",
            "zone_a",
            Duration::ZERO,
            4,
            8,
        )
        .unwrap();
        let t0 = Instant::now();
        let mut host_hb = HeartbeatTracker::new(DEFAULT_HEARTBEAT_TIMEOUT);

        let hb = host1.read_host_heartbeat().unwrap().unwrap();
        host_hb.observe(hb.session_gen, hb.hb_seq, t0);
        host1.touch_host_heartbeat().unwrap();
        let hb = host1.read_host_heartbeat().unwrap().unwrap();
        let t1 = t0 + Duration::from_secs(1);
        host_hb.observe(hb.session_gen, hb.hb_seq, t1);

        // 1. Peer 1 attaches cleanly (inheriting 4/8 slots) and sends a heartbeat.
        let epoch1 = generate_epoch();
        let peer1 = DiskSession::attach_managed(
            dir.path(),
            "prod",
            "zone_a",
            0,
            epoch1,
            &host_hb,
            t1,
        )
        .expect("peer1 attach should succeed");
        assert_eq!(peer1.ctrl_slots(), 4);
        assert_eq!(peer1.data_slots(), 8);
        assert_eq!(peer1.touch_peer_heartbeat().unwrap(), 2);
        let snap1 = host1.read_peer_heartbeat().unwrap().unwrap();
        assert_eq!(snap1.status, PEER_ONLINE);
        assert_eq!(snap1.peer_epoch, epoch1);
        assert_eq!(snap1.hb_seq, 2);

        // 2. Peer 1 hard-crashes; Peer 2 restarts immediately and must request Host reset.
        let epoch2 = generate_epoch();
        let err = DiskSession::attach_managed(
            dir.path(),
            "prod",
            "zone_a",
            0,
            epoch2,
            &host_hb,
            t1,
        )
        .unwrap_err();
        assert!(err.contains("Stale peer state"), "{err}");

        let req_snap = host1.read_peer_heartbeat().unwrap().unwrap();
        assert_eq!(req_snap.session_gen, host1.session_gen);
        assert_eq!(req_snap.status, PEER_RECONNECT_REQ);
        assert_eq!(req_snap.peer_epoch, epoch2);

        // Straggler peer1 must fail touch_peer_heartbeat because epoch2 superseded hb_peer.bin.
        assert_eq!(
            peer1.touch_peer_heartbeat().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );

        // 3. Host detects PEER_RECONNECT_REQ and takes over to gen 2 (resetting hb_peer to OFFLINE).
        let gen1 = host1.session_gen;
        let host2 = DiskSession::new_host_with_slots(
            dir.path(),
            "prod",
            "zone_a",
            Duration::ZERO,
            4,
            8,
        )
        .unwrap();
        assert_eq!(host2.session_gen, gen1 + 1);
        let reset_snap = host2.read_peer_heartbeat().unwrap().unwrap();
        assert_eq!(reset_snap.session_gen, host2.session_gen);
        assert_eq!(reset_snap.status, PEER_OFFLINE);

        // 4. Peer 2 observes gen 2 heartbeat progression and attaches cleanly.
        let hb = host2.read_host_heartbeat().unwrap().unwrap();
        let t2 = t1 + Duration::from_secs(1);
        host_hb.observe(hb.session_gen, hb.hb_seq, t2);
        assert!(!host_hb.is_confirmed_live(t2));
        host2.touch_host_heartbeat().unwrap();
        let hb = host2.read_host_heartbeat().unwrap().unwrap();
        let t3 = t2 + Duration::from_secs(1);
        host_hb.observe(hb.session_gen, hb.hb_seq, t3);

        let peer2 = DiskSession::attach_managed(
            dir.path(),
            "prod",
            "zone_a",
            gen1,
            epoch2,
            &host_hb,
            t3,
        )
        .expect("peer2 attach to clean gen 2 should succeed");
        assert_eq!(peer2.session_gen, host2.session_gen);

        // 5. Old peer1 calling mark_peer_stopping must NOT clobber gen 2's hb_peer.bin.
        peer1.mark_peer_stopping().unwrap();
        assert_eq!(
            host2.read_peer_heartbeat().unwrap().unwrap().status,
            PEER_ONLINE
        );

        // 6. Active peer2 calling mark_peer_stopping publishes PEER_STOPPING.
        peer2.mark_peer_stopping().unwrap();
        let stopping_snap = host2.read_peer_heartbeat().unwrap().unwrap();
        assert_eq!(stopping_snap.status, PEER_STOPPING);
        assert_eq!(stopping_snap.peer_epoch, epoch2);
    }

    #[test]
    fn test_mark_resetting_invalidation_and_role_guards() {
        let dir = TestDir::new("resetting_guards");
        let host1 = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap();
        let peer1 = DiskSession::attach(dir.path(), "default", "work", 0).unwrap();

        // Cross-role mutations are rejected.
        assert_eq!(
            peer1.mark_resetting().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            peer1.touch_host_heartbeat().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            host1.touch_peer_heartbeat().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            host1.mark_peer_stopping().unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );

        // Host graceful reset invalidates both sides and blocks new attaches.
        host1.mark_resetting().unwrap();
        assert!(!host1.check_session_validity());
        assert!(!peer1.check_session_validity());
        assert!(DiskSession::attach(dir.path(), "default", "work", 0).is_err());

        // New Host revives session to gen 2; stale host1.mark_resetting() must NOT clobber it.
        let host2 = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap();
        assert_eq!(host2.session_gen, 2);
        assert!(host2.check_session_validity());
        host1.mark_resetting().unwrap();
        assert!(host2.check_session_validity());
        assert_eq!(
            host1.touch_host_heartbeat().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[test]
    fn test_straggler_peer_hb_guard_and_attach_recovers_from_dirty_hb_peer() {
        let dir = TestDir::new("straggler_hb_recovery");
        let host1 = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap();
        let t0 = Instant::now();
        let mut host_hb = HeartbeatTracker::new(DEFAULT_HEARTBEAT_TIMEOUT);

        let hb = host1.read_host_heartbeat().unwrap().unwrap();
        host_hb.observe(hb.session_gen, hb.hb_seq, t0);
        host1.touch_host_heartbeat().unwrap();
        let hb = host1.read_host_heartbeat().unwrap().unwrap();
        let t1 = t0 + Duration::from_secs(1);
        host_hb.observe(hb.session_gen, hb.hb_seq, t1);

        let epoch1 = generate_epoch();
        let peer1 = DiskSession::attach_managed(
            dir.path(),
            "default",
            "work",
            0,
            epoch1,
            &host_hb,
            t1,
        )
        .unwrap();

        // Host2 takes over to gen 2; straggler peer1 must fail touch_peer_heartbeat without clobbering.
        let host2 = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap();
        assert_eq!(host2.session_gen, 2);
        assert_eq!(
            peer1.touch_peer_heartbeat().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        let phb_after_straggler = host2.read_peer_heartbeat().unwrap().unwrap();
        assert_eq!(phb_after_straggler.session_gen, 2);
        assert_eq!(phb_after_straggler.status, PEER_OFFLINE);

        // Confirm host2 heartbeat liveness on gen 2.
        let hb = host2.read_host_heartbeat().unwrap().unwrap();
        let t2 = t1 + Duration::from_secs(1);
        host_hb.observe(hb.session_gen, hb.hb_seq, t2);
        host2.touch_host_heartbeat().unwrap();
        let hb = host2.read_host_heartbeat().unwrap().unwrap();
        let t3 = t2 + Duration::from_secs(1);
        host_hb.observe(hb.session_gen, hb.hb_seq, t3);

        // Case A: simulate a straggler overwrite leaving hb_peer.bin on old gen=1.
        let stale_hb = PeerHeartbeat {
            session_gen: 1,
            peer_epoch: epoch1,
            status: PEER_ONLINE,
            hb_seq: 9,
        };
        write_json_framed(&disk_io::peer_heartbeat_path(host2.zone_dir()), &stale_hb).unwrap();

        let epoch2 = generate_epoch();
        let err = DiskSession::attach_managed(
            dir.path(),
            "default",
            "work",
            1,
            epoch2,
            &host_hb,
            t3,
        )
        .unwrap_err();
        assert!(err.contains("generation mismatch"), "{err}");
        let req = host2.read_peer_heartbeat().unwrap().unwrap();
        assert_eq!(req.session_gen, 2);
        assert_eq!(req.peer_epoch, epoch2);
        assert_eq!(req.status, PEER_RECONNECT_REQ);

        // Case B: missing hb_peer.bin also publishes PEER_RECONNECT_REQ for gen 2 instead of deadlocking.
        std::fs::remove_file(disk_io::peer_heartbeat_path(host2.zone_dir())).unwrap();
        let epoch3 = generate_epoch();
        let err = DiskSession::attach_managed(
            dir.path(),
            "default",
            "work",
            1,
            epoch3,
            &host_hb,
            t3,
        )
        .unwrap_err();
        assert!(err.contains("hb_peer.bin missing"), "{err}");
        let req2 = host2.read_peer_heartbeat().unwrap().unwrap();
        assert_eq!(req2.session_gen, 2);
        assert_eq!(req2.peer_epoch, epoch3);
        assert_eq!(req2.status, PEER_RECONNECT_REQ);

        // Host3 resets to gen 3 and Peer3 attaches cleanly.
        let host3 = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap();
        assert_eq!(host3.session_gen, 3);
        let hb = host3.read_host_heartbeat().unwrap().unwrap();
        let t4 = t3 + Duration::from_secs(1);
        host_hb.observe(hb.session_gen, hb.hb_seq, t4);
        host3.touch_host_heartbeat().unwrap();
        let hb = host3.read_host_heartbeat().unwrap().unwrap();
        let t5 = t4 + Duration::from_secs(1);
        host_hb.observe(hb.session_gen, hb.hb_seq, t5);

        let peer3 = DiskSession::attach_managed(
            dir.path(),
            "default",
            "work",
            2,
            epoch3,
            &host_hb,
            t5,
        )
        .expect("peer3 should attach cleanly after Host reset to gen 3");
        assert_eq!(peer3.session_gen, 3);
    }

    #[test]
    fn test_peer_detects_zone_wipe_and_recreate_at_same_gen() {
        let dir = TestDir::new("zone_wipe_same_gen");
        let host1 = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap();
        assert_eq!(host1.session_gen, 1);

        let t0 = Instant::now();
        let mut host_hb = HeartbeatTracker::new(DEFAULT_HEARTBEAT_TIMEOUT);
        let hb = host1.read_host_heartbeat().unwrap().unwrap();
        host_hb.observe(hb.session_gen, hb.hb_seq, t0);
        host1.touch_host_heartbeat().unwrap();
        let hb = host1.read_host_heartbeat().unwrap().unwrap();
        let t1 = t0 + Duration::from_secs(1);
        host_hb.observe(hb.session_gen, hb.hb_seq, t1);

        let peer_light = DiskSession::attach(dir.path(), "default", "work", 0).unwrap();
        let peer_managed = DiskSession::attach_managed(
            dir.path(),
            "default",
            "work",
            0,
            generate_epoch(),
            &host_hb,
            t1,
        )
        .unwrap();
        assert!(peer_light.check_session_validity());
        assert!(peer_managed.check_session_validity());
        assert_eq!(peer_light.host_epoch(), host1.host_epoch());
        assert_eq!(peer_managed.host_epoch(), host1.host_epoch());

        // Wipe the zone directory and initialize a fresh Host at the same session_gen=1.
        std::fs::remove_dir_all(host1.zone_dir()).unwrap();
        let host2 = DiskSession::new_host(dir.path(), "default", "work", Duration::ZERO).unwrap();
        assert_eq!(host2.session_gen, 1);
        assert_ne!(host2.host_epoch(), host1.host_epoch());

        // Old Host and both old Peers must detect invalidation via host_epoch mismatch.
        assert!(host2.check_session_validity());
        assert!(!host1.check_session_validity());
        assert!(!peer_light.check_session_validity());
        assert!(!peer_managed.check_session_validity());

        // Stale peer must neither refresh heartbeat nor clobber the recreated zone's hb_peer.bin.
        assert_eq!(
            peer_managed.touch_peer_heartbeat().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
        peer_managed.mark_peer_stopping().unwrap();
        let fresh_phb = host2.read_peer_heartbeat().unwrap().unwrap();
        assert_eq!(fresh_phb.session_gen, 1);
        assert_eq!(fresh_phb.status, PEER_OFFLINE);
    }
}
