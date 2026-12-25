use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::disk_session::{
    DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_HEARTBEAT_TIMEOUT, DEFAULT_TAKEOVER_QUIESCE,
};
use crate::disk_transport::{DiskTransportConfig, TransportMode};
use crate::protocol::{DEFAULT_NAMESPACE, Role, normalize_namespace, normalize_zone_name};
use crate::proxy::{MappingSpec, ProxyGatewayConfig};
use crate::util;

/// Direction of a static TCP port mapping between Host and Peer.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MappingDirection {
    /// Host listens on `host_addr` and forwards through the tunnel to `peer_addr` on Peer.
    #[default]
    HostToPeer,
    /// Peer listens on `peer_addr` and forwards through the tunnel to `host_addr` on Host.
    PeerToHost,
}

/// Static TCP port mapping entry configured under `[[zones.<name>.mappings]]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MappingEntry {
    pub host_addr: String,
    pub peer_addr: String,
    #[serde(default)]
    pub direction: MappingDirection,
}

impl MappingEntry {
    /// Normalized local listen address key (lowercased host:port without scheme/path/userinfo)
    /// used for collision detection and active listener reconciliation.
    pub fn listen_key(&self) -> String {
        let listen_addr = match self.direction {
            MappingDirection::HostToPeer => &self.host_addr,
            MappingDirection::PeerToHost => &self.peer_addr,
        };
        util::normalize_addr(listen_addr).to_ascii_lowercase()
    }

    /// If this entry belongs to `role`'s local listener set, return `(listen_key, MappingSpec)`.
    pub fn for_role(&self, role: Role) -> Option<(String, MappingSpec)> {
        let target_addr = match (role, self.direction) {
            (Role::Host, MappingDirection::HostToPeer) => &self.peer_addr,
            (Role::Peer, MappingDirection::PeerToHost) => &self.host_addr,
            _ => return None,
        };
        Some((
            self.listen_key(),
            MappingSpec {
                target_addr: util::normalize_addr(target_addr).to_string(),
                role,
            },
        ))
    }
}

impl fmt::Display for MappingEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.direction {
            MappingDirection::HostToPeer => {
                write!(f, "{} -> {}", self.host_addr, self.peer_addr)
            }
            MappingDirection::PeerToHost => {
                write!(f, "{} -> {} (peer_to_host)", self.peer_addr, self.host_addr)
            }
        }
    }
}

/// Zero-config Peer runtime payload pushed from Host via `MsgType::ConfigSync` (JSON).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PeerRuntimeConfig {
    #[serde(default)]
    pub peer_proxies: Vec<String>,
    #[serde(default)]
    pub reverse_mappings: Vec<MappingEntry>,
}

impl PeerRuntimeConfig {
    /// Serialize this runtime config as JSON bytes for `MsgType::ConfigSync`.
    pub fn encode_json(&self) -> Result<Vec<u8>, String> {
        serde_json::to_vec(self)
            .map_err(|e| format!("failed to serialize PeerRuntimeConfig as JSON: {e}"))
    }

    /// Deserialize and validate a `PeerRuntimeConfig` received over `MsgType::ConfigSync`.
    pub fn decode_json(bytes: &[u8]) -> Result<Self, String> {
        let cfg: Self = serde_json::from_slice(bytes)
            .map_err(|e| format!("failed to deserialize PeerRuntimeConfig JSON: {e}"))?;
        let _ = cfg.parsed_proxies()?;
        for (idx, m) in cfg.reverse_mappings.iter().enumerate() {
            util::validate_host_port(util::normalize_addr(&m.host_addr))
                .map_err(|e| format!("invalid reverse_mappings[{idx}].host_addr: {e}"))?;
            util::validate_host_port(util::normalize_addr(&m.peer_addr))
                .map_err(|e| format!("invalid reverse_mappings[{idx}].peer_addr: {e}"))?;
        }
        Ok(cfg)
    }

    /// Parse all `peer_proxies` gateway URLs.
    pub fn parsed_proxies(&self) -> Result<Vec<ProxyGatewayConfig>, String> {
        parse_proxy_urls("peer_proxies", &self.peer_proxies)
    }
}

/// Disk/SMB transport and heartbeat tuning parameters configured under `[transport]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TransportTuningConfig {
    pub mode: TransportMode,
    pub ctrl_slots: usize,
    pub data_slots: usize,
    pub corrupt_grace_ms: u64,
    pub batch_window_ms: u64,
    pub max_batch_bytes: usize,
    pub max_inflight_batches: usize,
    pub max_inflight_bytes: usize,
    pub poll_interval_ms: u64,
    pub idle_poll_interval_ms: u64,
    pub enable_change_notify: bool,
    pub heartbeat_interval_ms: u64,
    pub heartbeat_timeout_ms: u64,
    pub takeover_quiesce_ms: u64,
}

impl Default for TransportTuningConfig {
    fn default() -> Self {
        let base = DiskTransportConfig::default();
        Self {
            mode: base.mode,
            ctrl_slots: base.ctrl_slots,
            data_slots: base.data_slots,
            corrupt_grace_ms: base.corrupt_grace.as_millis() as u64,
            batch_window_ms: base.batch_window.as_millis() as u64,
            max_batch_bytes: base.max_batch_bytes,
            max_inflight_batches: base.max_inflight_batches,
            max_inflight_bytes: base.max_inflight_bytes,
            poll_interval_ms: base.poll_interval.as_millis() as u64,
            idle_poll_interval_ms: base.idle_poll_interval.as_millis() as u64,
            enable_change_notify: base.enable_change_notify,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL.as_millis() as u64,
            heartbeat_timeout_ms: DEFAULT_HEARTBEAT_TIMEOUT.as_millis() as u64,
            takeover_quiesce_ms: DEFAULT_TAKEOVER_QUIESCE.as_millis() as u64,
        }
    }
}

impl TransportTuningConfig {
    /// Convert into runtime [`DiskTransportConfig`].
    pub fn to_transport_config(&self) -> DiskTransportConfig {
        DiskTransportConfig {
            mode: self.mode,
            ctrl_slots: self.ctrl_slots,
            data_slots: self.data_slots,
            corrupt_grace: Duration::from_millis(self.corrupt_grace_ms),
            batch_window: Duration::from_millis(self.batch_window_ms),
            max_batch_bytes: self.max_batch_bytes,
            max_inflight_batches: self.max_inflight_batches,
            max_inflight_bytes: self.max_inflight_bytes,
            poll_interval: Duration::from_millis(self.poll_interval_ms),
            idle_poll_interval: Duration::from_millis(self.idle_poll_interval_ms),
            enable_change_notify: self.enable_change_notify,
        }
    }

    pub fn corrupt_grace(&self) -> Duration {
        Duration::from_millis(self.corrupt_grace_ms)
    }

    pub fn heartbeat_interval(&self) -> Duration {
        Duration::from_millis(self.heartbeat_interval_ms)
    }

    pub fn heartbeat_timeout(&self) -> Duration {
        Duration::from_millis(self.heartbeat_timeout_ms)
    }

    pub fn takeover_quiesce(&self) -> Duration {
        Duration::from_millis(self.takeover_quiesce_ms)
    }

    /// Return true if startup-only transport layout fields (`mode`, `ctrl_slots`, `data_slots`)
    /// differ and require a Host restart to take effect.
    pub fn layout_fields_differ(&self, other: &Self) -> bool {
        self.mode != other.mode
            || self.ctrl_slots != other.ctrl_slots
            || self.data_slots != other.data_slots
    }

    /// Validate transport and heartbeat invariants.
    pub fn validate(&self) -> Result<(), String> {
        if !(2..=256).contains(&self.ctrl_slots) {
            return Err(format!(
                "transport.ctrl_slots ({}) must be in 2..=256",
                self.ctrl_slots
            ));
        }
        if !(2..=256).contains(&self.data_slots) {
            return Err(format!(
                "transport.data_slots ({}) must be in 2..=256",
                self.data_slots
            ));
        }
        if self.corrupt_grace_ms == 0 {
            return Err("transport.corrupt_grace_ms must be > 0".to_string());
        }
        self.to_transport_config().validate()?;
        if self.heartbeat_interval_ms < 50 {
            return Err(format!(
                "transport.heartbeat_interval_ms ({}) must be >= 50",
                self.heartbeat_interval_ms
            ));
        }
        if self.heartbeat_timeout_ms < self.heartbeat_interval_ms.saturating_mul(2) {
            return Err(format!(
                "transport.heartbeat_timeout_ms ({}) must be >= 2 * heartbeat_interval_ms ({})",
                self.heartbeat_timeout_ms, self.heartbeat_interval_ms
            ));
        }
        if self.takeover_quiesce_ms > 30_000 {
            return Err(format!(
                "transport.takeover_quiesce_ms ({}) exceeds maximum 30000ms",
                self.takeover_quiesce_ms
            ));
        }
        Ok(())
    }
}

/// Validated configuration for a single zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneConfig {
    pub name: String,
    pub host_proxies: Vec<ProxyGatewayConfig>,
    pub peer_proxies: Vec<String>,
    pub mappings: Vec<MappingEntry>,
}

impl ZoneConfig {
    /// Build the [`PeerRuntimeConfig`] pushed to this zone's Peer over `MsgType::ConfigSync`.
    pub fn to_peer_runtime_config(&self) -> PeerRuntimeConfig {
        let reverse_mappings = self
            .mappings
            .iter()
            .filter(|m| m.direction == MappingDirection::PeerToHost)
            .cloned()
            .collect();
        PeerRuntimeConfig {
            peer_proxies: self.peer_proxies.clone(),
            reverse_mappings,
        }
    }
}

/// Validated multi-zone Host configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostConfig {
    pub root_dir: PathBuf,
    pub namespace: String,
    pub transport: TransportTuningConfig,
    pub zones: BTreeMap<String, ZoneConfig>,
}

impl HostConfig {
    /// Return true if startup-only global fields (`root_dir` or `namespace`) changed and require
    /// a Host restart to take effect.
    pub fn static_fields_differ(&self, other: &Self) -> bool {
        self.root_dir != other.root_dir || self.namespace != other.namespace
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawZoneConfig {
    #[serde(default)]
    host_proxies: Vec<String>,
    #[serde(default)]
    peer_proxies: Vec<String>,
    #[serde(default)]
    mappings: Vec<MappingEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHostConfig {
    root_dir: String,
    #[serde(default = "default_namespace")]
    namespace: String,
    #[serde(default)]
    transport: TransportTuningConfig,
    #[serde(default)]
    zones: BTreeMap<String, RawZoneConfig>,
}

fn default_namespace() -> String {
    DEFAULT_NAMESPACE.to_string()
}

fn parse_proxy_urls(label: &str, urls: &[String]) -> Result<Vec<ProxyGatewayConfig>, String> {
    urls.iter()
        .map(|url| {
            ProxyGatewayConfig::parse(url)
                .map_err(|source| format!("invalid {label} entry ({url}): {source}"))
        })
        .collect()
}

impl TryFrom<RawHostConfig> for HostConfig {
    type Error = String;

    fn try_from(raw: RawHostConfig) -> Result<Self, String> {
        let trimmed_root = raw.root_dir.trim();
        if trimmed_root.is_empty() {
            return Err("root_dir must not be empty".to_string());
        }
        let root_dir = PathBuf::from(trimmed_root);
        let namespace = normalize_namespace(&raw.namespace)?;
        raw.transport.validate()?;

        if raw.zones.is_empty() {
            return Err(
                "at least one zone must be defined (e.g. `[zones.default]` or `[zones.work]`)"
                    .to_string(),
            );
        }

        let mut zones = BTreeMap::new();
        // Cross-zone Host listen collision map: normalized listen_key -> first declaring zone name.
        let mut seen_host_listeners: HashMap<String, String> = HashMap::new();

        for (raw_zone_name, raw_zone) in raw.zones {
            let zone_name = normalize_zone_name(&raw_zone_name)?;
            if zones.contains_key(&zone_name) {
                return Err(format!(
                    "duplicate zone name (case-insensitive conflict): '{raw_zone_name}' -> '{zone_name}'"
                ));
            }

            let host_proxies = parse_proxy_urls(
                &format!("zones.{zone_name}.host_proxies"),
                &raw_zone.host_proxies,
            )?;
            let parsed_peer_proxies = parse_proxy_urls(
                &format!("zones.{zone_name}.peer_proxies"),
                &raw_zone.peer_proxies,
            )?;

            for proxy_cfg in &host_proxies {
                let key = proxy_cfg.bind_addr.to_ascii_lowercase();
                if let Some(prev_zone) = seen_host_listeners.insert(key.clone(), zone_name.clone())
                {
                    return Err(format!(
                        "Host listen address conflict ({key}): zone '{prev_zone}' and zone '{zone_name}'"
                    ));
                }
            }

            // Per-zone Peer listen collision set (different zones run on separate Peer hosts and
            // may legitimately bind identical local Peer ports).
            let mut seen_peer_listeners: HashSet<String> = HashSet::new();
            for proxy_cfg in &parsed_peer_proxies {
                let key = proxy_cfg.bind_addr.to_ascii_lowercase();
                if !seen_peer_listeners.insert(key.clone()) {
                    return Err(format!(
                        "zones.{zone_name} duplicate Peer listen address ({key})"
                    ));
                }
            }

            for (index, mapping) in raw_zone.mappings.iter().enumerate() {
                for (field, value) in [
                    ("host_addr", &mapping.host_addr),
                    ("peer_addr", &mapping.peer_addr),
                ] {
                    let normalized = util::normalize_addr(value);
                    util::validate_host_port(normalized).map_err(|source| {
                        format!(
                            "zones.{zone_name}.mappings[{index}].{field} invalid ({value}): {source}"
                        )
                    })?;
                }
                let listen_key = mapping.listen_key();
                match mapping.direction {
                    MappingDirection::HostToPeer => {
                        if let Some(prev_zone) =
                            seen_host_listeners.insert(listen_key.clone(), zone_name.clone())
                        {
                            return Err(format!(
                                "Host listen address conflict ({listen_key}): zone '{prev_zone}' and zone '{zone_name}'"
                            ));
                        }
                    }
                    MappingDirection::PeerToHost => {
                        if !seen_peer_listeners.insert(listen_key.clone()) {
                            return Err(format!(
                                "zones.{zone_name} duplicate Peer listen address ({listen_key})"
                            ));
                        }
                    }
                }
            }

            if raw_zone.mappings.is_empty()
                && host_proxies.is_empty()
                && raw_zone.peer_proxies.is_empty()
            {
                return Err(format!(
                    "zones.{zone_name} defines no mappings, host_proxies, or peer_proxies"
                ));
            }

            zones.insert(
                zone_name.clone(),
                ZoneConfig {
                    name: zone_name,
                    host_proxies,
                    peer_proxies: raw_zone.peer_proxies,
                    mappings: raw_zone.mappings,
                },
            );
        }

        Ok(HostConfig {
            root_dir,
            namespace,
            transport: raw.transport,
            zones,
        })
    }
}

/// Parse and validate a Host TOML configuration string.
pub fn parse_host_config(content: &str) -> Result<HostConfig, String> {
    let raw: RawHostConfig = toml::from_str(content).map_err(|e| e.to_string())?;
    HostConfig::try_from(raw)
}

/// Read and parse a Host TOML configuration file, returning `(raw_content, parsed_config)`.
pub fn load_host_config_from(path: &Path) -> Result<(String, HostConfig), String> {
    let content = std::fs::read_to_string(path)
        .map_err(|source| format!("failed to read config file {}: {source}", path.display()))?;
    let config = parse_host_config(&content)
        .map_err(|message| format!("failed to parse config file {}: {message}", path.display()))?;
    Ok((content, config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_multi_zone_host_config_and_peer_runtime_json() {
        let toml = r#"
root_dir = "\\\\bgnas.csc.com.cn\\share\\disk_proxy"
namespace = "Team_A"

[transport]
batch_window_ms = 12
max_batch_bytes = 262144
max_inflight_batches = 8
max_inflight_bytes = 4194304
poll_interval_ms = 20
idle_poll_interval_ms = 80
enable_change_notify = true
heartbeat_interval_ms = 1000
heartbeat_timeout_ms = 6000
takeover_quiesce_ms = 200

[zones.work]
host_proxies = ["mixed://127.0.0.1:10801", "http://127.0.0.1:10811"]
[[zones.work.mappings]]
host_addr = "127.0.0.1:4001"
peer_addr = "127.0.0.1:4000"

[zones.dev]
host_proxies = ["socks5://127.0.0.1:10802"]
peer_proxies = ["mixed://127.0.0.1:10891"]
[[zones.dev.mappings]]
host_addr = "127.0.0.1:4002"
peer_addr = "127.0.0.1:4000"
[[zones.dev.mappings]]
host_addr = "127.0.0.1:9000"
peer_addr = "127.0.0.1:9001"
direction = "peer_to_host"
"#;

        let cfg = parse_host_config(toml).expect("valid multi-zone config");
        assert_eq!(
            cfg.root_dir,
            PathBuf::from("\\\\bgnas.csc.com.cn\\share\\disk_proxy")
        );
        assert_eq!(cfg.namespace, "team_a");
        assert_eq!(cfg.transport.mode, TransportMode::Slot);
        assert_eq!(cfg.transport.ctrl_slots, 8);
        assert_eq!(cfg.transport.data_slots, 16);
        assert_eq!(cfg.transport.corrupt_grace_ms, 3000);
        assert_eq!(cfg.transport.batch_window_ms, 12);
        assert_eq!(cfg.transport.takeover_quiesce(), Duration::from_millis(200));
        assert_eq!(cfg.zones.len(), 2);

        let work = &cfg.zones["work"];
        assert_eq!(work.host_proxies.len(), 2);
        assert!(work.peer_proxies.is_empty());

        let dev = &cfg.zones["dev"];
        let runtime = dev.to_peer_runtime_config();
        assert_eq!(runtime.peer_proxies, vec!["mixed://127.0.0.1:10891"]);
        assert_eq!(runtime.reverse_mappings.len(), 1);
        assert_eq!(runtime.reverse_mappings[0].peer_addr, "127.0.0.1:9001");

        let encoded = runtime.encode_json().unwrap();
        let decoded = PeerRuntimeConfig::decode_json(&encoded).unwrap();
        assert_eq!(decoded, runtime);
        assert_eq!(decoded.parsed_proxies().unwrap().len(), 1);
    }

    #[test]
    fn test_mapping_entry_listen_key_for_role_and_display() {
        let fwd = MappingEntry {
            host_addr: "LOCALHOST:4001".to_string(),
            peer_addr: "127.0.0.1:4000".to_string(),
            direction: MappingDirection::HostToPeer,
        };
        assert_eq!(fwd.listen_key(), "localhost:4001");
        assert_eq!(fwd.to_string(), "LOCALHOST:4001 -> 127.0.0.1:4000");
        assert!(fwd.for_role(Role::Host).is_some());
        assert!(fwd.for_role(Role::Peer).is_none());

        let rev = MappingEntry {
            host_addr: "127.0.0.1:9000".to_string(),
            peer_addr: "127.0.0.1:9001".to_string(),
            direction: MappingDirection::PeerToHost,
        };
        assert_eq!(rev.listen_key(), "127.0.0.1:9001");
        assert_eq!(
            rev.to_string(),
            "127.0.0.1:9001 -> 127.0.0.1:9000 (peer_to_host)"
        );
        assert!(rev.for_role(Role::Host).is_none());
        let (key, spec) = rev.for_role(Role::Peer).unwrap();
        assert_eq!(key, "127.0.0.1:9001");
        assert_eq!(spec.target_addr, "127.0.0.1:9000");
        assert_eq!(spec.role, Role::Peer);
    }

    #[test]
    fn test_rejects_cross_zone_host_conflict_and_allows_cross_zone_peer_port_reuse() {
        let host_conflict = r#"
root_dir = "/tmp/disk_proxy"
[zones.work]
host_proxies = ["mixed://127.0.0.1:10801"]
[zones.dev]
[[zones.dev.mappings]]
host_addr = "127.0.0.1:10801"
peer_addr = "127.0.0.1:4000"
"#;
        let err = parse_host_config(host_conflict).unwrap_err();
        assert!(
            err.contains("127.0.0.1:10801") && err.contains("work") && err.contains("dev"),
            "{err}"
        );

        let same_peer_port_diff_zones = r#"
root_dir = "/tmp/disk_proxy"
[zones.work]
peer_proxies = ["mixed://127.0.0.1:10890"]
[[zones.work.mappings]]
host_addr = "127.0.0.1:9001"
peer_addr = "127.0.0.1:9000"
direction = "peer_to_host"

[zones.dev]
peer_proxies = ["http://127.0.0.1:10890"]
[[zones.dev.mappings]]
host_addr = "127.0.0.1:9002"
peer_addr = "127.0.0.1:9000"
direction = "peer_to_host"
"#;
        assert!(parse_host_config(same_peer_port_diff_zones).is_ok());

        let same_zone_peer_conflict = r#"
root_dir = "/tmp/disk_proxy"
[zones.work]
peer_proxies = ["mixed://127.0.0.1:10890"]
[[zones.work.mappings]]
host_addr = "127.0.0.1:9001"
peer_addr = "127.0.0.1:10890"
direction = "peer_to_host"
"#;
        assert!(parse_host_config(same_zone_peer_conflict).is_err());
    }

    #[test]
    fn test_rejects_invalid_root_transport_zones_and_legacy_shm_fields() {
        // Missing or empty root_dir.
        assert!(parse_host_config("[zones.default]\nhost_proxies = [\"mixed://127.0.0.1:1080\"]").is_err());
        assert!(
            parse_host_config("root_dir = \"   \"\n[zones.default]\nhost_proxies = [\"mixed://127.0.0.1:1080\"]")
                .unwrap_err()
                .contains("root_dir")
        );

        // Empty zones.
        assert!(
            parse_host_config("root_dir = \"/tmp/dp\"")
                .unwrap_err()
                .contains("zone")
        );

        // Case-insensitive duplicate zone names.
        let dup_zone = r#"
root_dir = "/tmp/dp"
[zones.Work]
host_proxies = ["socks5://127.0.0.1:10801"]
[zones.work]
host_proxies = ["socks5://127.0.0.1:10802"]
"#;
        assert!(parse_host_config(dup_zone).unwrap_err().contains("duplicate zone"));

        // Rejects legacy clipboard/SHM/sandbox fields.
        let with_clipboard = r#"
root_dir = "/tmp/dp"
[clipboard]
enable = true
[zones.default]
host_proxies = ["mixed://127.0.0.1:10801"]
"#;
        assert!(parse_host_config(with_clipboard).is_err());

        // Rejects invalid transport tuning.
        let bad_transport = r#"
root_dir = "/tmp/dp"
[transport]
heartbeat_interval_ms = 3000
heartbeat_timeout_ms = 4000
[zones.default]
host_proxies = ["mixed://127.0.0.1:10801"]
"#;
        assert!(
            parse_host_config(bad_transport)
                .unwrap_err()
                .contains("heartbeat_timeout_ms")
        );

        // Empty zone with no proxies or mappings.
        let empty_zone = r#"
root_dir = "/tmp/dp"
[zones.idle]
"#;
        assert!(parse_host_config(empty_zone).unwrap_err().contains("zones.idle"));
    }

    #[test]
    fn test_static_fields_differ() {
        let base = parse_host_config(
            r#"
root_dir = "/mnt/nas/dp"
namespace = "default"
[zones.work]
host_proxies = ["mixed://127.0.0.1:10801"]
"#,
        )
        .unwrap();
        let reloaded = parse_host_config(
            r#"
root_dir = "/mnt/nas/dp"
namespace = "default"
[zones.work]
host_proxies = ["http://127.0.0.1:10802"]
"#,
        )
        .unwrap();
        assert!(!base.static_fields_differ(&reloaded));

        let changed_root = parse_host_config(
            r#"
root_dir = "/mnt/nas/other"
namespace = "default"
[zones.work]
host_proxies = ["mixed://127.0.0.1:10801"]
"#,
        )
        .unwrap();
        assert!(base.static_fields_differ(&changed_root));

        let changed_ns = parse_host_config(
            r#"
root_dir = "/mnt/nas/dp"
namespace = "prod"
[zones.work]
host_proxies = ["mixed://127.0.0.1:10801"]
"#,
        )
        .unwrap();
        assert!(base.static_fields_differ(&changed_ns));
    }

    #[test]
    fn test_transport_mode_defaults_slot_spool_parsing_and_validation() {
        let def = TransportTuningConfig::default();
        assert_eq!(def.mode, TransportMode::Slot);
        assert_eq!(def.ctrl_slots, 8);
        assert_eq!(def.data_slots, 16);
        assert_eq!(def.corrupt_grace_ms, 3000);
        assert_eq!(def.batch_window_ms, 5);
        assert_eq!(def.max_batch_bytes, 524_288);
        assert_eq!(def.max_inflight_batches, 16);
        assert_eq!(def.max_inflight_bytes, 16_777_216);
        assert_eq!(def.poll_interval_ms, 10);
        assert_eq!(def.idle_poll_interval_ms, 40);
        assert!(def.enable_change_notify);
        assert_eq!(def.heartbeat_interval_ms, 1000);
        assert_eq!(def.heartbeat_timeout_ms, 6000);
        assert_eq!(def.takeover_quiesce_ms, 150);
        assert!(def.validate().is_ok());

        let slot_cfg = parse_host_config(
            r#"
root_dir = "/tmp/dp"
[transport]
mode = "slot"
ctrl_slots = 4
data_slots = 32
corrupt_grace_ms = 2500
[zones.default]
host_proxies = ["mixed://127.0.0.1:10801"]
"#,
        )
        .expect("valid slot mode config");
        assert_eq!(slot_cfg.transport.mode, TransportMode::Slot);
        assert_eq!(slot_cfg.transport.ctrl_slots, 4);
        assert_eq!(slot_cfg.transport.data_slots, 32);
        assert_eq!(
            slot_cfg.transport.corrupt_grace(),
            Duration::from_millis(2500)
        );
        let rt_slot = slot_cfg.transport.to_transport_config();
        assert_eq!(rt_slot.mode, TransportMode::Slot);
        assert_eq!(rt_slot.ctrl_slots, 4);
        assert_eq!(rt_slot.data_slots, 32);
        assert_eq!(rt_slot.corrupt_grace, Duration::from_millis(2500));

        let spool_cfg = parse_host_config(
            r#"
root_dir = "/tmp/dp"
[transport]
mode = "spool"
[zones.default]
host_proxies = ["mixed://127.0.0.1:10801"]
"#,
        )
        .expect("valid spool mode config");
        assert_eq!(spool_cfg.transport.mode, TransportMode::Spool);
        assert_eq!(
            spool_cfg.transport.to_transport_config().mode,
            TransportMode::Spool
        );

        assert!(slot_cfg.transport.layout_fields_differ(&spool_cfg.transport));
        let mut tweaked_tuning = slot_cfg.transport.clone();
        tweaked_tuning.batch_window_ms = 20;
        assert!(!slot_cfg.transport.layout_fields_differ(&tweaked_tuning));
        tweaked_tuning.data_slots = 12;
        assert!(slot_cfg.transport.layout_fields_differ(&tweaked_tuning));

        // Reject invalid mode, slot counts, and zero corrupt_grace_ms.
        assert!(
            parse_host_config(
                "root_dir = \"/tmp/dp\"\n[transport]\nmode = \"shm\"\n[zones.default]\nhost_proxies = [\"mixed://127.0.0.1:10801\"]"
            )
            .is_err()
        );
        assert!(
            parse_host_config(
                "root_dir = \"/tmp/dp\"\n[transport]\nctrl_slots = 1\n[zones.default]\nhost_proxies = [\"mixed://127.0.0.1:10801\"]"
            )
            .unwrap_err()
            .contains("ctrl_slots")
        );
        assert!(
            parse_host_config(
                "root_dir = \"/tmp/dp\"\n[transport]\ndata_slots = 257\n[zones.default]\nhost_proxies = [\"mixed://127.0.0.1:10801\"]"
            )
            .unwrap_err()
            .contains("data_slots")
        );
        assert!(
            parse_host_config(
                "root_dir = \"/tmp/dp\"\n[transport]\ncorrupt_grace_ms = 0\n[zones.default]\nhost_proxies = [\"mixed://127.0.0.1:10801\"]"
            )
            .unwrap_err()
            .contains("corrupt_grace")
        );
    }

    #[test]
    fn test_example_toml_file_is_valid() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("disk_proxy.toml.example");
        let (_, cfg) =
            load_host_config_from(&path).expect("disk_proxy.toml.example must be valid");
        assert!(!cfg.zones.is_empty());
        assert_eq!(cfg.transport.mode, TransportMode::Slot);
        assert_eq!(cfg.transport.ctrl_slots, 8);
        assert_eq!(cfg.transport.data_slots, 16);
        assert_eq!(cfg.transport.corrupt_grace_ms, 3000);
        assert_eq!(cfg.transport.batch_window_ms, 5);
        assert_eq!(cfg.transport.poll_interval_ms, 10);
        assert_eq!(cfg.transport.idle_poll_interval_ms, 40);
    }
}
