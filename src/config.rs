use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::disk_session::{DEFAULT_HEARTBEAT_TIMEOUT, DEFAULT_TAKEOVER_QUIESCE};
use crate::disk_transport::DiskTransportConfig;
use crate::protocol::Role;
use crate::proxy::{MappingSpec, ProxyGatewayConfig};
use crate::util;

const MIN_HEARTBEAT_TIMEOUT_MS: u64 = 600;
const MIN_DERIVED_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(200);
const MAX_DERIVED_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(1_000);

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

/// Static TCP port mapping entry configured under `[[mappings]]`.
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

/// SMB-tuned transport and heartbeat knobs configured under `[transport]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct TransportTuningConfig {
    pub batch_window_ms: u64,
    pub max_batch_bytes: usize,
    pub poll_interval_ms: u64,
    pub heartbeat_timeout_ms: u64,
}

impl Default for TransportTuningConfig {
    fn default() -> Self {
        let base = DiskTransportConfig::default();
        Self {
            batch_window_ms: base.batch_window.as_millis() as u64,
            max_batch_bytes: base.max_batch_bytes,
            poll_interval_ms: base.poll_interval.as_millis() as u64,
            heartbeat_timeout_ms: DEFAULT_HEARTBEAT_TIMEOUT.as_millis() as u64,
        }
    }
}

impl TransportTuningConfig {
    /// Convert into runtime [`DiskTransportConfig`].
    pub fn to_transport_config(&self) -> DiskTransportConfig {
        let mut cfg = DiskTransportConfig::default();
        cfg.batch_window = Duration::from_millis(self.batch_window_ms);
        cfg.max_batch_bytes = self.max_batch_bytes;
        cfg.poll_interval = Duration::from_millis(self.poll_interval_ms);
        cfg
    }

    /// Configured heartbeat timeout duration.
    pub fn heartbeat_timeout(&self) -> Duration {
        Duration::from_millis(self.heartbeat_timeout_ms)
    }

    /// Derived heartbeat publish interval (`(timeout / 4).clamp(200ms, 1000ms)`).
    pub fn heartbeat_interval(&self) -> Duration {
        (self.heartbeat_timeout() / 4).clamp(
            MIN_DERIVED_HEARTBEAT_INTERVAL,
            MAX_DERIVED_HEARTBEAT_INTERVAL,
        )
    }

    /// Fixed Host takeover quiesce duration.
    pub fn takeover_quiesce(&self) -> Duration {
        DEFAULT_TAKEOVER_QUIESCE
    }

    /// Validate all 4 transport and heartbeat knobs.
    pub fn validate(&self) -> Result<(), String> {
        self.to_transport_config().validate()?;
        if self.heartbeat_timeout_ms < MIN_HEARTBEAT_TIMEOUT_MS {
            return Err(format!(
                "transport.heartbeat_timeout_ms ({}) must be >= {MIN_HEARTBEAT_TIMEOUT_MS}",
                self.heartbeat_timeout_ms
            ));
        }
        Ok(())
    }
}

/// Validated flat Host configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostConfig {
    pub root_dir: PathBuf,
    pub host_proxies: Vec<ProxyGatewayConfig>,
    pub peer_proxies: Vec<String>,
    pub mappings: Vec<MappingEntry>,
    pub transport: TransportTuningConfig,
}

impl HostConfig {
    /// Build the [`PeerRuntimeConfig`] pushed to Peer over `MsgType::ConfigSync`.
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

    /// Return true if startup-only static fields (`root_dir`) changed and require a Host restart.
    pub fn static_fields_differ(&self, other: &Self) -> bool {
        self.root_dir != other.root_dir
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHostConfig {
    root_dir: String,
    #[serde(default)]
    host_proxies: Vec<String>,
    #[serde(default)]
    peer_proxies: Vec<String>,
    #[serde(default)]
    mappings: Vec<MappingEntry>,
    #[serde(default)]
    transport: TransportTuningConfig,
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
        raw.transport.validate()?;

        let host_proxies = parse_proxy_urls("host_proxies", &raw.host_proxies)?;
        let parsed_peer_proxies = parse_proxy_urls("peer_proxies", &raw.peer_proxies)?;

        let mut seen_host_listeners: HashSet<String> = HashSet::new();
        for proxy_cfg in &host_proxies {
            let key = proxy_cfg.bind_addr.to_ascii_lowercase();
            if !seen_host_listeners.insert(key.clone()) {
                return Err(format!("duplicate Host listen address ({key})"));
            }
        }

        let mut seen_peer_listeners: HashSet<String> = HashSet::new();
        for proxy_cfg in &parsed_peer_proxies {
            let key = proxy_cfg.bind_addr.to_ascii_lowercase();
            if !seen_peer_listeners.insert(key.clone()) {
                return Err(format!("duplicate Peer listen address ({key})"));
            }
        }

        for (index, mapping) in raw.mappings.iter().enumerate() {
            for (field, value) in [
                ("host_addr", &mapping.host_addr),
                ("peer_addr", &mapping.peer_addr),
            ] {
                let normalized = util::normalize_addr(value);
                util::validate_host_port(normalized).map_err(|source| {
                    format!("mappings[{index}].{field} invalid ({value}): {source}")
                })?;
            }
            let listen_key = mapping.listen_key();
            match mapping.direction {
                MappingDirection::HostToPeer => {
                    if !seen_host_listeners.insert(listen_key.clone()) {
                        return Err(format!("duplicate Host listen address ({listen_key})"));
                    }
                }
                MappingDirection::PeerToHost => {
                    if !seen_peer_listeners.insert(listen_key.clone()) {
                        return Err(format!("duplicate Peer listen address ({listen_key})"));
                    }
                }
            }
        }

        if raw.mappings.is_empty() && host_proxies.is_empty() && raw.peer_proxies.is_empty() {
            return Err(
                "config must define at least one host_proxies, peer_proxies, or mappings entry"
                    .to_string(),
            );
        }

        Ok(HostConfig {
            root_dir,
            host_proxies,
            peer_proxies: raw.peer_proxies,
            mappings: raw.mappings,
            transport: raw.transport,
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
    fn test_parse_flat_host_config_and_peer_runtime_json() {
        let toml = r#"
root_dir = "\\\\bgnas.csc.com.cn\\share\\disk_proxy"
host_proxies = ["mixed://127.0.0.1:10801", "http://127.0.0.1:10811"]
peer_proxies = ["mixed://127.0.0.1:10891"]

[transport]
batch_window_ms = 12
max_batch_bytes = 262144
poll_interval_ms = 20
heartbeat_timeout_ms = 8000

[[mappings]]
host_addr = "127.0.0.1:4001"
peer_addr = "127.0.0.1:4000"

[[mappings]]
host_addr = "127.0.0.1:9000"
peer_addr = "127.0.0.1:9001"
direction = "peer_to_host"
"#;

        let cfg = parse_host_config(toml).expect("valid flat host config");
        assert_eq!(
            cfg.root_dir,
            PathBuf::from("\\\\bgnas.csc.com.cn\\share\\disk_proxy")
        );
        assert_eq!(cfg.transport.batch_window_ms, 12);
        assert_eq!(cfg.transport.max_batch_bytes, 262_144);
        assert_eq!(cfg.transport.poll_interval_ms, 20);
        assert_eq!(cfg.transport.heartbeat_timeout_ms, 8000);
        assert_eq!(cfg.transport.heartbeat_interval(), Duration::from_secs(1));
        assert_eq!(cfg.transport.takeover_quiesce(), DEFAULT_TAKEOVER_QUIESCE);
        assert_eq!(cfg.host_proxies.len(), 2);
        assert_eq!(cfg.peer_proxies, vec!["mixed://127.0.0.1:10891"]);
        assert_eq!(cfg.mappings.len(), 2);

        let runtime = cfg.to_peer_runtime_config();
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
    fn test_rejects_duplicate_host_or_peer_listeners_and_allows_cross_side_port_reuse() {
        let host_conflict = r#"
root_dir = "/tmp/disk_proxy"
host_proxies = ["mixed://127.0.0.1:10801"]
[[mappings]]
host_addr = "127.0.0.1:10801"
peer_addr = "127.0.0.1:4000"
"#;
        let err = parse_host_config(host_conflict).unwrap_err();
        assert!(err.contains("127.0.0.1:10801"), "{err}");

        let peer_conflict = r#"
root_dir = "/tmp/disk_proxy"
peer_proxies = ["mixed://127.0.0.1:10890"]
[[mappings]]
host_addr = "127.0.0.1:9001"
peer_addr = "127.0.0.1:10890"
direction = "peer_to_host"
"#;
        let err = parse_host_config(peer_conflict).unwrap_err();
        assert!(err.contains("127.0.0.1:10890"), "{err}");

        // Host and Peer run on separate machines and may reuse identical local listen ports.
        let cross_side_same_port = r#"
root_dir = "/tmp/disk_proxy"
host_proxies = ["mixed://127.0.0.1:10801"]
peer_proxies = ["mixed://127.0.0.1:10801"]
[[mappings]]
host_addr = "127.0.0.1:9000"
peer_addr = "127.0.0.1:4000"
[[mappings]]
host_addr = "127.0.0.1:4001"
peer_addr = "127.0.0.1:9000"
direction = "peer_to_host"
"#;
        assert!(parse_host_config(cross_side_same_port).is_ok());
    }

    #[test]
    fn test_rejects_invalid_root_empty_config_and_unknown_fields() {
        assert!(parse_host_config("host_proxies = [\"mixed://127.0.0.1:1080\"]").is_err());
        assert!(
            parse_host_config("root_dir = \"   \"\nhost_proxies = [\"mixed://127.0.0.1:1080\"]")
                .unwrap_err()
                .contains("root_dir")
        );
        assert!(
            parse_host_config("root_dir = \"/tmp/dp\"")
                .unwrap_err()
                .contains("at least one")
        );
        assert!(
            parse_host_config(
                "root_dir = \"/tmp/dp\"\nunknown_key = true\nhost_proxies = [\"mixed://127.0.0.1:1080\"]"
            )
            .is_err()
        );
        assert!(
            parse_host_config(
                "root_dir = \"/tmp/dp\"\n[transport]\nunknown_option = 1\nhost_proxies = [\"mixed://127.0.0.1:1080\"]"
            )
            .is_err()
        );
        assert!(
            parse_host_config(
                "root_dir = \"/tmp/dp\"\nhost_proxies = [\"mixed://127.0.0.1:1080\"]\n[transport]\nheartbeat_timeout_ms = 400"
            )
            .unwrap_err()
            .contains("heartbeat_timeout_ms")
        );
    }

    #[test]
    fn test_static_fields_differ() {
        let base = parse_host_config(
            r#"
root_dir = "/mnt/nas/dp"
host_proxies = ["mixed://127.0.0.1:10801"]
"#,
        )
        .unwrap();
        let reloaded = parse_host_config(
            r#"
root_dir = "/mnt/nas/dp"
host_proxies = ["http://127.0.0.1:10802"]
"#,
        )
        .unwrap();
        assert!(!base.static_fields_differ(&reloaded));

        let changed_root = parse_host_config(
            r#"
root_dir = "/mnt/nas/other"
host_proxies = ["mixed://127.0.0.1:10801"]
"#,
        )
        .unwrap();
        assert!(base.static_fields_differ(&changed_root));
    }

    #[test]
    fn test_transport_defaults_and_derived_intervals() {
        let def = TransportTuningConfig::default();
        assert_eq!(def.batch_window_ms, 5);
        assert_eq!(def.max_batch_bytes, 524_288);
        assert_eq!(def.poll_interval_ms, 10);
        assert_eq!(def.heartbeat_timeout_ms, 6000);
        assert_eq!(def.heartbeat_interval(), Duration::from_millis(1000));
        assert_eq!(def.takeover_quiesce(), Duration::from_millis(150));
        assert!(def.validate().is_ok());

        let rt = def.to_transport_config();
        assert_eq!(rt.batch_window, Duration::from_millis(5));
        assert_eq!(rt.max_batch_bytes, 524_288);
        assert_eq!(rt.poll_interval, Duration::from_millis(10));
        assert_eq!(rt.idle_poll_interval(), Duration::from_millis(40));

        let fast_hb = TransportTuningConfig {
            heartbeat_timeout_ms: 600,
            ..TransportTuningConfig::default()
        };
        assert!(fast_hb.validate().is_ok());
        assert_eq!(fast_hb.heartbeat_interval(), Duration::from_millis(200));

        let mid_hb = TransportTuningConfig {
            heartbeat_timeout_ms: 2000,
            ..TransportTuningConfig::default()
        };
        assert_eq!(mid_hb.heartbeat_interval(), Duration::from_millis(500));
    }

    #[test]
    fn test_example_toml_file_is_valid() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("disk_proxy.toml.example");
        let (_, cfg) = load_host_config_from(&path).expect("disk_proxy.toml.example must be valid");
        assert!(!cfg.host_proxies.is_empty());
        assert!(!cfg.mappings.is_empty());
        assert_eq!(cfg.transport.batch_window_ms, 5);
        assert_eq!(cfg.transport.max_batch_bytes, 524_288);
        assert_eq!(cfg.transport.poll_interval_ms, 10);
        assert_eq!(cfg.transport.heartbeat_timeout_ms, 6000);
    }
}
