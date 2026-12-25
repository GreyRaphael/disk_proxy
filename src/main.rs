mod host_runtime;
mod peer_runtime;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use disk_proxy_lib::config::load_host_config_from;
use disk_proxy_lib::disk_io;
use disk_proxy_lib::disk_session::{DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_HEARTBEAT_TIMEOUT};
use disk_proxy_lib::disk_transport::{DirChangeNotifier, DiskTransportConfig};
use disk_proxy_lib::logger;
use disk_proxy_lib::protocol::{
    DEFAULT_NAMESPACE, DEFAULT_ZONE_NAME, normalize_namespace, normalize_zone_name,
};
use log::error;

#[derive(Parser, Debug)]
#[command(
    name = "disk_proxy",
    version,
    about = "TCP-over-Disk / Windows SMB Dual-Node NAS Multi-Zone Proxy"
)]
struct Cli {
    /// Console log level (trace, debug, info, warn, error, off)
    #[arg(long = "log-level", default_value = "info", global = true)]
    log_level: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug, PartialEq)]
enum Command {
    /// Start unified multi-zone Host proxy daemon
    Host {
        /// Path to configuration file [default: disk_proxy.toml next to exe]
        #[arg(short = 'c', long = "config", value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Start zero-config Peer proxy daemon for a zone
    Peer {
        /// Zone name to connect to
        #[arg(value_name = "ZONE", default_value = DEFAULT_ZONE_NAME)]
        zone: String,

        /// Shared disk / SMB UNC root directory
        #[arg(long = "root", value_name = "DIR")]
        root: PathBuf,

        /// Global namespace
        #[arg(long = "namespace", default_value = DEFAULT_NAMESPACE)]
        namespace: String,

        /// Override active directory polling interval in milliseconds
        #[arg(long = "poll-ms", value_name = "N")]
        poll_ms: Option<u64>,

        /// Override outbound DATA coalescing batch window in milliseconds
        #[arg(long = "batch-window-ms", value_name = "N")]
        batch_window_ms: Option<u64>,

        /// Override Host heartbeat timeout in milliseconds
        #[arg(long = "heartbeat-timeout-ms", value_name = "N")]
        heartbeat_timeout_ms: Option<u64>,

        /// Disable OS directory change notifications and use polling only
        #[arg(long = "no-change-notify", default_value_t = false)]
        no_change_notify: bool,
    },
    /// Benchmark SMB / disk share latency and print recommended tuning parameters
    Probe {
        /// Shared disk / SMB UNC root directory to benchmark
        #[arg(long = "root", value_name = "DIR")]
        root: PathBuf,

        /// Number of benchmark iterations
        #[arg(long = "iterations", value_name = "N", default_value_t = 20)]
        iterations: usize,

        /// Payload size in bytes per atomic write/read cycle
        #[arg(long = "payload-bytes", value_name = "N", default_value_t = 65536)]
        payload_bytes: usize,
    },
}

/// Log a fatal error, flush log buffers, and terminate with exit code 1.
pub(crate) fn exit_with_error(msg: &str) -> ! {
    error!("{msg}");
    log::logger().flush();
    std::process::exit(1);
}

/// Resolve the Host configuration path (defaults to `disk_proxy.toml` next to the executable).
fn resolve_host_config_path(custom_path: Option<&Path>) -> Result<PathBuf, String> {
    match custom_path {
        Some(p) => Ok(p.to_path_buf()),
        None => {
            let exe = std::env::current_exe()
                .map_err(|e| format!("failed to locate executable path: {e}"))?;
            let dir = exe
                .parent()
                .ok_or_else(|| format!("executable path has no parent dir: {}", exe.display()))?;
            Ok(dir.join("disk_proxy.toml"))
        }
    }
}

/// Build validated Peer transport and heartbeat durations from CLI overrides.
fn build_peer_settings(
    poll_ms: Option<u64>,
    batch_window_ms: Option<u64>,
    heartbeat_timeout_ms: Option<u64>,
    no_change_notify: bool,
) -> Result<(DiskTransportConfig, Duration, Duration), String> {
    let mut cfg = DiskTransportConfig::default();
    if let Some(ms) = poll_ms {
        cfg.poll_interval = Duration::from_millis(ms);
        if cfg.idle_poll_interval < cfg.poll_interval {
            cfg.idle_poll_interval = cfg.poll_interval;
        }
    }
    if let Some(ms) = batch_window_ms {
        cfg.batch_window = Duration::from_millis(ms);
    }
    if no_change_notify {
        cfg.enable_change_notify = false;
    }
    cfg.validate()?;

    let heartbeat_timeout = match heartbeat_timeout_ms {
        Some(ms) => {
            if ms < 200 {
                return Err(format!("--heartbeat-timeout-ms ({ms}) must be >= 200"));
            }
            Duration::from_millis(ms)
        }
        None => DEFAULT_HEARTBEAT_TIMEOUT,
    };
    let heartbeat_interval =
        host_runtime::effective_heartbeat_interval(DEFAULT_HEARTBEAT_INTERVAL, heartbeat_timeout);

    Ok((cfg, heartbeat_interval, heartbeat_timeout))
}

#[derive(Debug, Clone, Copy)]
struct LatencyStats {
    min: Duration,
    avg: Duration,
    p95: Duration,
    max: Duration,
}

fn compute_latency_stats(samples: &[Duration]) -> LatencyStats {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let total: Duration = sorted.iter().copied().sum();
    let avg = total / (n as u32);
    let p95_idx = ((n * 95).div_ceil(100)).saturating_sub(1).min(n - 1);
    LatencyStats {
        min: sorted[0],
        avg,
        p95: sorted[p95_idx],
        max: sorted[n - 1],
    }
}

fn format_ms(d: Duration) -> String {
    format!("{:.2} ms", d.as_secs_f64() * 1000.0)
}

struct ProbeDirGuard {
    path: PathBuf,
}

impl Drop for ProbeDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
struct ProbeReport {
    write_atomic: LatencyStats,
    read_dir: LatencyStats,
    read_file: LatencyStats,
    remove_file: LatencyStats,
    change_notify_active: bool,
    recommended_batch_window_ms: u64,
    recommended_poll_interval_ms: u64,
    recommended_idle_poll_interval_ms: u64,
}

fn execute_probe(root: &Path, iterations: usize, payload_bytes: usize) -> Result<ProbeReport, String> {
    if iterations == 0 {
        return Err("--iterations must be >= 1".to_string());
    }
    if root.as_os_str().is_empty() {
        return Err("--root must not be empty".to_string());
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let probe_dir = root.join(format!(".disk_proxy_probe_{}_{nonce}", std::process::id()));
    fs::create_dir_all(&probe_dir).map_err(|e| {
        format!(
            "failed to create probe directory '{}': {e}",
            probe_dir.display()
        )
    })?;
    let guard = ProbeDirGuard {
        path: probe_dir.clone(),
    };

    let (notifier, _notify) = DirChangeNotifier::start(&probe_dir, true);
    let change_notify_active = notifier.is_active();

    let payload: Vec<u8> = (0..payload_bytes).map(|i| (i % 251) as u8).collect();
    let mut write_samples = Vec::with_capacity(iterations);
    let mut readdir_samples = Vec::with_capacity(iterations);
    let mut read_samples = Vec::with_capacity(iterations);
    let mut remove_samples = Vec::with_capacity(iterations);

    for i in 0..iterations {
        let file_name = format!("probe_{i:06}.bin");
        let file_path = probe_dir.join(&file_name);

        let t0 = Instant::now();
        disk_io::write_atomic(&file_path, &payload)
            .map_err(|e| format!("iteration {i}: write_atomic failed: {e}"))?;
        write_samples.push(t0.elapsed());

        let t1 = Instant::now();
        let mut found = false;
        let entries = fs::read_dir(&probe_dir)
            .map_err(|e| format!("iteration {i}: read_dir failed: {e}"))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("iteration {i}: read_dir entry error: {e}"))?;
            if entry.file_name().to_str() == Some(file_name.as_str()) {
                found = true;
            }
        }
        readdir_samples.push(t1.elapsed());
        if !found {
            return Err(format!(
                "iteration {i}: probe file '{file_name}' missing from read_dir listing"
            ));
        }

        let t2 = Instant::now();
        let got = disk_io::read_file_retry(&file_path)
            .map_err(|e| format!("iteration {i}: read_file_retry failed: {e}"))?;
        read_samples.push(t2.elapsed());
        if got != payload {
            return Err(format!(
                "iteration {i}: read payload mismatch ({}B vs {}B)",
                got.len(),
                payload.len()
            ));
        }

        let t3 = Instant::now();
        disk_io::remove_file_ignore_not_found(&file_path)
            .map_err(|e| format!("iteration {i}: remove_file failed: {e}"))?;
        remove_samples.push(t3.elapsed());
    }

    // Release notifier handle before removing probe_dir (important on Windows).
    {
        let _drop_notifier = notifier;
    }

    fs::remove_dir_all(&guard.path).map_err(|e| {
        format!(
            "failed to clean up probe directory '{}': {e}",
            guard.path.display()
        )
    })?;

    let write_atomic = compute_latency_stats(&write_samples);
    let read_dir = compute_latency_stats(&readdir_samples);
    let read_file = compute_latency_stats(&read_samples);
    let remove_file = compute_latency_stats(&remove_samples);

    let write_p95_ms = (write_atomic.p95.as_secs_f64() * 1000.0).ceil() as u64;
    let readdir_p95_ms = (read_dir.p95.as_secs_f64() * 1000.0).ceil() as u64;

    let recommended_batch_window_ms = ((write_p95_ms.saturating_mul(3)).div_ceil(2)).clamp(10, 200);
    let recommended_poll_interval_ms = (readdir_p95_ms.saturating_mul(2)).clamp(15, 250);
    let recommended_idle_poll_interval_ms =
        (recommended_poll_interval_ms.saturating_mul(3)).clamp(50, 500);

    Ok(ProbeReport {
        write_atomic,
        read_dir,
        read_file,
        remove_file,
        change_notify_active,
        recommended_batch_window_ms,
        recommended_poll_interval_ms,
        recommended_idle_poll_interval_ms,
    })
}

fn print_probe_report(root: &Path, iterations: usize, payload_bytes: usize, report: &ProbeReport) {
    println!("disk_proxy SMB/Disk Probe Report");
    println!("  root_dir      : {}", root.display());
    println!("  iterations    : {iterations}");
    println!("  payload_bytes : {payload_bytes} B");
    println!(
        "  change_notify : {}",
        if report.change_notify_active {
            "active (OS ReadDirectoryChangesW)"
        } else {
            "inactive (polling fallback)"
        }
    );
    println!();
    println!(
        "  {:<18} {:>10} {:>10} {:>10} {:>10}",
        "Operation", "Min", "Avg", "P95", "Max"
    );
    for (label, stats) in [
        ("write_atomic", report.write_atomic),
        ("read_dir", report.read_dir),
        ("read_file_retry", report.read_file),
        ("remove_file", report.remove_file),
    ] {
        println!(
            "  {:<18} {:>10} {:>10} {:>10} {:>10}",
            label,
            format_ms(stats.min),
            format_ms(stats.avg),
            format_ms(stats.p95),
            format_ms(stats.max)
        );
    }
    println!();
    println!("Recommended [transport] settings:");
    println!(
        "  batch_window_ms       = {}",
        report.recommended_batch_window_ms
    );
    println!(
        "  poll_interval_ms      = {}",
        report.recommended_poll_interval_ms
    );
    println!(
        "  idle_poll_interval_ms = {}",
        report.recommended_idle_poll_interval_ms
    );
    println!("  enable_change_notify  = {}", report.change_notify_active);
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Command::Host { config } => {
            let path = match resolve_host_config_path(config.as_deref()) {
                Ok(p) => p,
                Err(e) => {
                    let _logger = logger::init_logger(
                        &logger::host_log_basename(DEFAULT_NAMESPACE),
                        &cli.log_level,
                    );
                    exit_with_error(&e);
                }
            };
            match load_host_config_from(&path) {
                Ok((initial_content, host_config)) => {
                    let basename = logger::host_log_basename(&host_config.namespace);
                    let _logger = logger::init_logger(&basename, &cli.log_level)
                        .expect("failed to initialize logger");
                    host_runtime::run_host(path, initial_content, host_config).await;
                }
                Err(e) => {
                    let _logger = logger::init_logger(
                        &logger::host_log_basename(DEFAULT_NAMESPACE),
                        &cli.log_level,
                    );
                    exit_with_error(&e);
                }
            }
        }
        Command::Peer {
            zone,
            root,
            namespace,
            poll_ms,
            batch_window_ms,
            heartbeat_timeout_ms,
            no_change_notify,
        } => {
            let namespace = match normalize_namespace(&namespace) {
                Ok(ns) => ns,
                Err(e) => {
                    let _logger = logger::init_logger("disk_proxy_peer", &cli.log_level);
                    exit_with_error(&e);
                }
            };
            let zone = match normalize_zone_name(&zone) {
                Ok(z) => z,
                Err(e) => {
                    let _logger = logger::init_logger("disk_proxy_peer", &cli.log_level);
                    exit_with_error(&e);
                }
            };
            if root.as_os_str().is_empty() {
                let _logger = logger::init_logger(
                    &logger::peer_log_basename(&namespace, &zone),
                    &cli.log_level,
                );
                exit_with_error("--root must not be empty");
            }
            let (transport_cfg, hb_interval, hb_timeout) = match build_peer_settings(
                poll_ms,
                batch_window_ms,
                heartbeat_timeout_ms,
                no_change_notify,
            ) {
                Ok(settings) => settings,
                Err(e) => {
                    let _logger = logger::init_logger(
                        &logger::peer_log_basename(&namespace, &zone),
                        &cli.log_level,
                    );
                    exit_with_error(&e);
                }
            };

            let basename = logger::peer_log_basename(&namespace, &zone);
            let _logger =
                logger::init_logger(&basename, &cli.log_level).expect("failed to initialize logger");
            peer_runtime::run_peer(root, namespace, zone, transport_cfg, hb_interval, hb_timeout)
                .await;
        }
        Command::Probe {
            root,
            iterations,
            payload_bytes,
        } => {
            let root_bg = root.clone();
            let res = tokio::task::spawn_blocking(move || {
                execute_probe(&root_bg, iterations, payload_bytes)
            })
            .await;
            match res {
                Ok(Ok(report)) => print_probe_report(&root, iterations, payload_bytes, &report),
                Ok(Err(e)) => {
                    eprintln!("Probe failed: {e}");
                    std::process::exit(1);
                }
                Err(e) => {
                    eprintln!("Probe task panicked: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    use disk_proxy_lib::config::parse_host_config;
    use disk_proxy_lib::listener_manager::{MappingManager, ProxyGatewayManager};
    use disk_proxy_lib::protocol::{PEER_CONN_ID_BASE, Role};
    use disk_proxy_lib::proxy::bind_tcp_listener;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::watch;
    use tokio::time::{sleep, timeout};

    use super::*;
    use crate::host_runtime::HostZoneManager;
    use crate::peer_runtime::peer_reconnect_loop;

    static BIN_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempRoot {
        path: PathBuf,
    }

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let seq = BIN_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "disk_proxy_bin_{tag}_{}_{}",
                std::process::id(),
                seq
            ));
            fs::create_dir_all(&path).expect("create temp root");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn test_cli_parsing_host_peer_and_probe() {
        let host_default = Cli::try_parse_from(["disk_proxy", "host"]).unwrap();
        assert_eq!(host_default.command, Command::Host { config: None });
        assert_eq!(host_default.log_level, "info");

        let host_custom = Cli::try_parse_from([
            "disk_proxy",
            "host",
            "-c",
            "custom.toml",
            "--log-level",
            "debug",
        ])
        .unwrap();
        assert_eq!(
            host_custom.command,
            Command::Host {
                config: Some(PathBuf::from("custom.toml"))
            }
        );
        assert_eq!(host_custom.log_level, "debug");

        let peer_default =
            Cli::try_parse_from(["disk_proxy", "peer", "--root", "/mnt/nas/dp"]).unwrap();
        assert_eq!(
            peer_default.command,
            Command::Peer {
                zone: "default".to_string(),
                root: PathBuf::from("/mnt/nas/dp"),
                namespace: "default".to_string(),
                poll_ms: None,
                batch_window_ms: None,
                heartbeat_timeout_ms: None,
                no_change_notify: false,
            }
        );

        let peer_full = Cli::try_parse_from([
            "disk_proxy",
            "peer",
            "work",
            "--root",
            r"\\bgnas.csc.com.cn\share\disk_proxy",
            "--namespace",
            "team_a",
            "--poll-ms",
            "25",
            "--batch-window-ms",
            "15",
            "--heartbeat-timeout-ms",
            "8000",
            "--no-change-notify",
            "--log-level",
            "warn",
        ])
        .unwrap();
        assert_eq!(peer_full.log_level, "warn");
        assert_eq!(
            peer_full.command,
            Command::Peer {
                zone: "work".to_string(),
                root: PathBuf::from(r"\\bgnas.csc.com.cn\share\disk_proxy"),
                namespace: "team_a".to_string(),
                poll_ms: Some(25),
                batch_window_ms: Some(15),
                heartbeat_timeout_ms: Some(8000),
                no_change_notify: true,
            }
        );

        let probe_default =
            Cli::try_parse_from(["disk_proxy", "probe", "--root", "/tmp/nas"]).unwrap();
        assert_eq!(
            probe_default.command,
            Command::Probe {
                root: PathBuf::from("/tmp/nas"),
                iterations: 20,
                payload_bytes: 65536,
            }
        );

        let probe_custom = Cli::try_parse_from([
            "disk_proxy",
            "probe",
            "--root",
            "/tmp/nas",
            "--iterations",
            "5",
            "--payload-bytes",
            "4096",
        ])
        .unwrap();
        assert_eq!(
            probe_custom.command,
            Command::Probe {
                root: PathBuf::from("/tmp/nas"),
                iterations: 5,
                payload_bytes: 4096,
            }
        );

        // Peer requires --root; unknown flags rejected.
        assert!(Cli::try_parse_from(["disk_proxy", "peer", "work"]).is_err());
        assert!(Cli::try_parse_from(["disk_proxy", "peer", "-c", "a.toml"]).is_err());
    }

    #[test]
    fn test_build_peer_settings_validation() {
        let (cfg, hb_int, hb_to) = build_peer_settings(Some(80), Some(20), Some(9000), true)
            .expect("valid peer settings");
        assert_eq!(cfg.poll_interval, Duration::from_millis(80));
        assert_eq!(cfg.idle_poll_interval, Duration::from_millis(80));
        assert_eq!(cfg.batch_window, Duration::from_millis(20));
        assert!(!cfg.enable_change_notify);
        assert_eq!(hb_to, Duration::from_millis(9000));
        assert_eq!(hb_int, Duration::from_millis(1000));

        assert!(build_peer_settings(Some(0), None, None, false).is_err());
        assert!(build_peer_settings(None, None, Some(100), false).is_err());
    }

    #[test]
    fn test_execute_probe_cleans_up_temp_subdir() {
        let tmp = TempRoot::new("probe");
        let report = execute_probe(tmp.path(), 5, 4096).expect("probe succeeds");
        assert!(report.recommended_batch_window_ms >= 10);
        assert!(report.recommended_poll_interval_ms >= 15);
        assert!(report.recommended_idle_poll_interval_ms >= 50);

        let leftovers: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            leftovers.is_empty(),
            "probe must clean up its temp subdir: {leftovers:?}"
        );
    }

    async fn spawn_tagged_echo(tag: &'static [u8]) -> std::net::SocketAddr {
        let listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = stream.read(&mut buf).await
                        && n > 0
                    {
                        let mut reply = tag.to_vec();
                        reply.extend_from_slice(&buf[..n]);
                        let _ = stream.write_all(&reply).await;
                    }
                });
            }
        });
        addr
    }

    async fn reserve_free_port() -> u16 {
        let l = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    async fn wait_for_echo(addr: &str, payload: &[u8], expected: &[u8]) -> Result<(), String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(Ok(mut stream)) =
                timeout(Duration::from_millis(500), TcpStream::connect(addr)).await
                && stream.write_all(payload).await.is_ok()
            {
                let mut buf = vec![0u8; expected.len()];
                if let Ok(Ok(_)) =
                    timeout(Duration::from_millis(500), stream.read_exact(&mut buf)).await
                    && buf == expected
                {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                return Err(format!("timed out waiting for echo on {addr}"));
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    #[tokio::test]
    async fn test_multi_zone_host_and_peer_runtime_hot_reload_and_recovery() {
        let root = TempRoot::new("runtime_e2e");
        let root_str = root.path().to_string_lossy().replace('\\', "\\\\");

        let work_echo = spawn_tagged_echo(b"WORK:").await;
        let rev_echo = spawn_tagged_echo(b"REV:").await;
        let extra_echo = spawn_tagged_echo(b"EXTRA:").await;

        let work_host_port = reserve_free_port().await;
        let work_rev_port = reserve_free_port().await;
        let extra_host_port = reserve_free_port().await;

        let base_toml = format!(
            r#"
root_dir = "{root_str}"
namespace = "rt_test"

[transport]
batch_window_ms = 2
poll_interval_ms = 5
idle_poll_interval_ms = 15
enable_change_notify = false
heartbeat_interval_ms = 150
heartbeat_timeout_ms = 800
takeover_quiesce_ms = 20

[zones.work]
[[zones.work.mappings]]
host_addr = "127.0.0.1:{work_host_port}"
peer_addr = "{work_echo}"
[[zones.work.mappings]]
host_addr = "{rev_echo}"
peer_addr = "127.0.0.1:{work_rev_port}"
direction = "peer_to_host"
"#
        );

        let cfg = parse_host_config(&base_toml).unwrap();
        let transport_cfg = cfg.transport.to_transport_config();
        let hb_interval = cfg.transport.heartbeat_interval();
        let hb_timeout = cfg.transport.heartbeat_timeout();

        let mut host_mgr = HostZoneManager::start_initial(&cfg)
            .await
            .expect("start_initial failed");

        let spawn_peer = |zone: &str| {
            let root_p = root.path().to_path_buf();
            let ns = "rt_test".to_string();
            let z = zone.to_string();
            let tcfg = transport_cfg.clone();
            let (stop_tx, stop_rx) = watch::channel(false);
            let handle = tokio::spawn(async move {
                let (eng_tx, eng_rx) = watch::channel(None);
                let cid = Arc::new(AtomicU32::new(PEER_CONN_ID_BASE));
                let mut mm = MappingManager::empty(Role::Peer, z.clone(), eng_rx.clone(), cid.clone());
                let mut pm = ProxyGatewayManager::empty(Role::Peer, z.clone(), eng_rx, cid);
                peer_reconnect_loop(
                    root_p,
                    ns,
                    z,
                    tcfg,
                    hb_interval,
                    hb_timeout,
                    eng_tx,
                    &mut mm,
                    &mut pm,
                    stop_rx,
                )
                .await;
                mm.shutdown_all().await;
                pm.shutdown_all().await;
            });
            (stop_tx, handle)
        };

        let (work_stop, work_handle) = spawn_peer("work");

        // Forward and reverse mappings (pushed via ConfigSync) work end-to-end.
        wait_for_echo(&format!("127.0.0.1:{work_host_port}"), b"hi", b"WORK:hi")
            .await
            .unwrap();
        wait_for_echo(&format!("127.0.0.1:{work_rev_port}"), b"back", b"REV:back")
            .await
            .unwrap();

        // Hot-reload adds a new zone `extra` without restarting Host.
        let expanded_toml = format!(
            r#"
{base_toml}
[zones.extra]
[[zones.extra.mappings]]
host_addr = "127.0.0.1:{extra_host_port}"
peer_addr = "{extra_echo}"
"#
        );
        let cfg2 = parse_host_config(&expanded_toml).unwrap();
        host_mgr.reconcile(&cfg2).await;
        let (extra_stop, extra_handle) = spawn_peer("extra");
        wait_for_echo(&format!("127.0.0.1:{extra_host_port}"), b"ok", b"EXTRA:ok")
            .await
            .unwrap();

        // Gracefully stop work Peer -> Host resets work zone -> new work Peer attaches cleanly
        // while `extra` stays uninterrupted.
        work_stop.send_replace(true);
        let _ = timeout(Duration::from_secs(3), work_handle).await;
        wait_for_echo(
            &format!("127.0.0.1:{extra_host_port}"),
            b"still",
            b"EXTRA:still",
        )
        .await
        .unwrap();

        let (work_stop2, work_handle2) = spawn_peer("work");
        wait_for_echo(
            &format!("127.0.0.1:{work_host_port}"),
            b"reborn",
            b"WORK:reborn",
        )
        .await
        .unwrap();

        // Simulate abrupt Peer crash (abort without PEER_STOPPING) -> immediate reconnect via
        // PEER_RECONNECT_REQ restores connectivity cleanly.
        work_handle2.abort();
        let _ = work_handle2.await;
        drop(work_stop2);
        let (work_stop3, work_handle3) = spawn_peer("work");
        wait_for_echo(
            &format!("127.0.0.1:{work_host_port}"),
            b"healed",
            b"WORK:healed",
        )
        .await
        .unwrap();

        work_stop3.send_replace(true);
        extra_stop.send_replace(true);
        let _ = timeout(Duration::from_secs(3), work_handle3).await;
        let _ = timeout(Duration::from_secs(3), extra_handle).await;
        host_mgr.shutdown().await;
    }

    #[tokio::test]
    async fn test_peer_reconnects_after_zone_wipe_and_fresh_host_at_same_gen() {
        let root = TempRoot::new("zone_wipe_reconnect");
        let root_str = root.path().to_string_lossy().replace('\\', "\\\\");
        let echo_addr = spawn_tagged_echo(b"WIPE:").await;
        let host_port = reserve_free_port().await;

        let toml_cfg = format!(
            r#"
root_dir = "{root_str}"
namespace = "wipe_ns"

[transport]
batch_window_ms = 2
poll_interval_ms = 5
idle_poll_interval_ms = 15
enable_change_notify = false
heartbeat_interval_ms = 120
heartbeat_timeout_ms = 600
takeover_quiesce_ms = 20

[zones.main]
[[zones.main.mappings]]
host_addr = "127.0.0.1:{host_port}"
peer_addr = "{echo_addr}"
"#
        );
        let cfg = parse_host_config(&toml_cfg).unwrap();
        let transport_cfg = cfg.transport.to_transport_config();
        let hb_interval = cfg.transport.heartbeat_interval();
        let hb_timeout = cfg.transport.heartbeat_timeout();

        let mut host_mgr_1 = HostZoneManager::start_initial(&cfg).await.unwrap();
        let zone_dir = disk_io::zone_dir(root.path(), "wipe_ns", "main");

        let (peer_stop, peer_stop_rx) = watch::channel(false);
        let root_p = root.path().to_path_buf();
        let peer_handle = tokio::spawn(async move {
            let (eng_tx, eng_rx) = watch::channel(None);
            let cid = Arc::new(AtomicU32::new(PEER_CONN_ID_BASE));
            let mut mm =
                MappingManager::empty(Role::Peer, "main".to_string(), eng_rx.clone(), cid.clone());
            let mut pm =
                ProxyGatewayManager::empty(Role::Peer, "main".to_string(), eng_rx, cid);
            peer_reconnect_loop(
                root_p,
                "wipe_ns".to_string(),
                "main".to_string(),
                transport_cfg,
                hb_interval,
                hb_timeout,
                eng_tx,
                &mut mm,
                &mut pm,
                peer_stop_rx,
            )
            .await;
            mm.shutdown_all().await;
            pm.shutdown_all().await;
        });

        // Initial session at gen=1 works.
        wait_for_echo(&format!("127.0.0.1:{host_port}"), b"v1", b"WIPE:v1")
            .await
            .unwrap();
        let meta1 = disk_proxy_lib::disk_session::DiskSession::read_session_meta(&zone_dir)
            .unwrap()
            .unwrap();
        assert_eq!(meta1.session_gen, 1);

        // Shut down Host, wipe the entire zone_dir, and start a fresh Host (again at gen=1,
        // but with a brand-new host_epoch).
        host_mgr_1.shutdown().await;
        fs::remove_dir_all(&zone_dir).unwrap();

        let mut host_mgr_2 = HostZoneManager::start_initial(&cfg).await.unwrap();
        let meta2 = disk_proxy_lib::disk_session::DiskSession::read_session_meta(&zone_dir)
            .unwrap()
            .unwrap();
        assert_eq!(meta2.session_gen, 1);
        assert_ne!(meta2.host_epoch, meta1.host_epoch);

        // Peer must automatically reconnect to (gen=1, new host_epoch) without deadlocking.
        wait_for_echo(&format!("127.0.0.1:{host_port}"), b"v2", b"WIPE:v2")
            .await
            .unwrap();

        peer_stop.send_replace(true);
        let _ = timeout(Duration::from_secs(3), peer_handle).await;
        host_mgr_2.shutdown().await;
    }
}
