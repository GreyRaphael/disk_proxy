mod host_runtime;
mod peer_runtime;

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use disk_proxy_lib::config::{TransportTuningConfig, load_host_config_from};
use disk_proxy_lib::disk_io;
use disk_proxy_lib::disk_transport::DiskTransportConfig;
use disk_proxy_lib::logger;
use log::error;

#[derive(Parser, Debug)]
#[command(
    name = "disk_proxy",
    version,
    about = "TCP-over-Disk / Windows SMB Dual-Node NAS Proxy (16-Slot Unified Ring)"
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
    /// Start Host proxy daemon
    Host {
        /// Path to configuration file [default: disk_proxy.toml next to exe]
        #[arg(short = 'c', long = "config", value_name = "FILE")]
        config: Option<PathBuf>,
    },
    /// Start zero-config Peer proxy daemon
    Peer {
        /// Shared disk / SMB UNC root directory
        #[arg(long = "root", value_name = "DIR")]
        root: PathBuf,

        /// Override active polling interval in milliseconds
        #[arg(long = "poll-ms", value_name = "N")]
        poll_ms: Option<u64>,

        /// Override outbound DATA coalescing batch window in milliseconds
        #[arg(long = "batch-window-ms", value_name = "N")]
        batch_window_ms: Option<u64>,

        /// Override Host heartbeat timeout in milliseconds
        #[arg(long = "heartbeat-timeout-ms", value_name = "N")]
        heartbeat_timeout_ms: Option<u64>,
    },
    /// Benchmark pre-allocated fixed-slot SMB/disk latency and print recommended tuning parameters
    Probe {
        /// Shared disk / SMB UNC root directory to benchmark
        #[arg(long = "root", value_name = "DIR")]
        root: PathBuf,

        /// Number of benchmark iterations
        #[arg(long = "iterations", value_name = "N", default_value_t = 20)]
        iterations: usize,

        /// Payload size in bytes per write/read cycle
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
) -> Result<(DiskTransportConfig, Duration, Duration), String> {
    let mut tuning = TransportTuningConfig::default();
    if let Some(ms) = poll_ms {
        tuning.poll_interval_ms = ms;
    }
    if let Some(ms) = batch_window_ms {
        tuning.batch_window_ms = ms;
    }
    if let Some(ms) = heartbeat_timeout_ms {
        tuning.heartbeat_timeout_ms = ms;
    }
    tuning.validate()?;

    Ok((
        tuning.to_transport_config(),
        tuning.heartbeat_interval(),
        tuning.heartbeat_timeout(),
    ))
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
    slot_write: LatencyStats,
    slot_read: LatencyStats,
    ack_write: LatencyStats,
    ack_read: LatencyStats,
    cycle: LatencyStats,
    recommended_batch_window_ms: u64,
    recommended_poll_interval_ms: u64,
}

fn execute_probe(
    root: &Path,
    iterations: usize,
    payload_bytes: usize,
) -> Result<ProbeReport, String> {
    if iterations == 0 {
        return Err("--iterations must be >= 1".to_string());
    }
    if payload_bytes == 0 {
        return Err("--payload-bytes must be >= 1".to_string());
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

    // Pre-allocate exactly 2 fixed files before the timed loop: ZERO create/rename/delete
    // or read_dir during benchmark iterations.
    let slot_path = probe_dir.join("probe_slot.bin");
    let ack_path = probe_dir.join("probe_ack.bin");
    disk_io::ensure_preallocated_file(&slot_path, payload_bytes.max(4096)).map_err(|e| {
        format!(
            "failed to preallocate slot probe file '{}': {e}",
            slot_path.display()
        )
    })?;
    disk_io::ensure_preallocated_file(&ack_path, 32).map_err(|e| {
        format!(
            "failed to preallocate ack probe file '{}': {e}",
            ack_path.display()
        )
    })?;

    let mut payload: Vec<u8> = (0..payload_bytes).map(|i| (i % 251) as u8).collect();
    let mut ack_payload = [0u8; 32];
    ack_payload[..8].copy_from_slice(b"PRBACK02");

    let mut slot_write_samples = Vec::with_capacity(iterations);
    let mut slot_read_samples = Vec::with_capacity(iterations);
    let mut ack_write_samples = Vec::with_capacity(iterations);
    let mut ack_read_samples = Vec::with_capacity(iterations);
    let mut cycle_samples = Vec::with_capacity(iterations);

    for i in 0..iterations {
        let seq = (i as u64) + 1;
        if payload.len() >= 8 {
            payload[..8].copy_from_slice(&seq.to_le_bytes());
        } else if !payload.is_empty() {
            payload[0] = (seq & 0xFF) as u8;
        }
        ack_payload[8..16].copy_from_slice(&seq.to_le_bytes());

        let t0 = Instant::now();
        disk_io::write_in_place_writethrough(&slot_path, &payload)
            .map_err(|e| format!("slot iteration {i}: write_in_place_writethrough failed: {e}"))?;
        let slot_w = t0.elapsed();
        slot_write_samples.push(slot_w);

        let t1 = Instant::now();
        let got_slot = disk_io::read_file_shared_prefix(&slot_path, payload.len())
            .map_err(|e| format!("slot iteration {i}: read_file_shared_prefix failed: {e}"))?;
        let slot_r = t1.elapsed();
        slot_read_samples.push(slot_r);
        if got_slot != payload {
            return Err(format!(
                "slot iteration {i}: slot payload mismatch ({}B vs {}B)",
                got_slot.len(),
                payload.len()
            ));
        }

        let t2 = Instant::now();
        disk_io::write_in_place_writethrough(&ack_path, &ack_payload)
            .map_err(|e| format!("slot iteration {i}: ack write failed: {e}"))?;
        ack_write_samples.push(t2.elapsed());

        let t3 = Instant::now();
        let got_ack = disk_io::read_file_shared_prefix(&ack_path, ack_payload.len())
            .map_err(|e| format!("slot iteration {i}: ack read failed: {e}"))?;
        ack_read_samples.push(t3.elapsed());
        if got_ack != ack_payload {
            return Err(format!(
                "slot iteration {i}: ack payload mismatch ({}B vs {}B)",
                got_ack.len(),
                ack_payload.len()
            ));
        }

        cycle_samples.push(slot_w + slot_r);
    }

    fs::remove_dir_all(&guard.path).map_err(|e| {
        format!(
            "failed to clean up probe directory '{}': {e}",
            guard.path.display()
        )
    })?;

    let slot_write = compute_latency_stats(&slot_write_samples);
    let slot_read = compute_latency_stats(&slot_read_samples);
    let ack_write = compute_latency_stats(&ack_write_samples);
    let ack_read = compute_latency_stats(&ack_read_samples);
    let cycle = compute_latency_stats(&cycle_samples);

    let write_p95_ms = (slot_write.p95.as_secs_f64() * 1000.0).ceil() as u64;
    let read_p95_ms = (slot_read.p95.as_secs_f64() * 1000.0).ceil() as u64;

    let recommended_batch_window_ms = write_p95_ms.clamp(5, 50);
    let recommended_poll_interval_ms = (read_p95_ms.saturating_mul(2)).clamp(10, 100);

    Ok(ProbeReport {
        slot_write,
        slot_read,
        ack_write,
        ack_read,
        cycle,
        recommended_batch_window_ms,
        recommended_poll_interval_ms,
    })
}

fn print_latency_table(rows: &[(&str, LatencyStats)]) {
    println!(
        "  {:<24} {:>10} {:>10} {:>10} {:>10}",
        "Operation", "Min", "Avg", "P95", "Max"
    );
    for (label, stats) in rows {
        println!(
            "  {:<24} {:>10} {:>10} {:>10} {:>10}",
            label,
            format_ms(stats.min),
            format_ms(stats.avg),
            format_ms(stats.p95),
            format_ms(stats.max)
        );
    }
}

fn print_probe_report(root: &Path, iterations: usize, payload_bytes: usize, report: &ProbeReport) {
    println!("disk_proxy Fixed-Slot SMB/Disk Probe Report");
    println!("  root_dir      : {}", root.display());
    println!("  iterations    : {iterations}");
    println!("  payload_bytes : {payload_bytes} B");
    println!();
    println!(
        "Pre-allocated Fixed-Slot I/O (probe_slot.bin + probe_ack.bin, zero create/rename/delete):"
    );
    print_latency_table(&[
        ("slot_write (WT)", report.slot_write),
        ("slot_read (shared)", report.slot_read),
        ("ack_write (32B WT)", report.ack_write),
        ("ack_read (32B shared)", report.ack_read),
        ("slot_cycle (w+r)", report.cycle),
    ]);
    println!();
    println!("Recommended [transport] settings:");
    println!(
        "  batch_window_ms      = {}",
        report.recommended_batch_window_ms
    );
    println!("  max_batch_bytes      = 524288");
    println!(
        "  poll_interval_ms     = {}",
        report.recommended_poll_interval_ms
    );
    println!("  heartbeat_timeout_ms = 6000");
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Command::Host { config } => {
            let _logger = logger::init_logger(logger::host_log_basename(), &cli.log_level)
                .expect("failed to initialize logger");
            let path = match resolve_host_config_path(config.as_deref()) {
                Ok(p) => p,
                Err(e) => exit_with_error(&e),
            };
            match load_host_config_from(&path) {
                Ok((initial_content, host_config)) => {
                    host_runtime::run_host(path, initial_content, host_config).await;
                }
                Err(e) => exit_with_error(&e),
            }
        }
        Command::Peer {
            root,
            poll_ms,
            batch_window_ms,
            heartbeat_timeout_ms,
        } => {
            let _logger = logger::init_logger(logger::peer_log_basename(), &cli.log_level)
                .expect("failed to initialize logger");
            if root.as_os_str().is_empty() {
                exit_with_error("--root must not be empty");
            }
            let (transport_cfg, hb_interval, hb_timeout) =
                match build_peer_settings(poll_ms, batch_window_ms, heartbeat_timeout_ms) {
                    Ok(settings) => settings,
                    Err(e) => exit_with_error(&e),
                };
            peer_runtime::run_peer(root, transport_cfg, hb_interval, hb_timeout).await;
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
    use disk_proxy_lib::disk_session::{DEFAULT_HEARTBEAT_TIMEOUT, DiskSession};
    use disk_proxy_lib::listener_manager::{MappingManager, ProxyGatewayManager};
    use disk_proxy_lib::protocol::{PEER_CONN_ID_BASE, Role};
    use disk_proxy_lib::proxy::bind_tcp_listener;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::watch;
    use tokio::time::{sleep, timeout};

    use super::*;
    use crate::host_runtime::HostRuntime;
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
                root: PathBuf::from("/mnt/nas/dp"),
                poll_ms: None,
                batch_window_ms: None,
                heartbeat_timeout_ms: None,
            }
        );

        let peer_full = Cli::try_parse_from([
            "disk_proxy",
            "peer",
            "--root",
            r"\\bgnas.csc.com.cn\share\disk_proxy",
            "--poll-ms",
            "25",
            "--batch-window-ms",
            "15",
            "--heartbeat-timeout-ms",
            "8000",
            "--log-level",
            "warn",
        ])
        .unwrap();
        assert_eq!(peer_full.log_level, "warn");
        assert_eq!(
            peer_full.command,
            Command::Peer {
                root: PathBuf::from(r"\\bgnas.csc.com.cn\share\disk_proxy"),
                poll_ms: Some(25),
                batch_window_ms: Some(15),
                heartbeat_timeout_ms: Some(8000),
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

        // Peer requires --root; extra positional args and unknown flags are rejected.
        assert!(Cli::try_parse_from(["disk_proxy", "peer"]).is_err());
        assert!(Cli::try_parse_from(["disk_proxy", "peer", "extra", "--root", "/tmp"]).is_err());
        assert!(Cli::try_parse_from(["disk_proxy", "peer", "-c", "a.toml"]).is_err());
        assert!(
            Cli::try_parse_from(["disk_proxy", "peer", "--root", "/tmp", "--unknown-flag"])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["disk_proxy", "probe", "--root", "/tmp", "--unknown-flag"])
                .is_err()
        );
    }

    #[test]
    fn test_build_peer_settings_validation() {
        let (def_cfg, def_hb_int, def_hb_to) =
            build_peer_settings(None, None, None).expect("default peer settings");
        let expected_def = TransportTuningConfig::default().to_transport_config();
        assert_eq!(def_cfg, expected_def);
        assert_eq!(def_cfg.batch_window, Duration::from_millis(5));
        assert_eq!(def_cfg.poll_interval, Duration::from_millis(10));
        assert_eq!(def_cfg.idle_poll_interval(), Duration::from_millis(40));
        assert_eq!(def_hb_int, Duration::from_millis(1000));
        assert_eq!(def_hb_to, DEFAULT_HEARTBEAT_TIMEOUT);

        let (cfg, hb_int, hb_to) =
            build_peer_settings(Some(80), Some(20), Some(9000)).expect("valid peer settings");
        assert_eq!(cfg.poll_interval, Duration::from_millis(80));
        assert_eq!(cfg.idle_poll_interval(), Duration::from_millis(200));
        assert_eq!(cfg.batch_window, Duration::from_millis(20));
        assert_eq!(hb_to, Duration::from_millis(9000));
        assert_eq!(hb_int, Duration::from_millis(1000));

        assert!(build_peer_settings(Some(0), None, None).is_err());
        assert!(build_peer_settings(None, None, Some(100)).is_err());
    }

    #[test]
    fn test_execute_probe_cleans_up_temp_subdir() {
        let tmp = TempRoot::new("probe");

        let report = execute_probe(tmp.path(), 5, 4096).expect("slot probe succeeds");
        assert!(report.recommended_batch_window_ms >= 5);
        assert!(report.recommended_poll_interval_ms >= 10);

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
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            // Keep connect timeout short (500ms) so polling a not-yet-bound Peer reverse port
            // doesn't stall for Windows' ~2.1s loopback SYN retry delay before retrying.
            if let Ok(Ok(mut stream)) =
                timeout(Duration::from_millis(500), TcpStream::connect(addr)).await
                && stream.write_all(payload).await.is_ok()
            {
                let mut buf = vec![0u8; expected.len()];
                // Allow ample time for multi-hop WriteThrough disk slot round-trips on Windows CI.
                if let Ok(Ok(_)) =
                    timeout(Duration::from_secs(2), stream.read_exact(&mut buf)).await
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
    async fn test_host_and_peer_runtime_config_sync_hot_reload_and_recovery() {
        let root = TempRoot::new("runtime_e2e");
        let root_str = root.path().to_string_lossy().replace('\\', "\\\\");

        let fwd_echo = spawn_tagged_echo(b"FWD:").await;
        let rev_echo = spawn_tagged_echo(b"REV:").await;
        let extra_fwd_echo = spawn_tagged_echo(b"EXTRA_FWD:").await;
        let extra_rev_echo = spawn_tagged_echo(b"EXTRA_REV:").await;

        let fwd_port = reserve_free_port().await;
        let rev_port = reserve_free_port().await;
        let extra_fwd_port = reserve_free_port().await;
        let extra_rev_port = reserve_free_port().await;

        let base_toml = format!(
            r#"
root_dir = "{root_str}"

[transport]
batch_window_ms = 2
poll_interval_ms = 5
heartbeat_timeout_ms = 800

[[mappings]]
host_addr = "127.0.0.1:{fwd_port}"
peer_addr = "{fwd_echo}"

[[mappings]]
host_addr = "{rev_echo}"
peer_addr = "127.0.0.1:{rev_port}"
direction = "peer_to_host"
"#
        );

        let cfg = parse_host_config(&base_toml).unwrap();
        let peer_transport_cfg = cfg.transport.to_transport_config();
        let hb_interval = cfg.transport.heartbeat_interval();
        let hb_timeout = cfg.transport.heartbeat_timeout();

        let mut host_rt = HostRuntime::start_initial(&cfg)
            .await
            .expect("start_initial failed");

        let spawn_peer = || {
            let root_p = root.path().to_path_buf();
            let tcfg = peer_transport_cfg.clone();
            let (stop_tx, stop_rx) = watch::channel(false);
            let handle = tokio::spawn(async move {
                let (eng_tx, eng_rx) = watch::channel(None);
                let cid = Arc::new(AtomicU32::new(PEER_CONN_ID_BASE));
                let mut mm = MappingManager::empty(Role::Peer, eng_rx.clone(), cid.clone());
                let mut pm = ProxyGatewayManager::empty(Role::Peer, eng_rx, cid);
                peer_reconnect_loop(
                    root_p,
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

        let (peer_stop, peer_handle) = spawn_peer();

        // Forward and reverse mappings (pushed via ConfigSync) work end-to-end.
        wait_for_echo(&format!("127.0.0.1:{fwd_port}"), b"hi", b"FWD:hi")
            .await
            .unwrap();
        wait_for_echo(&format!("127.0.0.1:{rev_port}"), b"back", b"REV:back")
            .await
            .unwrap();

        // Hot-reload adds both a new Host forward mapping and a new Peer reverse mapping
        // (pushed live via ConfigSync) without restarting Host or Peer.
        let expanded_toml = format!(
            r#"
{base_toml}
[[mappings]]
host_addr = "127.0.0.1:{extra_fwd_port}"
peer_addr = "{extra_fwd_echo}"

[[mappings]]
host_addr = "{extra_rev_echo}"
peer_addr = "127.0.0.1:{extra_rev_port}"
direction = "peer_to_host"
"#
        );
        let cfg2 = parse_host_config(&expanded_toml).unwrap();
        host_rt.reconcile(&cfg2).await;

        wait_for_echo(
            &format!("127.0.0.1:{extra_fwd_port}"),
            b"ok",
            b"EXTRA_FWD:ok",
        )
        .await
        .unwrap();
        wait_for_echo(
            &format!("127.0.0.1:{extra_rev_port}"),
            b"sync",
            b"EXTRA_REV:sync",
        )
        .await
        .unwrap();

        // Gracefully stop Peer -> Host resets session -> new Peer attaches cleanly.
        peer_stop.send_replace(true);
        let _ = timeout(Duration::from_secs(5), peer_handle).await;

        let (peer_stop2, peer_handle2) = spawn_peer();
        wait_for_echo(&format!("127.0.0.1:{fwd_port}"), b"reborn", b"FWD:reborn")
            .await
            .unwrap();

        // Simulate abrupt Peer crash (abort without PEER_STOPPING) -> immediate reconnect via
        // PEER_RECONNECT_REQ restores connectivity cleanly.
        peer_handle2.abort();
        let _ = peer_handle2.await;
        drop(peer_stop2);
        let (peer_stop3, peer_handle3) = spawn_peer();
        wait_for_echo(&format!("127.0.0.1:{fwd_port}"), b"healed", b"FWD:healed")
            .await
            .unwrap();

        peer_stop3.send_replace(true);
        let _ = timeout(Duration::from_secs(5), peer_handle3).await;
        host_rt.shutdown().await;
    }

    #[tokio::test]
    async fn test_peer_reconnects_after_dir_wipe_and_fresh_host_at_same_gen() {
        let root = TempRoot::new("dir_wipe_reconnect");
        let root_str = root.path().to_string_lossy().replace('\\', "\\\\");
        let echo_addr = spawn_tagged_echo(b"WIPE:").await;
        let host_port = reserve_free_port().await;

        let toml_cfg = format!(
            r#"
root_dir = "{root_str}"

[transport]
batch_window_ms = 2
poll_interval_ms = 5
heartbeat_timeout_ms = 600

[[mappings]]
host_addr = "127.0.0.1:{host_port}"
peer_addr = "{echo_addr}"
"#
        );
        let cfg = parse_host_config(&toml_cfg).unwrap();
        let transport_cfg = cfg.transport.to_transport_config();
        let hb_interval = cfg.transport.heartbeat_interval();
        let hb_timeout = cfg.transport.heartbeat_timeout();

        let host_rt_1 = HostRuntime::start_initial(&cfg).await.unwrap();

        let (peer_stop, peer_stop_rx) = watch::channel(false);
        let root_p = root.path().to_path_buf();
        let peer_handle = tokio::spawn(async move {
            let (eng_tx, eng_rx) = watch::channel(None);
            let cid = Arc::new(AtomicU32::new(PEER_CONN_ID_BASE));
            let mut mm = MappingManager::empty(Role::Peer, eng_rx.clone(), cid.clone());
            let mut pm = ProxyGatewayManager::empty(Role::Peer, eng_rx, cid);
            peer_reconnect_loop(
                root_p,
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
        let meta1 = DiskSession::read_session_meta(root.path())
            .unwrap()
            .unwrap();
        assert_eq!(meta1.session_gen, 1);

        // Shut down Host, wipe the entire root_dir, and start a fresh Host (again at gen=1,
        // but with a brand-new host_epoch).
        host_rt_1.shutdown().await;
        fs::remove_dir_all(root.path()).unwrap();

        let host_rt_2 = HostRuntime::start_initial(&cfg).await.unwrap();
        let meta2 = DiskSession::read_session_meta(root.path())
            .unwrap()
            .unwrap();
        assert_eq!(meta2.session_gen, 1);
        assert_ne!(meta2.host_epoch, meta1.host_epoch);

        // Peer must automatically reconnect to (gen=1, new host_epoch) without deadlocking.
        wait_for_echo(&format!("127.0.0.1:{host_port}"), b"v2", b"WIPE:v2")
            .await
            .unwrap();

        peer_stop.send_replace(true);
        let _ = timeout(Duration::from_secs(5), peer_handle).await;
        host_rt_2.shutdown().await;
    }
}
