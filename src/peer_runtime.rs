use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::{Duration, Instant};

use disk_proxy_lib::config::PeerRuntimeConfig;
use disk_proxy_lib::disk_io;
use disk_proxy_lib::disk_session::{DiskSession, HeartbeatTracker, STATUS_READY, generate_epoch};
use disk_proxy_lib::disk_transport::DiskTransportConfig;
use disk_proxy_lib::listener_manager::{MappingManager, ProxyGatewayManager};
use disk_proxy_lib::protocol::{PEER_CONN_ID_BASE, Role};
use disk_proxy_lib::proxy::process_unhandled_loop;
use disk_proxy_lib::tunnel_async::TunnelAsyncEngine;
use disk_proxy_lib::util::format_duration;
use log::{error, info, warn};
use tokio::sync::watch;
use tokio::time::sleep;

use crate::host_runtime::{effective_heartbeat_interval, wait_stopped};

const PEER_WATCHDOG_MAX_INTERVAL: Duration = Duration::from_millis(250);
const PEER_ATTACH_POLL_MIN: Duration = Duration::from_millis(25);
const PEER_ATTACH_POLL_MAX: Duration = Duration::from_millis(200);

async fn apply_peer_runtime_config(
    zone: &str,
    payload: &[u8],
    mapping_manager: &mut MappingManager,
    proxy_manager: &mut ProxyGatewayManager,
) {
    let runtime = match PeerRuntimeConfig::decode_json(payload) {
        Ok(cfg) => cfg,
        Err(e) => {
            error!("[Peer][zone:{zone}] Failed to decode Host ConfigSync: {e}");
            return;
        }
    };
    let parsed_proxies = match runtime.parsed_proxies() {
        Ok(p) => p,
        Err(e) => {
            error!("[Peer][zone:{zone}] Failed to parse peer_proxies from ConfigSync: {e}");
            return;
        }
    };

    let map_summary = mapping_manager
        .reconcile_mappings(&runtime.reverse_mappings)
        .await;
    let proxy_summary = proxy_manager.reconcile_gateways(&parsed_proxies).await;

    info!(
        "[Peer][zone:{zone}] Applied Host ConfigSync: reverse_mappings(+{}/~{}/-{}/!{}), peer_proxies(+{}/~{}/-{}/!{})",
        map_summary.added,
        map_summary.updated,
        map_summary.removed,
        map_summary.failed,
        proxy_summary.added,
        proxy_summary.updated,
        proxy_summary.removed,
        proxy_summary.failed,
    );
}

/// Run the zero-config Peer daemon for `(root_dir, namespace, zone)` until Ctrl+C.
pub(crate) async fn run_peer(
    root_dir: PathBuf,
    namespace: String,
    zone: String,
    transport_cfg: DiskTransportConfig,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
) {
    let zone_dir = disk_io::zone_dir(&root_dir, &namespace, &zone);
    info!(
        "Starting zero-config Peer: zone={zone}, namespace={namespace}, mode={}, zone_dir={} (waiting for Host ConfigSync)",
        transport_cfg.mode,
        zone_dir.display()
    );

    let (engine_tx, engine_rx) = watch::channel::<Option<Arc<TunnelAsyncEngine>>>(None);
    let next_conn_id = Arc::new(AtomicU32::new(PEER_CONN_ID_BASE));
    let mut mapping_manager = MappingManager::empty(
        Role::Peer,
        zone.clone(),
        engine_rx.clone(),
        next_conn_id.clone(),
    );
    let mut proxy_manager =
        ProxyGatewayManager::empty(Role::Peer, zone.clone(), engine_rx, next_conn_id);

    let (stop_tx, stop_rx) = watch::channel(false);

    // Spawn a signal task that flips `stop_tx` so `peer_reconnect_loop` always exits through its
    // graceful teardown path (publishing `PEER_STOPPING` via `spawn_blocking`).
    let stop_tx_sig = stop_tx.clone();
    let zone_sig = zone.clone();
    let sig_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            info!("[Peer][zone:{zone_sig}] Received shutdown signal (Ctrl+C), stopping...");
            stop_tx_sig.send_replace(true);
        }
    });

    peer_reconnect_loop(
        root_dir,
        namespace,
        zone.clone(),
        transport_cfg,
        heartbeat_interval,
        heartbeat_timeout,
        engine_tx,
        &mut mapping_manager,
        &mut proxy_manager,
        stop_rx,
    )
    .await;

    sig_task.abort();
    mapping_manager.shutdown_all().await;
    proxy_manager.shutdown_all().await;
    info!("[Peer][zone:{zone}] Cleaned up listeners and exited.");
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn peer_reconnect_loop(
    root_dir: PathBuf,
    namespace: String,
    zone: String,
    transport_cfg: DiskTransportConfig,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
    engine_tx: watch::Sender<Option<Arc<TunnelAsyncEngine>>>,
    mapping_manager: &mut MappingManager,
    proxy_manager: &mut ProxyGatewayManager,
    mut stop_rx: watch::Receiver<bool>,
) {
    let zone_dir = disk_io::zone_dir(&root_dir, &namespace, &zone);
    let hb_interval = effective_heartbeat_interval(heartbeat_interval, heartbeat_timeout);
    let watchdog_interval = PEER_WATCHDOG_MAX_INTERVAL.min(hb_interval);
    let attach_poll = transport_cfg
        .idle_poll_interval
        .clamp(PEER_ATTACH_POLL_MIN, PEER_ATTACH_POLL_MAX);

    let mut last_failed: Option<(u64, u64)> = None;

    loop {
        if *stop_rx.borrow() {
            return;
        }

        let peer_epoch = generate_epoch();
        let mut host_tracker = HeartbeatTracker::new(heartbeat_timeout);
        let mut tracked_host_epoch: u64 = 0;
        let mut retry_count: usize = 0;
        let reconnect_start = Instant::now();
        let mut last_warn: Option<Instant> = None;

        let mode = transport_cfg.mode;
        info!(
            "[Peer][zone:{zone}] Waiting for live Host session in {} (mode={mode}) ...",
            zone_dir.display()
        );

        // Phase A: Observe Host heartbeat progression (clock-skew-immune) and attach via
        // `attach_managed_with_mode` (inheriting `ctrl_slots`/`data_slots` from Host metadata).
        let session = loop {
            if *stop_rx.borrow() {
                return;
            }

            let zd = zone_dir.clone();
            let poll_handle = tokio::task::spawn_blocking(move || {
                let meta = DiskSession::read_session_meta_with_mode(&zd, mode);
                let hb = DiskSession::read_host_heartbeat_at_with_mode(&zd, mode);
                (meta, hb)
            });

            let (meta_res, hb_res) = tokio::select! {
                biased;
                _ = wait_stopped(&mut stop_rx) => return,
                res = poll_handle => match res {
                    Ok(pair) => pair,
                    Err(e) => {
                        error!("[Peer][zone:{zone}] Host heartbeat observe task panicked: {e}");
                        return;
                    }
                }
            };

            let mut attach_stale_gen: Option<u64> = None;
            let now = Instant::now();
            match (meta_res, hb_res) {
                (Ok(Some(meta)), Ok(Some(hb)))
                    if meta.status == STATUS_READY
                        && meta.session_gen != 0
                        && last_failed != Some((meta.session_gen, meta.host_epoch))
                        && hb.session_gen == meta.session_gen
                        && hb.host_epoch == meta.host_epoch =>
                {
                    if meta.host_epoch != tracked_host_epoch {
                        host_tracker.reset();
                        tracked_host_epoch = meta.host_epoch;
                    }
                    host_tracker.observe(hb.session_gen, hb.hb_seq, now);
                    if host_tracker.is_confirmed_live(now) {
                        attach_stale_gen = Some(match last_failed {
                            Some((g, e)) if e == meta.host_epoch => g,
                            _ => 0,
                        });
                    }
                }
                (Ok(_), Ok(_)) => {}
                (Err(err), _) | (_, Err(err)) => {
                    if last_warn.is_none_or(|t| t.elapsed() >= Duration::from_secs(5)) {
                        warn!(
                            "[Peer][zone:{zone}] Error reading Host metadata in {}: {err}",
                            zone_dir.display()
                        );
                        last_warn = Some(now);
                    }
                }
            }

            if let Some(stale_gen) = attach_stale_gen {
                let root_bg = root_dir.clone();
                let ns_bg = namespace.clone();
                let z_bg = zone.clone();
                let tracker_bg = host_tracker;
                let attach_handle = tokio::task::spawn_blocking(move || {
                    let res = DiskSession::attach_managed_with_mode(
                        &root_bg,
                        &ns_bg,
                        &z_bg,
                        stale_gen,
                        peer_epoch,
                        &tracker_bg,
                        now,
                        mode,
                    );
                    (tracker_bg, res)
                });

                let (tracker_back, attach_res) = tokio::select! {
                    biased;
                    _ = wait_stopped(&mut stop_rx) => return,
                    res = attach_handle => match res {
                        Ok(pair) => pair,
                        Err(e) => {
                            error!("[Peer][zone:{zone}] attach_managed task panicked: {e}");
                            return;
                        }
                    }
                };
                host_tracker = tracker_back;

                match attach_res {
                    Ok(session) => break session,
                    Err(err) => {
                        retry_count += 1;
                        let fast_retry = err.contains("requested Host reconnect reset")
                            || err.contains("changed during attach");
                        if !fast_retry
                            && last_warn.is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
                        {
                            warn!(
                                "[Peer][zone:{zone}] attach_managed retrying ({retry_count}): {err}"
                            );
                            last_warn = Some(Instant::now());
                        }
                        let wait = if fast_retry {
                            Duration::from_millis(50)
                        } else {
                            attach_poll
                        };
                        tokio::select! {
                            biased;
                            _ = wait_stopped(&mut stop_rx) => return,
                            _ = sleep(wait) => continue,
                        }
                    }
                }
            }

            retry_count += 1;
            tokio::select! {
                biased;
                _ = wait_stopped(&mut stop_rx) => return,
                _ = sleep(attach_poll) => {}
            }
        };

        let active_gen = session.session_gen;
        let active_host_epoch = session.host_epoch();
        let mut effective_transport_cfg = transport_cfg.clone();
        effective_transport_cfg.mode = session.mode();
        effective_transport_cfg.ctrl_slots = session.ctrl_slots();
        effective_transport_cfg.data_slots = session.data_slots();
        info!(
            "[Peer][zone:{zone}] Attached to Host disk session (mode={}, gen={active_gen}, host_epoch={active_host_epoch}, epoch={peer_epoch}, ctrl_slots={}, data_slots={}, elapsed {}, polls={retry_count})",
            session.mode(),
            session.ctrl_slots(),
            session.data_slots(),
            format_duration(reconnect_start.elapsed())
        );

        // Phase B: Run TunnelAsyncEngine, apply ConfigSync, refresh Peer heartbeat, and monitor Host.
        let (engine, unhandled_rx, mut config_rx) =
            TunnelAsyncEngine::new_with_config_channel(session, effective_transport_cfg);
        engine_tx.send_replace(Some(engine.clone()));

        let mut unhandled_fut = Box::pin(process_unhandled_loop(
            engine.clone(),
            unhandled_rx,
            Role::Peer,
        ));
        let mut watchdog_tick = tokio::time::interval(watchdog_interval);
        watchdog_tick.tick().await;
        let mut last_peer_hb = Instant::now();
        let mut stop_requested = false;

        loop {
            tokio::select! {
                biased;
                _ = wait_stopped(&mut stop_rx) => {
                    stop_requested = true;
                    break;
                }
                _ = &mut unhandled_fut => {
                    warn!("[Peer][zone:{zone}] Tunnel engine exited (gen={active_gen})");
                    break;
                }
                Some(payload) = config_rx.recv() => {
                    apply_peer_runtime_config(&zone, &payload, mapping_manager, proxy_manager).await;
                }
                _ = watchdog_tick.tick() => {
                    let need_peer_hb = last_peer_hb.elapsed() >= hb_interval;
                    let session_bg = Arc::clone(engine.session());
                    let tick_handle = tokio::task::spawn_blocking(move || {
                        let valid = session_bg.check_session_validity();
                        if !valid {
                            return (false, None, Ok(None));
                        }
                        let touch_res = if need_peer_hb {
                            Some(session_bg.touch_peer_heartbeat())
                        } else {
                            None
                        };
                        let host_hb_res = session_bg.read_host_heartbeat();
                        (true, touch_res, host_hb_res)
                    });

                    let (valid, touch_res, host_hb_res) = tokio::select! {
                        biased;
                        _ = wait_stopped(&mut stop_rx) => {
                            stop_requested = true;
                            break;
                        }
                        res = tick_handle => match res {
                            Ok(triple) => triple,
                            Err(e) => {
                                error!("[Peer][zone:{zone}] Watchdog blocking task panicked: {e}");
                                break;
                            }
                        }
                    };

                    if !valid {
                        warn!(
                            "[Peer][zone:{zone}] Session gen={active_gen} invalidated or reset by Host"
                        );
                        break;
                    }

                    if need_peer_hb {
                        last_peer_hb = Instant::now();
                        if let Some(Err(err)) = touch_res {
                            if err.kind() == io::ErrorKind::BrokenPipe {
                                warn!(
                                    "[Peer][zone:{zone}] Peer heartbeat superseded or session closed (gen={active_gen})"
                                );
                                break;
                            }
                            warn!(
                                "[Peer][zone:{zone}] Transient peer heartbeat write error: {err}"
                            );
                        }
                    }

                    let now = Instant::now();
                    match host_hb_res {
                        Ok(Some(host_hb)) if host_hb.session_gen == active_gen => {
                            host_tracker.observe(host_hb.session_gen, host_hb.hb_seq, now);
                        }
                        Ok(Some(host_hb)) => {
                            warn!(
                                "[Peer][zone:{zone}] Host heartbeat gen changed ({} -> {}); reconnecting",
                                active_gen, host_hb.session_gen
                            );
                            break;
                        }
                        Ok(None) => {}
                        Err(err) => {
                            warn!(
                                "[Peer][zone:{zone}] Transient host heartbeat read error: {err}"
                            );
                        }
                    }

                    if !host_tracker.is_alive(now) {
                        warn!(
                            "[Peer][zone:{zone}] Host heartbeat timed out (>{:?}, last_seq={:?}); reconnecting",
                            heartbeat_timeout,
                            host_tracker.last_seq()
                        );
                        break;
                    }

                    mapping_manager.retry_pending().await;
                    proxy_manager.retry_pending().await;
                }
            }
        }

        // Phase C: Tear down current engine; on graceful stop publish PEER_STOPPING via spawn_blocking.
        engine_tx.send_replace(None);
        if stop_requested {
            let session_bg = Arc::clone(engine.session());
            let _ = tokio::task::spawn_blocking(move || session_bg.mark_peer_stopping()).await;
            engine.shutdown_all_conns();
            drop(unhandled_fut);
            drop(engine);
            return;
        }

        last_failed = Some((active_gen, active_host_epoch));
        engine.shutdown_all_conns();
        drop(unhandled_fut);
        drop(engine);

        warn!(
            "[Peer][zone:{zone}] Disconnected from gen={active_gen}; preparing to reconnect..."
        );

        tokio::select! {
            biased;
            _ = wait_stopped(&mut stop_rx) => return,
            _ = sleep(Duration::from_millis(100)) => {}
        }
    }
}
