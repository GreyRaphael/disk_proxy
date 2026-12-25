use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::{Duration, Instant};

use disk_proxy_lib::config::{HostConfig, parse_host_config};
use disk_proxy_lib::disk_session::{
    DiskSession, HeartbeatTracker, PEER_ONLINE, PEER_RECONNECT_REQ, PEER_STOPPING,
};
use disk_proxy_lib::disk_transport::{DiskTransportConfig, RING_SLOTS};
use disk_proxy_lib::listener_manager::{MappingManager, ProxyGatewayManager};
use disk_proxy_lib::protocol::{HOST_CONN_ID_BASE, Role};
use disk_proxy_lib::proxy::{bind_gateway, bind_mapping, process_unhandled_loop};
use disk_proxy_lib::tunnel_async::TunnelAsyncEngine;
use log::{error, info, warn};
use tokio::sync::watch;
use tokio::time::sleep;

use crate::exit_with_error;

const CONFIG_RELOAD_POLL_INTERVAL: Duration = Duration::from_secs(1);
const MIN_SUPERVISOR_POLL: Duration = Duration::from_millis(20);
const MAX_SUPERVISOR_POLL: Duration = Duration::from_millis(200);

/// Wait until a stop signal transitions to `true`.
pub(crate) async fn wait_stopped(stop_rx: &mut watch::Receiver<bool>) {
    let _ = stop_rx.wait_for(|stopped| *stopped).await;
}

/// Push `PeerRuntimeConfig` to an online Peer over `MsgType::ConfigSync`.
fn push_config_sync(engine: &TunnelAsyncEngine, cfg: &HostConfig) {
    let runtime = cfg.to_peer_runtime_config();
    match runtime.encode_json() {
        Ok(bytes) => match engine.send_config_sync(bytes) {
            Ok(()) => info!(
                "[Host] Pushed ConfigSync: peer_proxies={}, reverse_mappings={}",
                runtime.peer_proxies.len(),
                runtime.reverse_mappings.len()
            ),
            Err(e) => warn!("[Host] Failed to send ConfigSync: {e}"),
        },
        Err(e) => error!("[Host] Failed to encode ConfigSync: {e}"),
    }
}

/// Single-pair Host supervisor handling Peer attach detection, clock-skew-immune heartbeat
/// monitoring, `ConfigSync` push, and automatic takeover/recovery.
struct HostSupervisor {
    root_dir: PathBuf,
    transport_cfg: DiskTransportConfig,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
    takeover_quiesce: Duration,
    cfg_rx: watch::Receiver<HostConfig>,
    engine_tx: watch::Sender<Option<Arc<TunnelAsyncEngine>>>,
    stop_rx: watch::Receiver<bool>,
}

enum IdlePeerEvent {
    Online { peer_epoch: u64, hb_seq: u64 },
    NeedsReset(&'static str),
    Stopped,
}

impl HostSupervisor {
    async fn mark_session_resetting_blocking(session: DiskSession) {
        let _ = tokio::task::spawn_blocking(move || session.mark_resetting()).await;
    }

    async fn mark_arc_session_resetting_blocking(session: Arc<DiskSession>) {
        let _ = tokio::task::spawn_blocking(move || session.mark_resetting()).await;
    }

    /// Wait while Peer is offline, keeping the Host heartbeat progressing monotonically until
    /// Peer publishes `PEER_ONLINE` or requests a reconnect reset.
    async fn wait_for_peer_online(
        &mut self,
        mut session: DiskSession,
        hb_interval: Duration,
        poll_interval: Duration,
    ) -> (Option<DiskSession>, IdlePeerEvent) {
        let mut last_hb = Instant::now();
        // Publish an immediate heartbeat bump (seq 1 -> 2) so a waiting Peer's HeartbeatTracker
        // can confirm live progression without waiting a full heartbeat interval.
        let touch_handle = tokio::task::spawn_blocking(move || {
            let res = session.touch_host_heartbeat();
            (session, res)
        });
        let (s_back, init_res) = match touch_handle.await {
            Ok(pair) => pair,
            Err(e) => {
                error!("[Host] Initial host heartbeat task panicked: {e}");
                return (None, IdlePeerEvent::Stopped);
            }
        };
        session = s_back;
        if let Err(err) = init_res {
            if err.kind() == io::ErrorKind::BrokenPipe {
                return (
                    Some(session),
                    IdlePeerEvent::NeedsReset("session invalidated during idle heartbeat"),
                );
            }
            warn!("[Host] Transient initial host heartbeat write error: {err}");
        }

        loop {
            tokio::select! {
                biased;
                _ = wait_stopped(&mut self.stop_rx) => {
                    info!("[Host] Stop signal received while idle; marking STATUS_RESETTING");
                    Self::mark_session_resetting_blocking(session).await;
                    return (None, IdlePeerEvent::Stopped);
                }
                _ = sleep(poll_interval) => {}
            }

            let need_hb = last_hb.elapsed() >= hb_interval;
            let expected_gen = session.session_gen;
            let step_handle = tokio::task::spawn_blocking(move || {
                let hb_res = if need_hb {
                    Some(session.touch_host_heartbeat())
                } else {
                    None
                };
                let peer_res = session.read_peer_heartbeat();
                (session, hb_res, peer_res)
            });

            let (s_back, hb_res, peer_res) = match step_handle.await {
                Ok(triple) => triple,
                Err(e) => {
                    error!("[Host] Idle supervisor poll task panicked: {e}");
                    return (None, IdlePeerEvent::Stopped);
                }
            };
            session = s_back;

            if need_hb {
                last_hb = Instant::now();
                if let Some(Err(err)) = hb_res {
                    if err.kind() == io::ErrorKind::BrokenPipe {
                        return (
                            Some(session),
                            IdlePeerEvent::NeedsReset("session invalidated externally"),
                        );
                    }
                    warn!("[Host] Transient host heartbeat write error: {err}");
                }
            }

            match peer_res {
                Ok(Some(peer_hb)) => {
                    if peer_hb.session_gen != expected_gen {
                        warn!(
                            "[Host] Detected straggler peer heartbeat (gen={}, expected={expected_gen}); resetting session",
                            peer_hb.session_gen
                        );
                        return (
                            Some(session),
                            IdlePeerEvent::NeedsReset(
                                "straggler peer heartbeat generation mismatch",
                            ),
                        );
                    }
                    match peer_hb.status {
                        PEER_ONLINE if peer_hb.peer_epoch != 0 => {
                            return (
                                Some(session),
                                IdlePeerEvent::Online {
                                    peer_epoch: peer_hb.peer_epoch,
                                    hb_seq: peer_hb.hb_seq,
                                },
                            );
                        }
                        PEER_RECONNECT_REQ => {
                            info!(
                                "[Host] Detected PEER_RECONNECT_REQ (epoch={}); resetting session to next generation",
                                peer_hb.peer_epoch
                            );
                            return (
                                Some(session),
                                IdlePeerEvent::NeedsReset("PEER_RECONNECT_REQ"),
                            );
                        }
                        PEER_STOPPING => {
                            info!(
                                "[Host] Detected stale PEER_STOPPING; resetting session to next generation"
                            );
                            return (Some(session), IdlePeerEvent::NeedsReset("PEER_STOPPING"));
                        }
                        _ => {}
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    warn!("[Host] Transient peer heartbeat read error while idle: {err}");
                }
            }
        }
    }

    async fn run(mut self, mut session: DiskSession) {
        let hb_interval = self.heartbeat_interval;
        let poll_interval = self
            .transport_cfg
            .idle_poll_interval()
            .clamp(MIN_SUPERVISOR_POLL, MAX_SUPERVISOR_POLL);

        loop {
            // Phase A: Wait for Peer to come online while publishing Host heartbeats.
            let (maybe_session, event) = self
                .wait_for_peer_online(session, hb_interval, poll_interval)
                .await;

            let (active_session, active_epoch, initial_peer_hb_seq) = match event {
                IdlePeerEvent::Stopped => return,
                IdlePeerEvent::NeedsReset(reason) => {
                    info!("[Host] Resetting idle session ({reason})");
                    if let Some(old) = maybe_session {
                        Self::mark_session_resetting_blocking(old).await;
                    }
                    match reset_host_session(
                        &self.root_dir,
                        self.takeover_quiesce,
                        &mut self.stop_rx,
                    )
                    .await
                    {
                        Some(fresh) => {
                            session = fresh;
                            continue;
                        }
                        None => return,
                    }
                }
                IdlePeerEvent::Online { peer_epoch, hb_seq } => (
                    maybe_session.expect("session must be returned on Online"),
                    peer_epoch,
                    hb_seq,
                ),
            };

            let active_gen = active_session.session_gen;
            info!(
                "[Host] Peer came online (gen={active_gen}, epoch={active_epoch}); starting tunnel engine"
            );

            // Phase B: Start TunnelAsyncEngine, expose it to listeners, and push ConfigSync.
            let (engine, unhandled_rx) =
                TunnelAsyncEngine::new(active_session, self.transport_cfg.clone());
            self.engine_tx.send_replace(Some(engine.clone()));

            let mut last_pushed_runtime = {
                let cfg = self.cfg_rx.borrow_and_update().clone();
                push_config_sync(&engine, &cfg);
                cfg.to_peer_runtime_config()
            };

            let mut peer_tracker = HeartbeatTracker::new(self.heartbeat_timeout);
            peer_tracker.observe(active_gen, initial_peer_hb_seq, Instant::now());

            // Phase C: Online supervision loop.
            let mut unhandled_fut = Box::pin(process_unhandled_loop(
                engine.clone(),
                unhandled_rx,
                Role::Host,
            ));
            let mut supervisor_tick = tokio::time::interval(poll_interval);
            supervisor_tick.tick().await;
            let mut last_host_hb = Instant::now();
            let mut stop_requested = false;

            loop {
                tokio::select! {
                    biased;
                    _ = wait_stopped(&mut self.stop_rx) => {
                        stop_requested = true;
                        break;
                    }
                    _ = &mut unhandled_fut => {
                        warn!("[Host] Tunnel engine exited (gen={active_gen}); resetting session");
                        break;
                    }
                    changed = self.cfg_rx.changed() => {
                        if changed.is_ok() {
                            let cfg = self.cfg_rx.borrow_and_update().clone();
                            let next_runtime = cfg.to_peer_runtime_config();
                            if next_runtime != last_pushed_runtime {
                                push_config_sync(&engine, &cfg);
                                last_pushed_runtime = next_runtime;
                            }
                        }
                    }
                    _ = supervisor_tick.tick() => {
                        let need_hb = last_host_hb.elapsed() >= hb_interval;
                        let session_bg = Arc::clone(engine.session());
                        let tick_handle = tokio::task::spawn_blocking(move || {
                            let hb_res = if need_hb {
                                Some(session_bg.touch_host_heartbeat())
                            } else {
                                None
                            };
                            let peer_res = session_bg.read_peer_heartbeat();
                            (hb_res, peer_res)
                        });

                        let (hb_res, peer_res) = tokio::select! {
                            biased;
                            _ = wait_stopped(&mut self.stop_rx) => {
                                stop_requested = true;
                                break;
                            }
                            res = tick_handle => match res {
                                Ok(pair) => pair,
                                Err(e) => {
                                    error!("[Host] Online heartbeat poll task panicked: {e}");
                                    break;
                                }
                            }
                        };

                        if need_hb {
                            last_host_hb = Instant::now();
                            if let Some(Err(err)) = hb_res {
                                if err.kind() == io::ErrorKind::BrokenPipe {
                                    warn!(
                                        "[Host] Host session invalidated (gen={active_gen}); resetting session"
                                    );
                                    break;
                                }
                                warn!("[Host] Transient host heartbeat write error: {err}");
                            }
                        }

                        let now = Instant::now();
                        match peer_res {
                            Ok(Some(peer_hb)) => {
                                if peer_hb.session_gen != active_gen {
                                    warn!(
                                        "[Host] Peer heartbeat gen mismatch (got={}, expected={active_gen}); resetting session",
                                        peer_hb.session_gen
                                    );
                                    break;
                                }
                                if peer_hb.status == PEER_STOPPING {
                                    info!("[Host] Peer gracefully stopped; resetting session");
                                    break;
                                }
                                if peer_hb.status == PEER_RECONNECT_REQ
                                    || peer_hb.peer_epoch != active_epoch
                                {
                                    info!(
                                        "[Host] Peer fast-reconnected (old_epoch={active_epoch}, new_epoch={}, status={}); resetting session",
                                        peer_hb.peer_epoch, peer_hb.status
                                    );
                                    break;
                                }
                                peer_tracker.observe(peer_hb.session_gen, peer_hb.hb_seq, now);
                                if !peer_tracker.is_alive(now) {
                                    warn!(
                                        "[Host] Peer heartbeat stalled (>{:?}, last_seq={:?}); resetting session",
                                        self.heartbeat_timeout,
                                        peer_tracker.last_seq()
                                    );
                                    break;
                                }
                            }
                            Ok(None) => {
                                if !peer_tracker.is_alive(now) {
                                    warn!(
                                        "[Host] Peer heartbeat file missing beyond timeout ({:?}); resetting session",
                                        self.heartbeat_timeout
                                    );
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!("[Host] Transient peer heartbeat read error: {err}");
                                if !peer_tracker.is_alive(now) {
                                    warn!(
                                        "[Host] Peer heartbeat timed out after read errors; resetting session"
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            // Phase D: Tear down current generation engine and mark STATUS_RESETTING on disk.
            self.engine_tx.send_replace(None);
            let session_ref = Arc::clone(engine.session());
            engine.shutdown_all_conns();
            Self::mark_arc_session_resetting_blocking(session_ref).await;
            drop(unhandled_fut);
            drop(engine);

            if stop_requested {
                info!("[Host] Supervisor stopped");
                return;
            }

            // Phase E: Re-initialize next clean generation and wait for next Peer attach.
            match reset_host_session(&self.root_dir, self.takeover_quiesce, &mut self.stop_rx).await
            {
                Some(fresh) => session = fresh,
                None => return,
            }
        }
    }
}

async fn reset_host_session(
    root_dir: &Path,
    takeover_quiesce: Duration,
    stop_rx: &mut watch::Receiver<bool>,
) -> Option<DiskSession> {
    loop {
        if *stop_rx.borrow() {
            return None;
        }
        let root = root_dir.to_path_buf();
        let handle =
            tokio::task::spawn_blocking(move || DiskSession::new_host(&root, takeover_quiesce));
        let res = tokio::select! {
            biased;
            _ = wait_stopped(stop_rx) => return None,
            r = handle => r,
        };
        match res {
            Ok(Ok(session)) => {
                info!(
                    "[Host] Disk session reset ready (gen={}); waiting for Peer",
                    session.session_gen
                );
                return Some(session);
            }
            Ok(Err(e)) => {
                error!("[Host] Failed to reset Host disk session: {e}; retrying in 1s");
            }
            Err(e) => {
                error!("[Host] spawn_blocking reset_host_session panicked: {e}");
                return None;
            }
        }
        tokio::select! {
            biased;
            _ = wait_stopped(stop_rx) => return None,
            _ = sleep(Duration::from_secs(1)) => {}
        }
    }
}

/// Manages single-pair Host listeners, hot-reload reconciliation, `ConfigSync`, and session supervision.
pub(crate) struct HostRuntime {
    cfg: HostConfig,
    cfg_tx: watch::Sender<HostConfig>,
    mapping_manager: MappingManager,
    proxy_manager: ProxyGatewayManager,
    stop_tx: watch::Sender<bool>,
    supervisor: tokio::task::JoinHandle<()>,
}

impl HostRuntime {
    /// Strict startup initialization: bind all Host TCP listeners first, initialize the flat
    /// `DiskSession` on `spawn_blocking`, and launch the Host supervisor.
    pub(crate) async fn start_initial(config: &HostConfig) -> Result<Self, String> {
        let mut mapping_listeners = Vec::new();
        for (listen_key, spec) in config
            .mappings
            .iter()
            .filter_map(|m| m.for_role(Role::Host))
        {
            let listener = bind_mapping(&listen_key)
                .await
                .map_err(|e| format!("[Host] Failed to bind mapping {listen_key}: {e}"))?;
            info!(
                "[Host] Listening mapping: {listen_key} -> {}",
                spec.target_addr
            );
            mapping_listeners.push((listen_key, listener, spec));
        }

        let mut proxy_listeners = Vec::new();
        for proxy_cfg in &config.host_proxies {
            let listener = bind_gateway(proxy_cfg).await.map_err(|e| {
                format!(
                    "[Host] Failed to bind proxy gateway {}: {e}",
                    proxy_cfg.bind_addr
                )
            })?;
            info!(
                "[Host] Listening proxy gateway: {} on {}",
                proxy_cfg.protocol, proxy_cfg.bind_addr
            );
            let key = proxy_cfg.bind_addr.to_ascii_lowercase();
            proxy_listeners.push((key, listener, proxy_cfg.clone()));
        }

        let takeover_quiesce = config.transport.takeover_quiesce();
        let root = config.root_dir.clone();
        let session =
            tokio::task::spawn_blocking(move || DiskSession::new_host(&root, takeover_quiesce))
                .await
                .map_err(|e| format!("[Host] Host session init task panicked: {e}"))?
                .map_err(|e| format!("[Host] Failed to initialize Host disk session: {e}"))?;

        let (engine_tx, engine_rx) = watch::channel(None);
        let next_conn_id = Arc::new(AtomicU32::new(HOST_CONN_ID_BASE));
        let mapping_manager = MappingManager::from_initial(
            Role::Host,
            mapping_listeners,
            engine_rx.clone(),
            next_conn_id.clone(),
        );
        let proxy_manager =
            ProxyGatewayManager::from_initial(Role::Host, proxy_listeners, engine_rx, next_conn_id);

        let (cfg_tx, cfg_rx) = watch::channel(config.clone());
        let (stop_tx, stop_rx) = watch::channel(false);
        let supervisor = tokio::spawn(
            HostSupervisor {
                root_dir: config.root_dir.clone(),
                transport_cfg: config.transport.to_transport_config(),
                heartbeat_interval: config.transport.heartbeat_interval(),
                heartbeat_timeout: config.transport.heartbeat_timeout(),
                takeover_quiesce,
                cfg_rx,
                engine_tx,
                stop_rx,
            }
            .run(session),
        );

        Ok(Self {
            cfg: config.clone(),
            cfg_tx,
            mapping_manager,
            proxy_manager,
            stop_tx,
            supervisor,
        })
    }

    /// Reconcile local Host listeners and notify the supervisor to push `ConfigSync` if Peer config changed.
    pub(crate) async fn reconcile(&mut self, new_config: &HostConfig) {
        self.mapping_manager
            .reconcile_mappings(&new_config.mappings)
            .await;
        self.proxy_manager
            .reconcile_gateways(&new_config.host_proxies)
            .await;

        if self.cfg != *new_config {
            self.cfg = new_config.clone();
            self.cfg_tx.send_replace(new_config.clone());
        }
    }

    pub(crate) async fn retry_pending(&mut self) {
        self.mapping_manager.retry_pending().await;
        self.proxy_manager.retry_pending().await;
    }

    pub(crate) async fn shutdown(mut self) {
        self.mapping_manager.shutdown_all().await;
        self.proxy_manager.shutdown_all().await;
        self.stop_tx.send_replace(true);
        let _ = self.supervisor.await;
    }
}

pub(crate) async fn run_host(
    config_path: PathBuf,
    initial_content: String,
    initial_config: HostConfig,
) {
    info!(
        "Loaded Host config (root={}, slots={}): host_proxies={}, peer_proxies={}, mappings={}",
        initial_config.root_dir.display(),
        RING_SLOTS,
        initial_config.host_proxies.len(),
        initial_config.peer_proxies.len(),
        initial_config.mappings.len(),
    );
    for mapping in &initial_config.mappings {
        info!("  mapping: {mapping}");
    }

    let mut runtime = HostRuntime::start_initial(&initial_config)
        .await
        .unwrap_or_else(|e| exit_with_error(&e));

    let mut last_content = initial_content;
    let mut last_config = initial_config.clone();
    let mut last_read_err: Option<String> = None;
    let mut reload_tick = tokio::time::interval(CONFIG_RELOAD_POLL_INTERVAL);
    reload_tick.tick().await;

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);

    loop {
        tokio::select! {
            biased;
            _ = &mut ctrl_c => {
                info!("[Host] Received shutdown signal (Ctrl+C), stopping...");
                break;
            }
            _ = reload_tick.tick() => {
                let path = config_path.clone();
                let read_result = match tokio::task::spawn_blocking(move || std::fs::read_to_string(&path)).await {
                    Ok(res) => res,
                    Err(_) => break,
                };
                let content = match read_result {
                    Ok(c) => {
                        last_read_err = None;
                        c
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if last_read_err.as_deref() != Some(msg.as_str()) {
                            warn!(
                                "[Host] Hot-reload failed to read {}: {}; keeping active config",
                                config_path.display(),
                                msg
                            );
                            last_read_err = Some(msg);
                        }
                        continue;
                    }
                };

                if content == last_content {
                    runtime.retry_pending().await;
                    continue;
                }
                last_content = content;

                match parse_host_config(&last_content) {
                    Ok(new_config) => {
                        if new_config.static_fields_differ(&last_config) {
                            if new_config.static_fields_differ(&initial_config) {
                                warn!("[Host] Detected change in root_dir; restart Host to apply");
                            } else {
                                info!("[Host] root_dir restored to startup value");
                            }
                        }
                        if new_config.transport != last_config.transport {
                            warn!(
                                "[Host] Detected [transport] tuning change; restart Host for full effect"
                            );
                        }
                        runtime.reconcile(&new_config).await;
                        last_config = new_config;
                    }
                    Err(e) => {
                        error!(
                            "[Host] Hot-reload failed to parse {}: {}; keeping active config",
                            config_path.display(),
                            e
                        );
                    }
                }
            }
        }
    }

    runtime.shutdown().await;
    info!("[Host] Stopped cleanly.");
}
