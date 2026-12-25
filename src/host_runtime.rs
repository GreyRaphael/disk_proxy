use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use disk_proxy_lib::config::{HostConfig, ZoneConfig, parse_host_config};
use disk_proxy_lib::disk_session::{
    DiskSession, HeartbeatTracker, PEER_ONLINE, PEER_RECONNECT_REQ, PEER_STOPPING,
};
use disk_proxy_lib::disk_transport::{DiskTransportConfig, TransportMode};
use disk_proxy_lib::listener_manager::{MappingManager, ProxyGatewayManager};
use disk_proxy_lib::protocol::{HOST_CONN_ID_BASE, Role};
use disk_proxy_lib::proxy::{
    MappingSpec, ProxyGatewayConfig, bind_gateway, bind_mapping, process_unhandled_loop,
};
use disk_proxy_lib::tunnel_async::TunnelAsyncEngine;
use log::{error, info, warn};
use tokio::net::TcpListener;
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

/// Derive effective heartbeat publish interval bounded safely below `heartbeat_timeout`.
pub(crate) fn effective_heartbeat_interval(
    configured_interval: Duration,
    heartbeat_timeout: Duration,
) -> Duration {
    configured_interval
        .min(heartbeat_timeout / 3)
        .max(Duration::from_millis(50))
}

/// Live multi-zone online status board backed directly by each zone's `EngineRx`.
struct ZoneStatusBoard<T = Arc<TunnelAsyncEngine>> {
    zones: Arc<Mutex<BTreeMap<String, watch::Receiver<Option<T>>>>>,
}

impl<T> Clone for ZoneStatusBoard<T> {
    fn clone(&self) -> Self {
        Self {
            zones: Arc::clone(&self.zones),
        }
    }
}

impl<T> Default for ZoneStatusBoard<T> {
    fn default() -> Self {
        Self {
            zones: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }
}

impl<T> ZoneStatusBoard<T> {
    fn summary(&self) -> String {
        let zones = self.zones.lock().unwrap_or_else(|e| e.into_inner());
        let total = zones.len();
        if total == 0 {
            return "[Host] Zone status summary (0/0)".to_string();
        }
        let (mut online, mut offline) = (Vec::new(), Vec::new());
        for (name, rx) in zones.iter() {
            if rx.borrow().is_some() {
                online.push(name.as_str());
            } else {
                offline.push(name.as_str());
            }
        }
        let mut parts = Vec::with_capacity(2);
        if !online.is_empty() {
            parts.push(format!("online=[{}]", online.join(", ")));
        }
        if !offline.is_empty() {
            parts.push(format!("offline=[{}]", offline.join(", ")));
        }
        format!(
            "[Host] Zone status summary (online {}/{total}): {}",
            online.len(),
            parts.join(", ")
        )
    }

    fn log_summary(&self) {
        info!("{}", self.summary());
    }

    fn insert(&self, zone: String, engine_rx: watch::Receiver<Option<T>>) {
        self.zones
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(zone, engine_rx);
    }

    fn remove(&self, zone: &str) -> bool {
        self.zones
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(zone)
            .is_some()
    }

    fn clear(&self) {
        self.zones.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// Push `PeerRuntimeConfig` to an online Peer over `MsgType::ConfigSync`.
fn push_config_sync(zone_name: &str, engine: &TunnelAsyncEngine, zone_cfg: &ZoneConfig) {
    let runtime = zone_cfg.to_peer_runtime_config();
    match runtime.encode_json() {
        Ok(bytes) => match engine.send_config_sync(bytes) {
            Ok(()) => info!(
                "[Host][zone:{zone_name}] Pushed ConfigSync: peer_proxies={}, reverse_mappings={}",
                runtime.peer_proxies.len(),
                runtime.reverse_mappings.len()
            ),
            Err(e) => warn!("[Host][zone:{zone_name}] Failed to send ConfigSync: {e}"),
        },
        Err(e) => error!("[Host][zone:{zone_name}] Failed to encode ConfigSync: {e}"),
    }
}

/// Single-zone Host supervisor handling Peer attach detection, clock-skew-immune heartbeat
/// monitoring, `ConfigSync` push, and isolated per-zone takeover/recovery.
struct ZoneSupervisor {
    root_dir: PathBuf,
    namespace: String,
    zone_name: String,
    transport_cfg: DiskTransportConfig,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
    takeover_quiesce: Duration,
    zone_cfg_rx: watch::Receiver<ZoneConfig>,
    engine_tx: watch::Sender<Option<Arc<TunnelAsyncEngine>>>,
    stop_rx: watch::Receiver<bool>,
    status_board: ZoneStatusBoard,
}

enum IdlePeerEvent {
    Online { peer_epoch: u64, hb_seq: u64 },
    NeedsReset(&'static str),
    Stopped,
}

impl ZoneSupervisor {
    fn set_engine(&self, engine: Option<Arc<TunnelAsyncEngine>>, log_summary: bool) {
        self.engine_tx.send_replace(engine);
        if log_summary {
            self.status_board.log_summary();
        }
    }

    async fn mark_session_resetting_blocking(session: DiskSession) {
        let _ = tokio::task::spawn_blocking(move || session.mark_resetting()).await;
    }

    async fn mark_arc_session_resetting_blocking(session: Arc<DiskSession>) {
        let _ = tokio::task::spawn_blocking(move || session.mark_resetting()).await;
    }

    /// Wait while the zone is offline, keeping the Host heartbeat progressing monotonically until
    /// a Peer publishes `PEER_ONLINE` or requests a reconnect reset.
    async fn wait_for_peer_online(
        &mut self,
        mut session: DiskSession,
        hb_interval: Duration,
        poll_interval: Duration,
    ) -> (Option<DiskSession>, IdlePeerEvent) {
        let mut last_hb = Instant::now();
        // Publish an immediate heartbeat bump (seq 1 -> 2) so a waiting Peer's HeartbeatTracker
        // can confirm live progression without waiting a full heartbeat_interval.
        let touch_handle = tokio::task::spawn_blocking(move || {
            let res = session.touch_host_heartbeat();
            (session, res)
        });
        let (s_back, init_res) = match touch_handle.await {
            Ok(pair) => pair,
            Err(e) => {
                error!(
                    "[Host][zone:{}] Initial host heartbeat task panicked: {e}",
                    self.zone_name
                );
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
            warn!(
                "[Host][zone:{}] Transient initial host heartbeat write error: {err}",
                self.zone_name
            );
        }

        loop {
            tokio::select! {
                biased;
                _ = wait_stopped(&mut self.stop_rx) => {
                    info!(
                        "[Host][zone:{}] Stop signal received while idle; marking STATUS_RESETTING",
                        self.zone_name
                    );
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
                    error!(
                        "[Host][zone:{}] Idle supervisor poll task panicked: {e}",
                        self.zone_name
                    );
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
                    warn!(
                        "[Host][zone:{}] Transient host heartbeat write error: {err}",
                        self.zone_name
                    );
                }
            }

            match peer_res {
                Ok(Some(peer_hb)) => {
                    if peer_hb.session_gen != expected_gen {
                        warn!(
                            "[Host][zone:{}] Detected straggler peer heartbeat (gen={}, expected={expected_gen}); resetting zone",
                            self.zone_name, peer_hb.session_gen
                        );
                        return (
                            Some(session),
                            IdlePeerEvent::NeedsReset("straggler peer heartbeat generation mismatch"),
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
                                "[Host][zone:{}] Detected PEER_RECONNECT_REQ (epoch={}); resetting zone to next generation",
                                self.zone_name, peer_hb.peer_epoch
                            );
                            return (
                                Some(session),
                                IdlePeerEvent::NeedsReset("PEER_RECONNECT_REQ"),
                            );
                        }
                        PEER_STOPPING => {
                            info!(
                                "[Host][zone:{}] Detected stale PEER_STOPPING; resetting zone to next generation",
                                self.zone_name
                            );
                            return (Some(session), IdlePeerEvent::NeedsReset("PEER_STOPPING"));
                        }
                        _ => {}
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    warn!(
                        "[Host][zone:{}] Transient peer heartbeat read error while idle: {err}",
                        self.zone_name
                    );
                }
            }
        }
    }

    async fn run(mut self, mut session: DiskSession) {
        let hb_interval =
            effective_heartbeat_interval(self.heartbeat_interval, self.heartbeat_timeout);
        let poll_interval = self
            .transport_cfg
            .idle_poll_interval
            .clamp(MIN_SUPERVISOR_POLL, MAX_SUPERVISOR_POLL);

        loop {
            // Phase A: Wait for Peer to come online while publishing Host heartbeats.
            let (maybe_session, event) = self
                .wait_for_peer_online(session, hb_interval, poll_interval)
                .await;

            let (active_session, active_epoch, initial_peer_hb_seq) = match event {
                IdlePeerEvent::Stopped => return,
                IdlePeerEvent::NeedsReset(reason) => {
                    info!(
                        "[Host][zone:{}] Resetting idle zone ({reason})",
                        self.zone_name
                    );
                    if let Some(old) = maybe_session {
                        Self::mark_session_resetting_blocking(old).await;
                    }
                    match reset_host_session(
                        &self.root_dir,
                        &self.namespace,
                        &self.zone_name,
                        self.takeover_quiesce,
                        self.transport_cfg.mode,
                        self.transport_cfg.ctrl_slots,
                        self.transport_cfg.data_slots,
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
                "[Host][zone:{}] Peer came online (gen={active_gen}, epoch={active_epoch}); starting tunnel engine",
                self.zone_name
            );

            // Phase B: Start TunnelAsyncEngine, expose it to listeners, and push ConfigSync.
            let (engine, unhandled_rx) =
                TunnelAsyncEngine::new(active_session, self.transport_cfg.clone());
            self.set_engine(Some(engine.clone()), true);

            let mut last_pushed_runtime = {
                let cfg = self.zone_cfg_rx.borrow_and_update().clone();
                push_config_sync(&self.zone_name, &engine, &cfg);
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
                        warn!(
                            "[Host][zone:{}] Tunnel engine exited (gen={active_gen}); resetting zone",
                            self.zone_name
                        );
                        break;
                    }
                    changed = self.zone_cfg_rx.changed() => {
                        if changed.is_ok() {
                            let cfg = self.zone_cfg_rx.borrow_and_update().clone();
                            let next_runtime = cfg.to_peer_runtime_config();
                            if next_runtime != last_pushed_runtime {
                                push_config_sync(&self.zone_name, &engine, &cfg);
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
                                    error!(
                                        "[Host][zone:{}] Online heartbeat poll task panicked: {e}",
                                        self.zone_name
                                    );
                                    break;
                                }
                            }
                        };

                        if need_hb {
                            last_host_hb = Instant::now();
                            if let Some(Err(err)) = hb_res {
                                if err.kind() == io::ErrorKind::BrokenPipe {
                                    warn!(
                                        "[Host][zone:{}] Host session invalidated (gen={active_gen}); resetting zone",
                                        self.zone_name
                                    );
                                    break;
                                }
                                warn!(
                                    "[Host][zone:{}] Transient host heartbeat write error: {err}",
                                    self.zone_name
                                );
                            }
                        }

                        let now = Instant::now();
                        match peer_res {
                            Ok(Some(peer_hb)) => {
                                if peer_hb.session_gen != active_gen {
                                    warn!(
                                        "[Host][zone:{}] Peer heartbeat gen mismatch (got={}, expected={active_gen}); resetting zone",
                                        self.zone_name, peer_hb.session_gen
                                    );
                                    break;
                                }
                                if peer_hb.status == PEER_STOPPING {
                                    info!(
                                        "[Host][zone:{}] Peer gracefully stopped; resetting zone",
                                        self.zone_name
                                    );
                                    break;
                                }
                                if peer_hb.status == PEER_RECONNECT_REQ
                                    || peer_hb.peer_epoch != active_epoch
                                {
                                    info!(
                                        "[Host][zone:{}] Peer fast-reconnected (old_epoch={active_epoch}, new_epoch={}, status={}); resetting zone",
                                        self.zone_name, peer_hb.peer_epoch, peer_hb.status
                                    );
                                    break;
                                }
                                peer_tracker.observe(peer_hb.session_gen, peer_hb.hb_seq, now);
                                if !peer_tracker.is_alive(now) {
                                    warn!(
                                        "[Host][zone:{}] Peer heartbeat stalled (>{:?}, last_seq={:?}); resetting zone",
                                        self.zone_name,
                                        self.heartbeat_timeout,
                                        peer_tracker.last_seq()
                                    );
                                    break;
                                }
                            }
                            Ok(None) => {
                                if !peer_tracker.is_alive(now) {
                                    warn!(
                                        "[Host][zone:{}] Peer heartbeat file missing beyond timeout ({:?}); resetting zone",
                                        self.zone_name, self.heartbeat_timeout
                                    );
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!(
                                    "[Host][zone:{}] Transient peer heartbeat read error: {err}",
                                    self.zone_name
                                );
                                if !peer_tracker.is_alive(now) {
                                    warn!(
                                        "[Host][zone:{}] Peer heartbeat timed out after read errors; resetting zone",
                                        self.zone_name
                                    );
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            // Phase D: Tear down current generation engine and mark STATUS_RESETTING on disk.
            self.set_engine(None, !stop_requested);
            let session_ref = Arc::clone(engine.session());
            engine.shutdown_all_conns();
            Self::mark_arc_session_resetting_blocking(session_ref).await;
            drop(unhandled_fut);
            drop(engine);

            if stop_requested {
                info!("[Host][zone:{}] Zone supervisor stopped", self.zone_name);
                return;
            }

            // Phase E: Re-initialize next clean generation and wait for next Peer attach.
            match reset_host_session(
                &self.root_dir,
                &self.namespace,
                &self.zone_name,
                self.takeover_quiesce,
                self.transport_cfg.mode,
                self.transport_cfg.ctrl_slots,
                self.transport_cfg.data_slots,
                &mut self.stop_rx,
            )
            .await
            {
                Some(fresh) => session = fresh,
                None => return,
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn reset_host_session(
    root_dir: &Path,
    namespace: &str,
    zone_name: &str,
    takeover_quiesce: Duration,
    mode: TransportMode,
    ctrl_slots: usize,
    data_slots: usize,
    stop_rx: &mut watch::Receiver<bool>,
) -> Option<DiskSession> {
    loop {
        if *stop_rx.borrow() {
            return None;
        }
        let root = root_dir.to_path_buf();
        let ns = namespace.to_string();
        let z = zone_name.to_string();
        let handle = tokio::task::spawn_blocking(move || {
            DiskSession::new_host_with_mode(
                &root,
                &ns,
                &z,
                takeover_quiesce,
                mode,
                ctrl_slots,
                data_slots,
            )
        });
        let res = tokio::select! {
            biased;
            _ = wait_stopped(stop_rx) => return None,
            r = handle => r,
        };
        match res {
            Ok(Ok(session)) => {
                info!(
                    "[Host][zone:{zone_name}] Disk session reset ready (mode={}, gen={}); waiting for Peer",
                    session.mode(),
                    session.session_gen
                );
                return Some(session);
            }
            Ok(Err(e)) => {
                error!(
                    "[Host][zone:{zone_name}] Failed to reset Host disk session: {e}; retrying in 1s"
                );
            }
            Err(e) => {
                error!("[Host][zone:{zone_name}] spawn_blocking reset_host_session panicked: {e}");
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

struct HostZoneHandle {
    cfg: ZoneConfig,
    zone_cfg_tx: watch::Sender<ZoneConfig>,
    mapping_manager: MappingManager,
    proxy_manager: ProxyGatewayManager,
    stop_tx: watch::Sender<bool>,
    supervisor: tokio::task::JoinHandle<()>,
}

impl HostZoneHandle {
    async fn shutdown(mut self) {
        self.mapping_manager.shutdown_all().await;
        self.proxy_manager.shutdown_all().await;
        self.stop_tx.send_replace(true);
        let _ = self.supervisor.await;
    }
}

/// Manages all zones in a single Host process (startup bind, hot-reload reconcile, graceful shutdown).
pub(crate) struct HostZoneManager {
    root_dir: PathBuf,
    namespace: String,
    transport_cfg: DiskTransportConfig,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
    takeover_quiesce: Duration,
    zones: BTreeMap<String, HostZoneHandle>,
    status_board: ZoneStatusBoard,
}

impl HostZoneManager {
    /// Strict startup initialization: bind all Host TCP listeners first, then initialize all
    /// zone `DiskSession`s on `spawn_blocking` and launch supervisors.
    pub(crate) async fn start_initial(config: &HostConfig) -> Result<Self, String> {
        type BoundZone<'a> = (
            &'a ZoneConfig,
            Vec<(String, TcpListener, MappingSpec)>,
            Vec<(String, TcpListener, ProxyGatewayConfig)>,
        );

        let mut bound_zones: Vec<BoundZone<'_>> = Vec::with_capacity(config.zones.len());
        for zone in config.zones.values() {
            let mut mapping_listeners = Vec::new();
            for (listen_key, spec) in zone.mappings.iter().filter_map(|m| m.for_role(Role::Host)) {
                let listener = bind_mapping(&listen_key).await.map_err(|e| {
                    format!(
                        "[Host][zone:{}] Failed to bind mapping {listen_key}: {e}",
                        zone.name
                    )
                })?;
                info!(
                    "[Host][zone:{}] Listening mapping: {listen_key} -> {}",
                    zone.name, spec.target_addr
                );
                mapping_listeners.push((listen_key, listener, spec));
            }

            let mut proxy_listeners = Vec::new();
            for proxy_cfg in &zone.host_proxies {
                let listener = bind_gateway(proxy_cfg).await.map_err(|e| {
                    format!(
                        "[Host][zone:{}] Failed to bind proxy gateway {}: {e}",
                        zone.name, proxy_cfg.bind_addr
                    )
                })?;
                info!(
                    "[Host][zone:{}] Listening proxy gateway: {} on {}",
                    zone.name, proxy_cfg.protocol, proxy_cfg.bind_addr
                );
                let key = proxy_cfg.bind_addr.to_ascii_lowercase();
                proxy_listeners.push((key, listener, proxy_cfg.clone()));
            }
            bound_zones.push((zone, mapping_listeners, proxy_listeners));
        }

        let takeover_quiesce = config.transport.takeover_quiesce();
        let mode = config.transport.mode;
        let ctrl_slots = config.transport.ctrl_slots;
        let data_slots = config.transport.data_slots;
        let mut sessions = Vec::with_capacity(bound_zones.len());
        for (zone, _, _) in &bound_zones {
            let root = config.root_dir.clone();
            let ns = config.namespace.clone();
            let z = zone.name.clone();
            let session = tokio::task::spawn_blocking(move || {
                DiskSession::new_host_with_mode(
                    &root,
                    &ns,
                    &z,
                    takeover_quiesce,
                    mode,
                    ctrl_slots,
                    data_slots,
                )
            })
            .await
            .map_err(|e| {
                format!(
                    "[Host][zone:{}] Host session init task panicked: {e}",
                    zone.name
                )
            })?
            .map_err(|e| {
                format!(
                    "[Host][zone:{}] Failed to initialize Host disk session: {e}",
                    zone.name
                )
            })?;
            sessions.push(session);
        }

        let status_board = ZoneStatusBoard::default();
        let mut prepared = Vec::with_capacity(bound_zones.len());
        for (bound, session) in bound_zones.into_iter().zip(sessions) {
            let (engine_tx, engine_rx) = watch::channel(None);
            status_board.insert(bound.0.name.clone(), engine_rx.clone());
            prepared.push((bound, session, engine_tx, engine_rx));
        }
        status_board.log_summary();

        let mut manager = Self {
            root_dir: config.root_dir.clone(),
            namespace: config.namespace.clone(),
            transport_cfg: config.transport.to_transport_config(),
            heartbeat_interval: config.transport.heartbeat_interval(),
            heartbeat_timeout: config.transport.heartbeat_timeout(),
            takeover_quiesce,
            zones: BTreeMap::new(),
            status_board,
        };

        for ((zone, mapping_listeners, proxy_listeners), session, engine_tx, engine_rx) in prepared
        {
            let next_conn_id = Arc::new(AtomicU32::new(HOST_CONN_ID_BASE));
            let mapping_manager = MappingManager::from_initial(
                Role::Host,
                zone.name.clone(),
                mapping_listeners,
                engine_rx.clone(),
                next_conn_id.clone(),
            );
            let proxy_manager = ProxyGatewayManager::from_initial(
                Role::Host,
                zone.name.clone(),
                proxy_listeners,
                engine_rx,
                next_conn_id,
            );
            let handle = manager.spawn_zone_handle(
                zone,
                session,
                engine_tx,
                mapping_manager,
                proxy_manager,
            );
            manager.zones.insert(zone.name.clone(), handle);
        }

        Ok(manager)
    }

    fn spawn_zone_handle(
        &self,
        zone: &ZoneConfig,
        session: DiskSession,
        engine_tx: watch::Sender<Option<Arc<TunnelAsyncEngine>>>,
        mapping_manager: MappingManager,
        proxy_manager: ProxyGatewayManager,
    ) -> HostZoneHandle {
        let (zone_cfg_tx, zone_cfg_rx) = watch::channel(zone.clone());
        let (stop_tx, stop_rx) = watch::channel(false);
        let supervisor = tokio::spawn(
            ZoneSupervisor {
                root_dir: self.root_dir.clone(),
                namespace: self.namespace.clone(),
                zone_name: zone.name.clone(),
                transport_cfg: self.transport_cfg.clone(),
                heartbeat_interval: self.heartbeat_interval,
                heartbeat_timeout: self.heartbeat_timeout,
                takeover_quiesce: self.takeover_quiesce,
                zone_cfg_rx,
                engine_tx,
                stop_rx,
                status_board: self.status_board.clone(),
            }
            .run(session),
        );

        HostZoneHandle {
            cfg: zone.clone(),
            zone_cfg_tx,
            mapping_manager,
            proxy_manager,
            stop_tx,
            supervisor,
        }
    }

    /// Hot-reload all zones: remove deleted zones first (freeing ports), update existing zones
    /// (and push `ConfigSync`), then start newly added zones.
    pub(crate) async fn reconcile(&mut self, new_config: &HostConfig) {
        // 1. Remove deleted zones.
        let removed_names: Vec<String> = self
            .zones
            .keys()
            .filter(|name| !new_config.zones.contains_key(*name))
            .cloned()
            .collect();
        for name in removed_names {
            if let Some(handle) = self.zones.remove(&name) {
                info!("[Host][zone:{name}] Hot-reload removing zone and releasing listeners");
                handle.shutdown().await;
                if self.status_board.remove(&name) {
                    self.status_board.log_summary();
                }
            }
        }

        // 2. Update existing zones in-place.
        for (name, new_zone) in &new_config.zones {
            let Some(handle) = self.zones.get_mut(name) else {
                continue;
            };
            handle
                .mapping_manager
                .reconcile_mappings(&new_zone.mappings)
                .await;
            handle
                .proxy_manager
                .reconcile_gateways(&new_zone.host_proxies)
                .await;

            if handle.cfg != *new_zone {
                handle.cfg = new_zone.clone();
                handle.zone_cfg_tx.send_replace(new_zone.clone());
            }
        }

        // 3. Start newly added zones.
        for (name, new_zone) in &new_config.zones {
            if self.zones.contains_key(name) {
                continue;
            }
            let root = self.root_dir.clone();
            let ns = self.namespace.clone();
            let z = new_zone.name.clone();
            let quiesce = self.takeover_quiesce;
            let mode = self.transport_cfg.mode;
            let ctrl_slots = self.transport_cfg.ctrl_slots;
            let data_slots = self.transport_cfg.data_slots;
            let session = match tokio::task::spawn_blocking(move || {
                DiskSession::new_host_with_mode(
                    &root,
                    &ns,
                    &z,
                    quiesce,
                    mode,
                    ctrl_slots,
                    data_slots,
                )
            })
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    error!(
                        "[Host][zone:{name}] Hot-reload failed to initialize disk session, skipping zone: {e}"
                    );
                    continue;
                }
                Err(e) => {
                    error!("[Host][zone:{name}] Hot-reload session init task panicked: {e}");
                    continue;
                }
            };

            info!("[Host][zone:{name}] Hot-reload adding zone");
            let (engine_tx, engine_rx) = watch::channel(None);
            let next_conn_id = Arc::new(AtomicU32::new(HOST_CONN_ID_BASE));
            let mut mapping_manager = MappingManager::empty(
                Role::Host,
                new_zone.name.clone(),
                engine_rx.clone(),
                next_conn_id.clone(),
            );
            mapping_manager.reconcile_mappings(&new_zone.mappings).await;
            let mut proxy_manager = ProxyGatewayManager::empty(
                Role::Host,
                new_zone.name.clone(),
                engine_rx,
                next_conn_id,
            );
            proxy_manager
                .reconcile_gateways(&new_zone.host_proxies)
                .await;
            self.status_board
                .insert(new_zone.name.clone(), engine_tx.subscribe());
            self.status_board.log_summary();
            let handle = self.spawn_zone_handle(
                new_zone,
                session,
                engine_tx,
                mapping_manager,
                proxy_manager,
            );
            self.zones.insert(name.clone(), handle);
        }
    }

    pub(crate) async fn retry_pending(&mut self) {
        for handle in self.zones.values_mut() {
            handle.mapping_manager.retry_pending().await;
            handle.proxy_manager.retry_pending().await;
        }
    }

    pub(crate) async fn shutdown(&mut self) {
        self.status_board.clear();
        let handles: Vec<HostZoneHandle> = std::mem::take(&mut self.zones).into_values().collect();
        for handle in handles {
            handle.shutdown().await;
        }
    }
}

pub(crate) async fn run_host(
    config_path: PathBuf,
    initial_content: String,
    initial_config: HostConfig,
) {
    info!(
        "Loaded Host config (root={}, namespace={}, mode={}, ctrl_slots={}, data_slots={}), {} zone(s): {:?}",
        initial_config.root_dir.display(),
        initial_config.namespace,
        initial_config.transport.mode,
        initial_config.transport.ctrl_slots,
        initial_config.transport.data_slots,
        initial_config.zones.len(),
        initial_config.zones.keys().collect::<Vec<_>>()
    );
    for zone in initial_config.zones.values() {
        info!(
            "  [zone:{}] host_proxies={}, peer_proxies={}, mappings={}",
            zone.name,
            zone.host_proxies.len(),
            zone.peer_proxies.len(),
            zone.mappings.len()
        );
        for mapping in &zone.mappings {
            info!("    {mapping}");
        }
    }

    let mut manager = HostZoneManager::start_initial(&initial_config)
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
                info!("[Host] Received shutdown signal (Ctrl+C), stopping all zones...");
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
                    manager.retry_pending().await;
                    continue;
                }
                last_content = content;

                match parse_host_config(&last_content) {
                    Ok(new_config) => {
                        if new_config.static_fields_differ(&last_config) {
                            if new_config.static_fields_differ(&initial_config) {
                                warn!(
                                    "[Host] Detected change in root_dir or namespace; restart Host to apply"
                                );
                            } else {
                                info!("[Host] Global root_dir/namespace restored to startup values");
                            }
                        }
                        if new_config
                            .transport
                            .layout_fields_differ(&last_config.transport)
                        {
                            if new_config
                                .transport
                                .layout_fields_differ(&initial_config.transport)
                            {
                                warn!(
                                    "[Host] Detected change in transport layout (mode={}, ctrl_slots={}, data_slots={}); restart Host to apply (active: mode={}, ctrl_slots={}, data_slots={})",
                                    new_config.transport.mode,
                                    new_config.transport.ctrl_slots,
                                    new_config.transport.data_slots,
                                    initial_config.transport.mode,
                                    initial_config.transport.ctrl_slots,
                                    initial_config.transport.data_slots,
                                );
                            } else {
                                info!(
                                    "[Host] Transport layout (mode/ctrl_slots/data_slots) restored to startup values"
                                );
                            }
                        } else if new_config.transport != last_config.transport {
                            warn!(
                                "[Host] Detected [transport] tuning change; restart Host for full effect"
                            );
                        }
                        manager.reconcile(&new_config).await;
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

    manager.shutdown().await;
    info!("[Host] All zones stopped cleanly.");
}
