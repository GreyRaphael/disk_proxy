use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;

use log::{error, info};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::config::MappingEntry;
use crate::protocol::Role;
use crate::proxy::{
    EngineRx, MappingSpec, ProxyGatewayConfig, bind_gateway, bind_mapping,
    serve_gateway_reloadable, serve_mapping_reloadable,
};

/// 端口冲突类错误允许在后续轮询中自动重试（Windows 上部分端口占用/保留段冲突可能返回 PermissionDenied）。
/// DNS 解析失败（InvalidInput）或本机无此地址（AddrNotAvailable）等非端口冲突错误不自动重试。
fn is_retryable_bind_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
    )
}

/// 单次监听器热重载调谐结果统计。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ReconcileSummary {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    pub failed: usize,
}

/// 抽象映射监听与代理网关监听之间的最小差异：绑定方式、任务派生与日志描述。
pub trait ManagedListener: Sized + 'static {
    type Config: Clone + PartialEq + Send + Sync + 'static;

    const LABEL: &'static str;

    fn bind(
        key: &str,
        cfg: &Self::Config,
    ) -> impl Future<Output = std::io::Result<TcpListener>> + Send;

    fn spawn(
        listener: TcpListener,
        cfg_rx: watch::Receiver<Self::Config>,
        engine_rx: EngineRx,
        next_conn_id: Arc<AtomicU32>,
        role: Role,
    ) -> tokio::task::JoinHandle<()>;

    fn describe(key: &str, cfg: &Self::Config) -> String;
}

struct ActiveListener<C> {
    cfg_tx: watch::Sender<C>,
    handle: tokio::task::JoinHandle<()>,
}

/// 通用热重载监听器管理器：统一处理增/删/原地热更新、端口冲突退避重试与优雅停机释放。
pub struct ListenerManager<K: ManagedListener> {
    role: Role,
    zone: String,
    engine_rx: EngineRx,
    next_conn_id: Arc<AtomicU32>,
    active: HashMap<String, ActiveListener<K::Config>>,
    pending_binds: HashMap<String, (K::Config, String)>,
}

impl<K: ManagedListener> ListenerManager<K> {
    /// 创建一个不含任何初始监听器的管理器。
    pub fn empty(
        role: Role,
        zone: String,
        engine_rx: EngineRx,
        next_conn_id: Arc<AtomicU32>,
    ) -> Self {
        Self {
            role,
            zone,
            engine_rx,
            next_conn_id,
            active: HashMap::new(),
            pending_binds: HashMap::new(),
        }
    }

    /// 用已提前绑定好的监听器集合初始化管理器。
    pub fn from_initial(
        role: Role,
        zone: String,
        initial_listeners: Vec<(String, TcpListener, K::Config)>,
        engine_rx: EngineRx,
        next_conn_id: Arc<AtomicU32>,
    ) -> Self {
        let mut manager = Self::empty(role, zone, engine_rx, next_conn_id);
        for (key, listener, cfg) in initial_listeners {
            manager.spawn_listener(key, listener, cfg);
        }
        manager
    }

    /// 当前正在服务的活跃监听器数量。
    pub fn active_count(&self) -> usize {
        self.active.len()
    }

    /// 当前因端口冲突等待自动重试绑定的监听器数量。
    pub fn pending_count(&self) -> usize {
        self.pending_binds.len()
    }

    fn spawn_listener(&mut self, key: String, listener: TcpListener, cfg: K::Config) {
        let (cfg_tx, cfg_rx) = watch::channel(cfg);
        let handle = K::spawn(
            listener,
            cfg_rx,
            self.engine_rx.clone(),
            self.next_conn_id.clone(),
            self.role,
        );
        self.active.insert(key, ActiveListener { cfg_tx, handle });
    }

    async fn try_bind(&mut self, key: String, cfg: K::Config, prev_msg: Option<&str>) -> bool {
        match K::bind(&key, &cfg).await {
            Ok(listener) => {
                info!(
                    "[{}][zone:{}] 热重载{}{}: {}",
                    self.role,
                    self.zone,
                    if prev_msg.is_some() {
                        "重试绑定"
                    } else {
                        "新增"
                    },
                    K::LABEL,
                    K::describe(&key, &cfg)
                );
                self.spawn_listener(key, listener, cfg);
                true
            }
            Err(e) => {
                let msg = e.to_string();
                if is_retryable_bind_error(&e) {
                    if prev_msg != Some(msg.as_str()) {
                        error!(
                            "[{}][zone:{}] 无法绑定{} {}: {}（端口释放后将自动重试）",
                            self.role,
                            self.zone,
                            K::LABEL,
                            key,
                            msg
                        );
                    }
                    self.pending_binds.insert(key, (cfg, msg));
                } else {
                    error!(
                        "[{}][zone:{}] 无法绑定{} {}: {}（请修正配置后保存）",
                        self.role,
                        self.zone,
                        K::LABEL,
                        key,
                        msg
                    );
                }
                false
            }
        }
    }

    /// 将当前活跃监听器集合调谐至目标配置 `desired`：原地更新变更项、移除多余项并绑定新增项。
    pub async fn reconcile(&mut self, desired: HashMap<String, K::Config>) -> ReconcileSummary {
        let mut summary = ReconcileSummary::default();

        for (key, active) in &self.active {
            if let Some(new_cfg) = desired.get(key)
                && *active.cfg_tx.borrow() != *new_cfg
            {
                info!(
                    "[{}][zone:{}] 热重载更新{}: {}",
                    self.role,
                    self.zone,
                    K::LABEL,
                    K::describe(key, new_cfg)
                );
                active.cfg_tx.send_replace(new_cfg.clone());
                summary.updated += 1;
            }
        }

        let to_remove: Vec<String> = self
            .active
            .keys()
            .filter(|k| !desired.contains_key(*k))
            .cloned()
            .collect();
        for key in to_remove {
            if let Some(ActiveListener { cfg_tx, handle }) = self.active.remove(&key) {
                drop(cfg_tx);
                let _ = handle.await;
                info!(
                    "[{}][zone:{}] 热重载移除{}: {}",
                    self.role,
                    self.zone,
                    K::LABEL,
                    key
                );
                summary.removed += 1;
            }
        }
        self.pending_binds.retain(|k, _| desired.contains_key(k));

        for (key, cfg) in desired {
            if self.active.contains_key(&key) {
                continue;
            }
            let prev_msg = self.pending_binds.remove(&key).map(|(_, msg)| msg);
            if self.try_bind(key, cfg, prev_msg.as_deref()).await {
                summary.added += 1;
            } else {
                summary.failed += 1;
            }
        }

        summary
    }

    /// 重试所有因端口冲突暂挂的监听绑定，返回本次成功恢复的数量。
    pub async fn retry_pending(&mut self) -> usize {
        let mut recovered = 0;
        for (key, (cfg, prev_msg)) in std::mem::take(&mut self.pending_binds) {
            if self.try_bind(key, cfg, Some(&prev_msg)).await {
                recovered += 1;
            }
        }
        recovered
    }

    /// 优雅停止全部活跃监听器并等待释放所有端口。
    pub async fn shutdown_all(&mut self) {
        self.pending_binds.clear();
        for (_, ActiveListener { cfg_tx, handle }) in self.active.drain() {
            drop(cfg_tx);
            let _ = handle.await;
        }
    }
}

/// 静态端口映射监听器策略。
pub struct MappingKind;

impl ManagedListener for MappingKind {
    type Config = MappingSpec;

    const LABEL: &'static str = "映射监听";

    async fn bind(key: &str, _cfg: &Self::Config) -> std::io::Result<TcpListener> {
        bind_mapping(key).await
    }

    fn spawn(
        listener: TcpListener,
        cfg_rx: watch::Receiver<Self::Config>,
        engine_rx: EngineRx,
        next_conn_id: Arc<AtomicU32>,
        _role: Role,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(serve_mapping_reloadable(
            listener,
            cfg_rx,
            engine_rx,
            next_conn_id,
        ))
    }

    fn describe(key: &str, cfg: &Self::Config) -> String {
        format!("{key} -> {}", cfg.target_addr)
    }
}

/// 动态代理网关监听器策略（`mixed://`、`http://`、`socks5://`、`socks4://`）。
pub struct ProxyGatewayKind;

impl ManagedListener for ProxyGatewayKind {
    type Config = ProxyGatewayConfig;

    const LABEL: &'static str = "代理网关";

    async fn bind(_key: &str, cfg: &Self::Config) -> std::io::Result<TcpListener> {
        bind_gateway(cfg).await
    }

    fn spawn(
        listener: TcpListener,
        cfg_rx: watch::Receiver<Self::Config>,
        engine_rx: EngineRx,
        next_conn_id: Arc<AtomicU32>,
        role: Role,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(serve_gateway_reloadable(
            listener,
            cfg_rx,
            engine_rx,
            next_conn_id,
            role,
        ))
    }

    fn describe(_key: &str, cfg: &Self::Config) -> String {
        format!("{} on {}", cfg.protocol, cfg.bind_addr)
    }
}

/// 静态端口映射热重载管理器。
pub type MappingManager = ListenerManager<MappingKind>;
/// 动态代理网关热重载管理器。
pub type ProxyGatewayManager = ListenerManager<ProxyGatewayKind>;

impl MappingManager {
    /// 按当前角色筛选并调谐静态端口映射规则。
    pub async fn reconcile_mappings(&mut self, entries: &[MappingEntry]) -> ReconcileSummary {
        let desired: HashMap<String, MappingSpec> = entries
            .iter()
            .filter_map(|mapping| mapping.for_role(self.role))
            .collect();
        self.reconcile(desired).await
    }
}

impl ProxyGatewayManager {
    /// 调谐动态代理网关监听集合。
    pub async fn reconcile_gateways(&mut self, configs: &[ProxyGatewayConfig]) -> ReconcileSummary {
        let desired: HashMap<String, ProxyGatewayConfig> = configs
            .iter()
            .map(|cfg| (cfg.bind_addr.to_ascii_lowercase(), cfg.clone()))
            .collect();
        self.reconcile(desired).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MappingDirection;
    use crate::protocol::{HOST_CONN_ID_BASE, PEER_CONN_ID_BASE};
    use crate::proxy::bind_tcp_listener;

    async fn reserve_free_port() -> u16 {
        let l = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn test_proxy_gateway_manager_reconcile_and_shutdown() {
        let (_tx, eng_rx) = watch::channel(None);
        let mut mgr = ProxyGatewayManager::empty(
            Role::Host,
            "work".to_string(),
            eng_rx,
            Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
        );
        assert_eq!(mgr.active_count(), 0);
        assert_eq!(mgr.pending_count(), 0);

        let p1 = reserve_free_port().await;
        let p2 = reserve_free_port().await;
        let c1 = ProxyGatewayConfig::parse(&format!("socks4://127.0.0.1:{p1}")).unwrap();
        let c2 = ProxyGatewayConfig::parse(&format!("http://127.0.0.1:{p2}")).unwrap();

        let s1 = mgr.reconcile_gateways(std::slice::from_ref(&c1)).await;
        assert_eq!(s1.added, 1);
        assert_eq!(mgr.active_count(), 1);

        // 原地从 socks4:// 热切换为 mixed://，并新增 http:// 端口
        let c1_mixed = ProxyGatewayConfig::parse(&format!("mixed://127.0.0.1:{p1}")).unwrap();
        let s2 = mgr.reconcile_gateways(&[c1_mixed, c2.clone()]).await;
        assert_eq!(s2.updated, 1);
        assert_eq!(s2.added, 1);
        assert_eq!(mgr.active_count(), 2);

        // 移除 p1 后端口立即可重绑
        let s3 = mgr.reconcile_gateways(&[c2]).await;
        assert_eq!(s3.removed, 1);
        assert_eq!(mgr.active_count(), 1);
        assert!(bind_tcp_listener(&format!("127.0.0.1:{p1}")).await.is_ok());

        mgr.shutdown_all().await;
        assert_eq!(mgr.active_count(), 0);
        assert!(bind_tcp_listener(&format!("127.0.0.1:{p2}")).await.is_ok());
    }

    #[tokio::test]
    async fn test_mapping_manager_reconcile_retry_and_shutdown() {
        let (_tx, eng_rx) = watch::channel(None);
        let mut mgr = MappingManager::empty(
            Role::Host,
            "work".to_string(),
            eng_rx,
            Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
        );
        let p1 = reserve_free_port().await;
        let occupied = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let p2 = occupied.local_addr().unwrap().port();

        let m1 = MappingEntry {
            host_addr: format!("127.0.0.1:{p1}"),
            peer_addr: "127.0.0.1:4000".to_string(),
            direction: MappingDirection::HostToPeer,
        };
        let m2 = MappingEntry {
            host_addr: format!("127.0.0.1:{p2}"),
            peer_addr: "127.0.0.1:4001".to_string(),
            direction: MappingDirection::HostToPeer,
        };

        // p2 被外部占用：m1 成功、m2 进入 pending_binds
        let s1 = mgr.reconcile_mappings(&[m1.clone(), m2.clone()]).await;
        assert_eq!(s1.added, 1);
        assert_eq!(s1.failed, 1);
        assert_eq!(mgr.active_count(), 1);
        assert_eq!(mgr.pending_count(), 1);

        // 释放 p2 后，retry_pending 应自动绑定恢复
        drop(occupied);
        assert_eq!(mgr.retry_pending().await, 1);
        assert_eq!(mgr.active_count(), 2);
        assert_eq!(mgr.pending_count(), 0);

        // 原地更新 m1 的目标地址，同时移除 m2
        let m1_updated = MappingEntry {
            peer_addr: "127.0.0.1:5000".to_string(),
            ..m1
        };
        let s2 = mgr.reconcile_mappings(&[m1_updated]).await;
        assert_eq!(s2.updated, 1);
        assert_eq!(s2.removed, 1);
        assert_eq!(mgr.active_count(), 1);
        assert!(bind_tcp_listener(&format!("127.0.0.1:{p2}")).await.is_ok());

        mgr.shutdown_all().await;
        assert_eq!(mgr.active_count(), 0);
        assert!(bind_tcp_listener(&format!("127.0.0.1:{p1}")).await.is_ok());
    }

    #[tokio::test]
    async fn test_from_initial_and_peer_direction_filtering() {
        let (_tx, eng_rx) = watch::channel(None);
        let initial_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let p_init = initial_listener.local_addr().unwrap().port();
        let init_key = format!("127.0.0.1:{p_init}");

        let mut mgr = MappingManager::from_initial(
            Role::Peer,
            "dev".to_string(),
            vec![(
                init_key.clone(),
                initial_listener,
                MappingSpec {
                    target_addr: "127.0.0.1:7000".to_string(),
                    role: Role::Peer,
                },
            )],
            eng_rx,
            Arc::new(AtomicU32::new(PEER_CONN_ID_BASE)),
        );
        assert_eq!(mgr.active_count(), 1);

        let p_rev = reserve_free_port().await;
        let entries = vec![
            // HostToPeer 规则应被 Peer 角色忽略
            MappingEntry {
                host_addr: "127.0.0.1:19999".to_string(),
                peer_addr: "127.0.0.1:4000".to_string(),
                direction: MappingDirection::HostToPeer,
            },
            // PeerToHost 规则被 Peer 角色接管监听
            MappingEntry {
                host_addr: "127.0.0.1:8080".to_string(),
                peer_addr: format!("127.0.0.1:{p_rev}"),
                direction: MappingDirection::PeerToHost,
            },
        ];

        let summary = mgr.reconcile_mappings(&entries).await;
        assert_eq!(summary.added, 1);
        assert_eq!(summary.removed, 1);
        assert_eq!(mgr.active_count(), 1);
        assert!(bind_tcp_listener(&init_key).await.is_ok());

        mgr.shutdown_all().await;
        assert_eq!(mgr.active_count(), 0);
        assert!(
            bind_tcp_listener(&format!("127.0.0.1:{p_rev}"))
                .await
                .is_ok()
        );
    }
}
