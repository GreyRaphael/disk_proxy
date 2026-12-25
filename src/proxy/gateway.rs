use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use log::{debug, warn};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

use super::tunnel::{
    ConnGuard, ConnectFailure, OUTBOUND_CONNECT_TIMEOUT, handle_proxy_stream_with_rx,
    wait_for_connected,
};
use super::{EngineRx, bind_tcp_listener, configure_accepted_stream};
use crate::http_proxy::{
    HttpProxyRequest, handle_http_proxy_handshake, send_http_connect_established,
    send_http_proxy_failure,
};
use crate::protocol::{CloseReason, Frame, MsgType, Role};
use crate::socks::{
    SocksVersion, handle_socks_handshake, send_socks_failure_reply, send_socks_success_reply,
};
use crate::tunnel_async::TunnelAsyncEngine;
use crate::util::validate_host_port;

/// 代理网关支持的监听协议类型（全部无鉴权）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocol {
    Socks4,
    Socks5,
    Http,
    /// 单端口混合模式：通过窥探首字节自动识别 SOCKS4/4a (`0x04`)、SOCKS5 (`0x05`) 与 HTTP/HTTPS 代理。
    Mixed,
}

impl std::fmt::Display for ProxyProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socks4 => f.write_str("SOCKS4"),
            Self::Socks5 => f.write_str("SOCKS5"),
            Self::Http => f.write_str("HTTP"),
            Self::Mixed => f.write_str("MIXED"),
        }
    }
}

/// 代理网关监听配置（由 `mixed://`、`http://`、`socks5://` 或 `socks4://` URL 解析得到，无鉴权）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyGatewayConfig {
    pub protocol: ProxyProtocol,
    pub bind_addr: String,
}

impl ProxyGatewayConfig {
    pub fn parse(url: &str) -> Result<Self, String> {
        let (protocol, rest) = if let Some(r) = url.strip_prefix("mixed://") {
            (ProxyProtocol::Mixed, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (ProxyProtocol::Http, r)
        } else if let Some(r) = url.strip_prefix("socks5://") {
            (ProxyProtocol::Socks5, r)
        } else if let Some(r) = url.strip_prefix("socks4://") {
            (ProxyProtocol::Socks4, r)
        } else {
            return Err(format!(
                "不支持的代理 URL 协议头: {url}，必须以 mixed://、http://、socks5:// 或 socks4:// 开头"
            ));
        };

        let host_port = rest.trim();
        if host_port.contains('@') {
            return Err(format!(
                "代理网关不支持认证凭据，请移除 URL 中的 user:pass@: {url}"
            ));
        }
        if host_port.is_empty() {
            return Err("代理 URL 地址不能为空".to_string());
        }
        validate_host_port(host_port)
            .map_err(|source| format!("代理 URL 地址无效 ({host_port}): {source}"))?;

        Ok(Self {
            protocol,
            bind_addr: host_port.to_string(),
        })
    }
}

/// 绑定代理网关的监听地址。
pub async fn bind_gateway(cfg: &ProxyGatewayConfig) -> std::io::Result<TcpListener> {
    bind_tcp_listener(&cfg.bind_addr).await
}

/// 入站代理（SOCKS4/4a、SOCKS5、HTTP/HTTPS）握手与回包超时：防御连接后长期不发送字节的慢速连接累积句柄。
const GATEWAY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// 对端区离线时处理入站代理握手的快速超时：真实客户端毫秒内即可完成握手并收到合法拒绝码，
/// 空连接探测也能在短时间内关闭，不长期占用句柄。
const OFFLINE_GATEWAY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// 在已绑定的 `listener` 上提供可热更新、可优雅释放端口的统一代理网关（支持 `mixed://`、`http://`、`socks5://`、`socks4://`）：
/// - `cfg_rx` 变更时原地更新协议模式，无需重绑端口、不断存量连接；
/// - `cfg_rx` 发送端被 drop 时立即退出循环并释放监听端口；
/// - 对端区离线（`engine_rx` 为 `None`）时按入站协议回复合法失败响应（SOCKS4 `0x5B` / SOCKS5 `0x04` / HTTP `502`）。
pub async fn serve_gateway_reloadable(
    listener: TcpListener,
    mut cfg_rx: watch::Receiver<ProxyGatewayConfig>,
    engine_rx: EngineRx,
    conn_id_counter: Arc<AtomicU32>,
    role: Role,
) {
    let mut cfg = cfg_rx.borrow_and_update().clone();
    loop {
        tokio::select! {
            biased;
            changed = cfg_rx.changed() => match changed {
                Ok(()) => {
                    cfg = cfg_rx.borrow_and_update().clone();
                }
                Err(_) => return,
            },
            accepted = listener.accept() => match accepted {
                Ok((stream, peer_addr)) => {
                    configure_accepted_stream(&stream);
                    let protocol = cfg.protocol;
                    match engine_rx.borrow().clone() {
                        Some(engine) => {
                            tokio::spawn(handle_gateway_connection(
                                stream,
                                protocol,
                                engine,
                                conn_id_counter.clone(),
                                role,
                            ));
                        }
                        None => {
                            warn!(
                                "[{role} {protocol}] 对端隧道未连通，向 {peer_addr} 回复离线拒绝"
                            );
                            tokio::spawn(reject_offline_gateway_connection(stream, protocol, role));
                        }
                    }
                }
                Err(e) => {
                    warn!("[{role} {}] Accept 异常: {e}", cfg.protocol);
                    tokio::select! {
                        biased;
                        changed = cfg_rx.changed() => match changed {
                            Ok(()) => {
                                cfg = cfg_rx.borrow_and_update().clone();
                            }
                            Err(_) => return,
                        },
                        _ = sleep(Duration::from_millis(100)) => {}
                    }
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolvedProtocol {
    Socks4,
    Socks5,
    Http,
}

async fn resolve_gateway_protocol(
    stream: &TcpStream,
    configured: ProxyProtocol,
    peek_timeout: Duration,
) -> Result<ResolvedProtocol, String> {
    match configured {
        ProxyProtocol::Socks4 => Ok(ResolvedProtocol::Socks4),
        ProxyProtocol::Socks5 => Ok(ResolvedProtocol::Socks5),
        ProxyProtocol::Http => Ok(ResolvedProtocol::Http),
        ProxyProtocol::Mixed => {
            let mut first = [0u8; 1];
            let n = timeout(peek_timeout, stream.peek(&mut first))
                .await
                .map_err(|_| format!("MIXED 协议探测超时 ({peek_timeout:?})"))?
                .map_err(|e| format!("MIXED 协议探测失败: {e}"))?;
            if n == 0 {
                return Err("客户端在发送首个字节前已断开".to_string());
            }
            match first[0] {
                0x04 => Ok(ResolvedProtocol::Socks4),
                0x05 => Ok(ResolvedProtocol::Socks5),
                b if b.is_ascii_alphabetic() => Ok(ResolvedProtocol::Http),
                other => Err(format!("MIXED 端口收到不支持的协议首字节: 0x{other:02X}")),
            }
        }
    }
}

enum GatewayKind {
    Socks(SocksVersion),
    HttpConnect(Vec<u8>),
    HttpPlain(Vec<u8>),
}

async fn perform_gateway_handshake(
    stream: &mut TcpStream,
    protocol: ProxyProtocol,
    handshake_timeout: Duration,
) -> Result<(String, GatewayKind), String> {
    let resolved = resolve_gateway_protocol(stream, protocol, handshake_timeout).await?;
    match resolved {
        ResolvedProtocol::Socks4 => {
            let target =
                handle_socks_handshake(stream, SocksVersion::Socks4, handshake_timeout).await?;
            Ok((target, GatewayKind::Socks(SocksVersion::Socks4)))
        }
        ResolvedProtocol::Socks5 => {
            let target =
                handle_socks_handshake(stream, SocksVersion::Socks5, handshake_timeout).await?;
            Ok((target, GatewayKind::Socks(SocksVersion::Socks5)))
        }
        ResolvedProtocol::Http => {
            match handle_http_proxy_handshake(stream, handshake_timeout).await? {
                HttpProxyRequest::Connect {
                    target_addr,
                    trailing,
                } => Ok((target_addr, GatewayKind::HttpConnect(trailing))),
                HttpProxyRequest::Plain {
                    target_addr,
                    rewritten_request,
                } => Ok((target_addr, GatewayKind::HttpPlain(rewritten_request))),
            }
        }
    }
}

async fn send_gateway_failure(
    stream: &mut TcpStream,
    kind: &GatewayKind,
    reason: CloseReason,
) -> std::io::Result<()> {
    match kind {
        GatewayKind::Socks(ver) => send_socks_failure_reply(stream, *ver, reason).await,
        GatewayKind::HttpConnect(_) | GatewayKind::HttpPlain(_) => {
            send_http_proxy_failure(stream, reason).await
        }
    }
}

/// 对端离线时按入站协议完成握手并回复标准失败响应（SOCKS4 `0x5B` / SOCKS5 `0x04` / HTTP `502`）。
async fn reject_offline_gateway_connection(
    mut stream: TcpStream,
    protocol: ProxyProtocol,
    role: Role,
) {
    if let Ok((_target, kind)) =
        perform_gateway_handshake(&mut stream, protocol, OFFLINE_GATEWAY_HANDSHAKE_TIMEOUT).await
    {
        let _ = timeout(
            OFFLINE_GATEWAY_HANDSHAKE_TIMEOUT,
            send_gateway_failure(&mut stream, &kind, CloseReason::Unreachable),
        )
        .await;
    } else {
        debug!("[{role} {protocol}] 离线连接握手未完成，直接关闭");
    }
}

/// 握手成功回复失败的来源区分。
enum ReplyFailure {
    Cancelled,
    Io(String),
}

/// 向客户端发送建连成功响应（仅 SOCKS / HTTP CONNECT 需要；明文 HTTP 直接跳过）。
///
/// 返回 `Some(guard)` 表示可继续进入隧道转发；返回 `None` 时已在内部完成 `guard` 清理与必要的失败回包。
async fn send_gateway_established(
    stream: &mut TcpStream,
    kind: &GatewayKind,
    mut guard: ConnGuard,
    role: Role,
    protocol: ProxyProtocol,
) -> Option<ConnGuard> {
    let conn_id = guard.conn_id;
    let label = match kind {
        GatewayKind::Socks(_) => "SOCKS",
        GatewayKind::HttpConnect(_) => "HTTP CONNECT",
        GatewayKind::HttpPlain(_) => return Some(guard),
    };
    let reply = tokio::select! {
        biased;
        _ = guard.engine.cancelled_or_conn(conn_id) => Err(ReplyFailure::Cancelled),
        result = timeout(GATEWAY_HANDSHAKE_TIMEOUT, async {
            match kind {
                GatewayKind::Socks(ver) => send_socks_success_reply(stream, *ver).await,
                GatewayKind::HttpConnect(_) => send_http_connect_established(stream).await,
                GatewayKind::HttpPlain(_) => unreachable!(),
            }
        }) => match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(ReplyFailure::Io(e.to_string())),
            Err(_) => Err(ReplyFailure::Io(format!("{label} 成功回复超时"))),
        },
    };
    match reply {
        Ok(()) => Some(guard),
        Err(ReplyFailure::Cancelled) => {
            warn!(
                "[{role} {protocol}] {label} 成功回复失败 conn_id={conn_id}: 隧道连接或引擎已取消"
            );
            guard.disarm_close();
            drop(guard);
            let _ = timeout(
                GATEWAY_HANDSHAKE_TIMEOUT,
                send_gateway_failure(stream, kind, CloseReason::GeneralFailure),
            )
            .await;
            None
        }
        Err(ReplyFailure::Io(e)) => {
            warn!("[{role} {protocol}] {label} 成功回复失败 conn_id={conn_id}: {e}");
            drop(guard);
            None
        }
    }
}

async fn handle_gateway_connection(
    mut stream: TcpStream,
    protocol: ProxyProtocol,
    engine: Arc<TunnelAsyncEngine>,
    conn_id_counter: Arc<AtomicU32>,
    role: Role,
) {
    let (target_addr, kind) = tokio::select! {
        biased;
        _ = engine.cancelled() => return,
        result = perform_gateway_handshake(&mut stream, protocol, GATEWAY_HANDSHAKE_TIMEOUT) => match result {
            Ok(parsed) => parsed,
            Err(e) => {
                warn!("[{role} {protocol}] 代理握手失败: {e}");
                return;
            }
        },
    };
    let (conn_id, mut rx_conn) = engine.allocate_conn(&conn_id_counter, role);
    let mut guard = ConnGuard::new(engine, conn_id);
    debug!("[{role} {protocol}] 代理请求 -> target={target_addr} (conn_id={conn_id})");

    let connected = match guard.engine.send_ctrl(Frame::new(
        conn_id,
        MsgType::Connect,
        target_addr.into_bytes(),
    )) {
        Ok(()) => {
            wait_for_connected(
                &guard.engine,
                conn_id,
                &mut rx_conn,
                OUTBOUND_CONNECT_TIMEOUT,
            )
            .await
        }
        Err(e) => {
            warn!("[{role} {protocol}] 发送 MsgType::Connect 失败 conn_id={conn_id}: {e}");
            Err(ConnectFailure {
                reason: CloseReason::GeneralFailure,
                notify_peer: false,
            })
        }
    };
    if let Err(failure) = connected {
        if !failure.notify_peer {
            guard.disarm_close();
        }
        let reason = failure.reason;
        drop(guard);
        let _ = timeout(
            GATEWAY_HANDSHAKE_TIMEOUT,
            send_gateway_failure(&mut stream, &kind, reason),
        )
        .await;
        return;
    }

    let Some(mut guard) = send_gateway_established(&mut stream, &kind, guard, role, protocol).await
    else {
        return;
    };

    let initial_payload = match kind {
        GatewayKind::Socks(_) => None,
        GatewayKind::HttpConnect(trailing) if trailing.is_empty() => None,
        GatewayKind::HttpConnect(trailing) => Some(("转发 CONNECT 粘连首包", trailing)),
        GatewayKind::HttpPlain(rewritten_request) => {
            Some(("转发明文 HTTP 请求", rewritten_request))
        }
    };
    let initial_rx_bytes = if let Some((action, payload)) = initial_payload {
        let len = payload.len() as u64;
        let sent = tokio::select! {
            biased;
            _ = guard.engine.cancelled_or_conn(conn_id) => Err((true, "隧道连接已取消")),
            res = guard.engine.send_data(Frame::new(conn_id, MsgType::Data, payload)) => {
                res.map_err(|e| (false, e))
            }
        };
        if let Err((cancelled, e)) = sent {
            if cancelled {
                guard.disarm_close();
            }
            warn!("[{role} {protocol}] {action}失败 conn_id={conn_id}: {e}");
            return;
        }
        len
    } else {
        0u64
    };

    handle_proxy_stream_with_rx(stream, guard, rx_conn, initial_rx_bytes).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::HOST_CONN_ID_BASE;
    use crate::proxy::test_helpers::{linked_engines, tcp_pair, wait_for_empty_slots};
    use crate::proxy::{MappingSpec, process_unhandled_loop, serve_mapping_on, static_engine_rx};
    use crate::tunnel_async::UnhandledConn;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::mpsc;

    #[test]
    fn test_proxy_gateway_config_parse() {
        assert_eq!(
            ProxyGatewayConfig::parse("mixed://127.0.0.1:10801").unwrap(),
            ProxyGatewayConfig {
                protocol: ProxyProtocol::Mixed,
                bind_addr: "127.0.0.1:10801".to_string(),
            }
        );
        assert_eq!(
            ProxyGatewayConfig::parse("http://[::1]:8080").unwrap(),
            ProxyGatewayConfig {
                protocol: ProxyProtocol::Http,
                bind_addr: "[::1]:8080".to_string(),
            }
        );
        assert_eq!(
            ProxyGatewayConfig::parse("socks5://127.0.0.1:10802")
                .unwrap()
                .protocol,
            ProxyProtocol::Socks5
        );
        assert_eq!(
            ProxyGatewayConfig::parse("socks4://127.0.0.1:10803")
                .unwrap()
                .protocol,
            ProxyProtocol::Socks4
        );

        for bad in [
            "ftp://127.0.0.1:21",
            "mixed://user:pass@127.0.0.1:10801",
            "http://user:pass@127.0.0.1:8080",
            "socks5://user:pass@127.0.0.1:10802",
            "http://127.0.0.1:8080/path",
            "mixed://localhost",
        ] {
            assert!(
                ProxyGatewayConfig::parse(bad).is_err(),
                "应拒绝非法或带凭据 URL: {bad}"
            );
        }
    }

    async fn send_socks_connect(client: &mut TcpStream, version: SocksVersion, target: SocketAddr) {
        if version == SocksVersion::Socks5 {
            client.write_all(&[5, 1, 0]).await.unwrap();
            let mut method = [0; 2];
            timeout(Duration::from_secs(5), client.read_exact(&mut method))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(method, [5, 0]);
        }
        let std::net::IpAddr::V4(ip) = target.ip() else {
            panic!("IPv4 required")
        };
        let request = match version {
            SocksVersion::Socks4 => {
                let mut request = vec![4, 1];
                request.extend_from_slice(&target.port().to_be_bytes());
                request.extend_from_slice(&ip.octets());
                request.push(0);
                request
            }
            SocksVersion::Socks5 => {
                let mut request = vec![5, 1, 0, 1];
                request.extend_from_slice(&ip.octets());
                request.extend_from_slice(&target.port().to_be_bytes());
                request
            }
        };
        client.write_all(&request).await.unwrap();
    }

    async fn spawn_socks_request(
        engine: Arc<TunnelAsyncEngine>,
        version: SocksVersion,
        target: SocketAddr,
    ) -> (TcpStream, tokio::task::JoinHandle<()>) {
        let (mut client, stream) = tcp_pair().await;
        let protocol = match version {
            SocksVersion::Socks4 => ProxyProtocol::Socks4,
            SocksVersion::Socks5 => ProxyProtocol::Socks5,
        };
        let task = tokio::spawn(handle_gateway_connection(
            stream,
            protocol,
            engine,
            Arc::new(AtomicU32::new(51)),
            Role::Host,
        ));
        send_socks_connect(&mut client, version, target).await;
        (client, task)
    }

    async fn read_socks_reply(client: &mut TcpStream, version: SocksVersion) -> Vec<u8> {
        let mut reply = vec![
            0;
            if version == SocksVersion::Socks4 {
                8
            } else {
                10
            }
        ];
        // Windows loopback `TcpStream::connect` to a closed port spends ~2.0–2.1s in TCP SYN
        // retransmissions before returning `WSAECONNREFUSED`; allow ample headroom plus disk RTT.
        timeout(Duration::from_secs(8), client.read_exact(&mut reply))
            .await
            .expect("SOCKS 应明确回复成功或失败，而不是断开/挂起")
            .unwrap();
        reply
    }

    #[tokio::test]
    async fn test_socks4_and_5_refused_never_reply_success() {
        for version in [SocksVersion::Socks4, SocksVersion::Socks5] {
            let (_dir, host, peer, unhandled) = linked_engines(&format!("refused_{version:?}"));
            let dispatcher =
                tokio::spawn(process_unhandled_loop(peer.clone(), unhandled, Role::Peer));
            let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target = closed.local_addr().unwrap();
            drop(closed);
            let (mut client, task) = spawn_socks_request(host.clone(), version, target).await;
            let reply = read_socks_reply(&mut client, version).await;
            match version {
                SocksVersion::Socks4 => assert_eq!(&reply[..2], &[0, 0x5B]),
                SocksVersion::Socks5 => {
                    assert_eq!(reply[0], 5);
                    assert!(
                        matches!(reply[1], 1 | 5),
                        "合法 failure，不能 success: {reply:?}"
                    );
                }
            }
            timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
            wait_for_empty_slots(&host, &peer).await;
            host.shutdown_all_conns();
            peer.shutdown_all_conns();
            timeout(Duration::from_secs(5), dispatcher)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn test_socks_success_waits_for_connected() {
        for version in [SocksVersion::Socks4, SocksVersion::Socks5] {
            let (_dir, host, peer, mut unhandled) = linked_engines(&format!("ack_{version:?}"));
            let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (mut client, task) =
                spawn_socks_request(host.clone(), version, target.local_addr().unwrap()).await;
            let pending = timeout(Duration::from_secs(5), unhandled.recv())
                .await
                .unwrap()
                .unwrap();
            let mut byte = [0; 1];
            assert!(
                timeout(Duration::from_millis(80), client.read(&mut byte))
                    .await
                    .is_err(),
                "CONNECT 发出后不得提前回复成功"
            );
            peer.send_ctrl(Frame::new(pending.conn_id, MsgType::Connected, vec![]))
                .unwrap();
            let reply = read_socks_reply(&mut client, version).await;
            match version {
                SocksVersion::Socks4 => assert_eq!(&reply[..2], &[0, 0x5A]),
                SocksVersion::Socks5 => assert_eq!(&reply[..2], &[5, 0]),
            }
            client.shutdown().await.unwrap();
            peer.send_data(Frame::new(pending.conn_id, MsgType::Fin, vec![]))
                .await
                .unwrap();
            timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(host.conn_count(), 0);
            peer.unregister_conn(pending.conn_id);
            host.shutdown_all_conns();
            peer.shutdown_all_conns();
        }
    }

    #[tokio::test]
    async fn test_socks_waiting_connect_returns_failure_on_cancellation() {
        for version in [SocksVersion::Socks4, SocksVersion::Socks5] {
            for cancellation in ["engine", "unregister", "close"] {
                let (_dir, host, peer, mut unhandled) =
                    linked_engines(&format!("cancel_{version:?}_{cancellation}"));
                let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let (mut client, task) =
                    spawn_socks_request(host.clone(), version, target.local_addr().unwrap()).await;
                let pending = timeout(Duration::from_secs(5), unhandled.recv())
                    .await
                    .unwrap()
                    .unwrap();
                match cancellation {
                    "engine" => host.shutdown_all_conns(),
                    "unregister" => host.unregister_conn(pending.conn_id),
                    _ => peer
                        .send_ctrl(Frame::new(
                            pending.conn_id,
                            MsgType::Close,
                            CloseReason::ConnectionRefused.to_payload(),
                        ))
                        .unwrap(),
                }
                let reply = read_socks_reply(&mut client, version).await;
                match version {
                    SocksVersion::Socks4 => assert_eq!(&reply[..2], &[0, 0x5B]),
                    SocksVersion::Socks5 => assert!(matches!(reply[1], 1 | 5)),
                }
                timeout(Duration::from_secs(5), task)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(host.conn_count(), 0);
                peer.unregister_conn(pending.conn_id);
                host.shutdown_all_conns();
                peer.shutdown_all_conns();
            }
        }
    }

    /// 端到端回归：静态映射与 SOCKS 路径在握手阶段收到对端 `MsgType::Close` 后，
    /// 发起方**不得**再回发冗余 `MsgType::Close`（用 CTRL 通道 FIFO 哨兵帧确定性验证）。
    #[tokio::test]
    async fn test_peer_close_during_handshake_sends_no_redundant_close() {
        let (_dir, host, peer, mut unhandled) = linked_engines("no_redundant_close");
        let target: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        tokio::spawn(serve_mapping_on(
            listener,
            MappingSpec {
                target_addr: target.to_string(),
                role: Role::Host,
            },
            static_engine_rx(host.clone()),
            Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
        ));

        async fn assert_no_redundant_close(
            conn_id: u32,
            sentinel_id: u32,
            host: &TunnelAsyncEngine,
            peer: &TunnelAsyncEngine,
            unhandled: &mut mpsc::UnboundedReceiver<UnhandledConn>,
        ) {
            host.send_ctrl(Frame::new(
                sentinel_id,
                MsgType::Connect,
                b"127.0.0.1:1".to_vec(),
            ))
            .unwrap();
            let sentinel = timeout(Duration::from_secs(5), unhandled.recv())
                .await
                .expect("哨兵帧超时")
                .expect("unhandled 关闭");
            assert_eq!(sentinel.conn_id, sentinel_id);
            let cancelled = peer.conn_cancelled(conn_id);
            tokio::pin!(cancelled);
            std::future::poll_fn(|cx| {
                assert!(
                    std::future::Future::poll(cancelled.as_mut(), cx).is_pending(),
                    "对端已发来 Close，发起方不得再回发冗余 MsgType::Close"
                );
                std::task::Poll::Ready(())
            })
            .await;
            peer.unregister_conn(conn_id);
            peer.unregister_conn(sentinel_id);
        }

        // 1. 静态映射路径
        let mut mapping_client = TcpStream::connect(proxy).await.expect("连接失败");
        mapping_client
            .write_all(b"request")
            .await
            .expect("写入失败");
        let pending = timeout(Duration::from_secs(5), unhandled.recv())
            .await
            .unwrap()
            .unwrap();
        peer.send_ctrl(Frame::new(
            pending.conn_id,
            MsgType::Close,
            CloseReason::ConnectionRefused.to_payload(),
        ))
        .unwrap();
        timeout(Duration::from_secs(5), async {
            while host.conn_count() != 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("握手失败后发起方槽位必须注销");
        assert_no_redundant_close(pending.conn_id, 9001, &host, &peer, &mut unhandled).await;
        drop(mapping_client);

        // 2. SOCKS5 路径（同时验证客户端仍收到明确的 SOCKS 失败回复）
        let (mut socks_client, task) =
            spawn_socks_request(host.clone(), SocksVersion::Socks5, target).await;
        let pending = timeout(Duration::from_secs(5), unhandled.recv())
            .await
            .unwrap()
            .unwrap();
        peer.send_ctrl(Frame::new(
            pending.conn_id,
            MsgType::Close,
            CloseReason::ConnectionRefused.to_payload(),
        ))
        .unwrap();
        let reply = read_socks_reply(&mut socks_client, SocksVersion::Socks5).await;
        assert_eq!(reply[0], 5);
        assert!(
            matches!(reply[1], 1 | 5),
            "对端拒绝时必须回复合法 failure: {reply:?}"
        );
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(host.conn_count(), 0, "握手失败后发起方槽位必须注销");
        assert_no_redundant_close(pending.conn_id, 9002, &host, &peer, &mut unhandled).await;

        drop(socks_client);
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
    }

    /// 端到端验证 Mixed 网关：HTTP CONNECT（含粘连首包）、明文 HTTP 改写、以及引擎离线时的协议合规拒绝。
    #[tokio::test]
    async fn test_mixed_gateway_http_connect_plain_and_offline_rejection() {
        let (_dir, host, peer, unhandled) = linked_engines("mixed_http_offline");
        let dispatcher = tokio::spawn(process_unhandled_loop(peer.clone(), unhandled, Role::Peer));

        // 1. 准备后端服务：回显收到的请求并关闭
        let target = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            // 连接 1：HTTP CONNECT 隧道（含粘连首包 "early-ping"）
            let (mut s1, _) = target.accept().await.unwrap();
            let mut buf = [0u8; 10];
            s1.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"early-ping");
            s1.write_all(b"pong!").await.unwrap();
            s1.shutdown().await.unwrap();

            // 连接 2：明文 HTTP 代理改写后的相对路径请求
            let (mut s2, _) = target.accept().await.unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = s2.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                req_buf.extend_from_slice(&tmp[..n]);
                if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req_text = String::from_utf8(req_buf).unwrap();
            assert!(
                req_text.starts_with("GET /hello HTTP/1.1\r\n"),
                "{req_text}"
            );
            assert!(req_text.contains("Connection: close\r\n\r\n"), "{req_text}");
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            s2.shutdown().await.unwrap();
        });

        let gw_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let gw_addr = gw_listener.local_addr().unwrap();
        let (cfg_tx, cfg_rx) = watch::channel(ProxyGatewayConfig {
            protocol: ProxyProtocol::Mixed,
            bind_addr: gw_addr.to_string(),
        });
        let (engine_tx, engine_rx) = watch::channel(Some(host.clone()));
        let gw_task = tokio::spawn(serve_gateway_reloadable(
            gw_listener,
            cfg_rx,
            engine_rx,
            Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
            Role::Host,
        ));

        // 1) HTTP CONNECT + 粘连首包
        let mut c1 = TcpStream::connect(gw_addr).await.unwrap();
        c1.write_all(
            format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\nearly-ping")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp1 = String::new();
        timeout(Duration::from_secs(5), c1.read_to_string(&mut resp1))
            .await
            .unwrap()
            .unwrap();
        assert!(
            resp1.starts_with("HTTP/1.1 200 Connection Established\r\n\r\n"),
            "{resp1}"
        );
        assert!(resp1.ends_with("pong!"), "{resp1}");
        drop(c1);

        // 2) 明文 HTTP 代理
        let mut c2 = TcpStream::connect(gw_addr).await.unwrap();
        c2.write_all(
            format!(
                "GET http://{target_addr}/hello HTTP/1.1\r\nHost: {target_addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp2 = String::new();
        timeout(Duration::from_secs(5), c2.read_to_string(&mut resp2))
            .await
            .unwrap()
            .unwrap();
        assert!(resp2.contains("200 OK") && resp2.ends_with("ok"), "{resp2}");
        drop(c2);

        backend_task.await.unwrap();
        wait_for_empty_slots(&host, &peer).await;

        // 3) 切换为离线状态 (None)，验证 SOCKS5 返回 0x04 且 HTTP 返回 502
        engine_tx.send_replace(None);

        let mut s5 = TcpStream::connect(gw_addr).await.unwrap();
        send_socks_connect(&mut s5, SocksVersion::Socks5, target_addr).await;
        let s5_reply = read_socks_reply(&mut s5, SocksVersion::Socks5).await;
        assert_eq!(&s5_reply[..2], &[0x05, 0x04]);

        let mut http_off = TcpStream::connect(gw_addr).await.unwrap();
        http_off
            .write_all(
                format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut off_resp = String::new();
        timeout(
            Duration::from_secs(5),
            http_off.read_to_string(&mut off_resp),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(off_resp.contains("502 Bad Gateway"), "{off_resp}");

        // 4) Drop cfg_tx 优雅释放监听端口
        drop(cfg_tx);
        timeout(Duration::from_secs(5), gw_task)
            .await
            .unwrap()
            .unwrap();
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
        timeout(Duration::from_secs(5), dispatcher)
            .await
            .unwrap()
            .unwrap();
    }
}
