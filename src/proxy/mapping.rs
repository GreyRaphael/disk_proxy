use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::time::Duration;

use bytes::Bytes;
use log::{debug, error, warn};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::sleep;

use super::tunnel::{
    ConnGuard, OUTBOUND_CONNECT_TIMEOUT, handle_proxy_stream_with_rx, wait_for_connected,
};
use super::{EngineRx, bind_tcp_listener, configure_accepted_stream};
use crate::protocol::{Frame, MsgType, Role};
use crate::tunnel_async::TunnelAsyncEngine;
use crate::util::normalize_addr;

/// 一条静态端口映射：每个入站连接经磁盘隧道通知对端去连接 `target_addr`。
///
/// Host（`host_to_peer`）与 Peer（`peer_to_host`）两个方向共用同一套实现，
/// 区别仅在于监听/目标地址、角色前缀与引擎来源。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingSpec {
    /// 对端需要连接的目标地址的原始配置值（发送 `MsgType::Connect` 时会 `normalize_addr`）。
    pub target_addr: String,
    /// 日志前缀角色（Host / Peer）。
    pub role: Role,
}

/// 绑定一条静态映射的监听地址；失败由调用方决定退出还是降级。
pub async fn bind_mapping(addr: &str) -> std::io::Result<TcpListener> {
    let bind_addr = normalize_addr(addr).to_string();
    bind_tcp_listener(&bind_addr).await
}

/// 在已绑定的 `listener` 上服务一条静态映射（永不返回，由调用方任务取消）。
/// 独立出来便于测试与基准压测使用临时端口（`127.0.0.1:0`）的监听器。
pub async fn serve_mapping_on(
    listener: TcpListener,
    spec: MappingSpec,
    engine_rx: EngineRx,
    conn_id_counter: Arc<AtomicU32>,
) {
    // 必须用具名绑定 `_tx` 保持发送端存活至本函数结束；若写成 `_` 会立即 drop 导致监听循环退出。
    let (_tx, rx) = watch::channel(spec);
    serve_mapping_reloadable(listener, rx, engine_rx, conn_id_counter).await;
}

/// 从 `spec_rx` 读取最新规则并同步构建预规范化的 `MsgType::Connect` payload 缓存。
fn load_mapping_spec(spec_rx: &mut watch::Receiver<MappingSpec>) -> (Arc<MappingSpec>, Bytes) {
    let spec = spec_rx.borrow_and_update().clone();
    let target_payload = Bytes::from(normalize_addr(&spec.target_addr).as_bytes().to_vec());
    (Arc::new(spec), target_payload)
}

/// 在已绑定的 `listener` 上服务一条可热更新的静态映射。
///
/// 通过 `spec_rx` 接收同端口规则变更（`target_addr`）并原地替换，
/// 无需解绑端口、不影响存量连接；当发送端被 drop 时立即退出循环并释放 `listener`。
pub async fn serve_mapping_reloadable(
    listener: TcpListener,
    mut spec_rx: watch::Receiver<MappingSpec>,
    engine_rx: EngineRx,
    conn_id_counter: Arc<AtomicU32>,
) {
    // 预生成 MsgType::Connect payload 的 Bytes 缓存，随克隆零拷贝共享给每个连接，
    // 避免每条连接重复执行 normalize_addr 及其字节分配。
    let (mut spec, mut target_payload) = load_mapping_spec(&mut spec_rx);

    loop {
        tokio::select! {
            biased;
            changed = spec_rx.changed() => match changed {
                Ok(()) => (spec, target_payload) = load_mapping_spec(&mut spec_rx),
                Err(_) => return,
            },
            accept_res = listener.accept() => match accept_res {
                Ok((stream, peer_addr)) => {
                    let Some(engine) = engine_rx.borrow().clone() else {
                        warn!(
                            "[{}] 当前隧道引擎未连通，丢弃入站连接来自 {}",
                            spec.role, peer_addr
                        );
                        continue;
                    };
                    // 在读写之前显式设置 TCP_NODELAY 与 Keep-Alive。
                    configure_accepted_stream(&stream);
                    tokio::spawn(handle_mapping_connection(
                        stream,
                        peer_addr,
                        spec.clone(),
                        target_payload.clone(),
                        engine,
                        conn_id_counter.clone(),
                    ));
                }
                Err(e) => {
                    warn!("[{}] Accept 异常: {}", spec.role, e);
                    tokio::select! {
                        biased;
                        changed = spec_rx.changed() => match changed {
                            Ok(()) => (spec, target_payload) = load_mapping_spec(&mut spec_rx),
                            Err(_) => return,
                        },
                        _ = sleep(Duration::from_millis(100)) => {}
                    }
                }
            }
        }
    }
}

/// 处理一条映射入站连接：分配 `conn_id` 并注册槽位 → 发送 `MsgType::Connect`
/// → 等待对端 `MsgType::Connected` → 进入双向代理流。
async fn handle_mapping_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    spec: Arc<MappingSpec>,
    target_payload: Bytes,
    engine: Arc<TunnelAsyncEngine>,
    conn_id_counter: Arc<AtomicU32>,
) {
    let role = spec.role;
    let target = normalize_addr(&spec.target_addr);
    let (conn_id, mut rx_conn) = engine.allocate_conn(&conn_id_counter, role);

    debug!("[{role}] 新客户端连接 {peer_addr} -> target={target} (conn_id={conn_id})");

    let mut guard = ConnGuard::new(engine, conn_id);

    if let Err(e) = guard
        .engine
        .send_ctrl(Frame::new(conn_id, MsgType::Connect, target_payload))
    {
        error!("[{role}] 发送 MsgType::Connect 失败 -> target={target} (conn_id={conn_id}): {e}");
        guard.disarm_close();
        return;
    }

    // 等待对端连通目标服务后再向隧道推流，防止慢连接目标导致客户端数据灌满全局暂存队列（HOL 阻塞）。
    if let Err(failure) = wait_for_connected(
        &guard.engine,
        conn_id,
        &mut rx_conn,
        OUTBOUND_CONNECT_TIMEOUT,
    )
    .await
    {
        if !failure.notify_peer {
            guard.disarm_close();
        }
        warn!(
            "[{role}] 对端连接目标失败 -> target={target} (conn_id={conn_id}): {}",
            failure.reason
        );
        return;
    }

    handle_proxy_stream_with_rx(stream, guard, rx_conn, 0).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::HOST_CONN_ID_BASE;
    use crate::proxy::test_helpers::{linked_engines, wait_for_empty_slots};
    use crate::proxy::{process_unhandled_loop, static_engine_rx};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;

    async fn spawn_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("echo 监听失败");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16 * 1024];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if stream.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });
        addr
    }

    async fn start_mapping(target: SocketAddr, engine_rx: EngineRx) -> SocketAddr {
        let listener = bind_tcp_listener("127.0.0.1:0").await.expect("监听失败");
        let addr = listener.local_addr().expect("local_addr");
        let spec = MappingSpec {
            target_addr: target.to_string(),
            role: Role::Host,
        };
        tokio::spawn(serve_mapping_on(
            listener,
            spec,
            engine_rx,
            Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
        ));
        addr
    }

    /// 端到端 TCP 映射：经磁盘隧道往返 echo、半关闭自然结束并注销两端槽位。
    #[tokio::test]
    async fn test_serve_mapping_plain_tcp_roundtrip() {
        let echo_addr = spawn_echo_server().await;
        let (_dir, host, peer, unhandled) = linked_engines("plain");
        let dispatcher = tokio::spawn(process_unhandled_loop(peer.clone(), unhandled, Role::Peer));
        let proxy = start_mapping(echo_addr, static_engine_rx(host.clone())).await;

        let mut client = TcpStream::connect(proxy).await.expect("连接失败");
        let payload: Vec<u8> = (0..8192).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.expect("写入失败");
        let mut echoed = vec![0u8; payload.len()];
        timeout(Duration::from_secs(5), client.read_exact(&mut echoed))
            .await
            .expect("回显超时")
            .expect("读取失败");
        assert_eq!(echoed, payload);

        client.shutdown().await.expect("shutdown 失败");
        drop(client);
        wait_for_empty_slots(&host, &peer).await;
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
        timeout(Duration::from_secs(5), dispatcher)
            .await
            .unwrap()
            .unwrap();
    }

    /// 静态映射必须等待对端返回 `MsgType::Connected` 后才将客户端数据写入隧道 DATA 通道，
    /// 避免对端慢连接期间客户端持续写入导致全局暂存队列溢出阻塞其他连接。
    #[tokio::test]
    async fn test_serve_mapping_waits_for_connected_before_forwarding_data() {
        let (_dir, host, peer, mut unhandled) = linked_engines("mapping_wait_ack");
        let target: SocketAddr = "127.0.0.1:9999".parse().unwrap();
        let proxy = start_mapping(target, static_engine_rx(host.clone())).await;

        let mut client = TcpStream::connect(proxy).await.expect("连接失败");
        client.write_all(b"early-payload").await.expect("写入失败");

        let pending = timeout(Duration::from_secs(5), unhandled.recv())
            .await
            .expect("等待 CONNECT 超时")
            .expect("unhandled 关闭");
        let mut peer_rx = peer.accept_conn(pending.conn_id).expect("accept 失败");

        assert!(
            timeout(Duration::from_millis(80), peer_rx.recv())
                .await
                .is_err(),
            "收到 Connected 前静态映射不应向隧道发送 Data 帧"
        );

        peer.send_ctrl(Frame::new(pending.conn_id, MsgType::Connected, vec![]))
            .unwrap();
        let frame = timeout(Duration::from_secs(5), peer_rx.recv())
            .await
            .expect("Connected 后应收到 Data 帧")
            .expect("通道关闭");
        assert_eq!(frame.msg_type, MsgType::Data);
        assert_eq!(frame.payload.as_ref(), b"early-payload");

        drop(client);
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
    }

    /// 热更新映射目标并优雅释放监听端口：无需重绑端口即可将新连接路由到新目标。
    #[tokio::test]
    async fn test_serve_mapping_reloadable_updates_target_and_exits_on_drop() {
        let (_dir, host, peer, mut unhandled) = linked_engines("mapping_reload");
        let listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (spec_tx, spec_rx) = watch::channel(MappingSpec {
            target_addr: "http://127.0.0.1:9001/v1".to_string(),
            role: Role::Host,
        });
        let task = tokio::spawn(serve_mapping_reloadable(
            listener,
            spec_rx,
            static_engine_rx(host.clone()),
            Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
        ));

        let c1 = TcpStream::connect(proxy_addr).await.unwrap();
        let u1 = timeout(Duration::from_secs(5), unhandled.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u1.target_addr, "127.0.0.1:9001");
        peer.send_ctrl(Frame::new(
            u1.conn_id,
            MsgType::Close,
            crate::protocol::CloseReason::ConnectionRefused.to_payload(),
        ))
        .unwrap();
        drop(c1);

        // 原地热更新目标地址，不解绑端口
        spec_tx.send_replace(MappingSpec {
            target_addr: "127.0.0.1:9002".to_string(),
            role: Role::Host,
        });
        tokio::task::yield_now().await;

        let c2 = TcpStream::connect(proxy_addr).await.unwrap();
        let u2 = timeout(Duration::from_secs(5), unhandled.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(u2.target_addr, "127.0.0.1:9002");
        peer.send_ctrl(Frame::new(
            u2.conn_id,
            MsgType::Close,
            crate::protocol::CloseReason::ConnectionRefused.to_payload(),
        ))
        .unwrap();
        drop(c2);

        // Drop spec_tx 立即停止监听任务
        drop(spec_tx);
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
    }
}
