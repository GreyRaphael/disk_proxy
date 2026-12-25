use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use log::{debug, warn};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

use super::configure_accepted_stream;
use crate::protocol::{CloseReason, Frame, MsgType, Role};
use crate::tunnel_async::{TunnelAsyncEngine, UnhandledConn};
use crate::util::{format_bytes, format_duration, normalize_addr};

const READ_CHUNK_SIZE: usize = 64 * 1024;
const MIN_READ_CAP: usize = 16 * 1024;

/// 本端读半部遇对端 TCP RST 并经 DATA 通道保序发送 FIN 后，等待远端回复 FIN/CLOSE 的宽限上限：
/// 正常客户端会在毫秒内收完尾部数据并关闭；若远端保持半开永不关闭，超时后发 Close 回收两端槽位。
const PEER_RESET_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

fn is_peer_disconnect_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::BrokenPipe
    )
}

/// 对端拨号目标服务的超时上限。不可达目标（黑洞地址）会让 `TcpStream::connect` 挂到
/// OS 默认超时（约 2 分钟），期间 conn 槽位与连接任务悬挂；超时与拨号失败走同一条
/// 拆除路径：注销槽位并补发 `MsgType::Close` 通知发起方。
pub(super) const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// 连接生命周期 RAII 守卫：统一负责异常路径补发 `MsgType::Close` 与最终注销 `conn_id` 槽位。
pub(super) struct ConnGuard {
    pub(super) engine: Arc<TunnelAsyncEngine>,
    pub(super) conn_id: u32,
    close_on_drop: Option<Bytes>,
}

impl ConnGuard {
    pub(super) fn new(engine: Arc<TunnelAsyncEngine>, conn_id: u32) -> Self {
        Self {
            engine,
            conn_id,
            close_on_drop: Some(CloseReason::Normal.to_payload()),
        }
    }

    pub(super) fn set_close_reason(&mut self, reason: CloseReason) {
        self.close_on_drop = Some(reason.to_payload());
    }

    pub(super) fn disarm_close(&mut self) {
        self.close_on_drop = None;
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Some(payload) = self.close_on_drop.take() {
            let _ = self
                .engine
                .send_ctrl(Frame::new(self.conn_id, MsgType::Close, payload));
        }
        self.engine.unregister_conn(self.conn_id);
    }
}

/// 出站握手（等待对端 `MsgType::Connected`）失败的描述。
///
/// 除失败原因外还携带一个关键决策位：**是否需要向对端补发 `MsgType::Close`**。
/// 只有本地等待超时（`CloseReason::TimedOut`）必须通知对端取消仍在进行的拨号；
/// 对端已发来 `Close`、槽位通道被拆除、或引擎/连接已取消时，对端本就知道这条连接
/// 已经结束，此时若仍由 [`ConnGuard`] 析构补发一条 `Close(Normal)`，就是纯冗余帧。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ConnectFailure {
    pub(super) reason: CloseReason,
    /// `true` 表示对端尚不知情，需要由守卫补发 `MsgType::Close` 通知其拆除。
    pub(super) notify_peer: bool,
}

/// CLOSE 的取消信号可能先于帧投递：优先消费已入队的错误码，否则使用 GeneralFailure。
/// 同时设置本地兜底超时，防止对端未启动或崩溃失联时握手与 `conn_id` 槽位无限悬挂。
///
/// 调用方在拿到 [`ConnectFailure`] 后必须按 `notify_peer` 决定是否 `guard.disarm_close()`，
/// 否则对端已知关闭的场景仍会被守卫补发一条冗余的 `MsgType::Close(Normal)`。
pub(super) async fn wait_for_connected(
    engine: &TunnelAsyncEngine,
    conn_id: u32,
    rx_conn: &mut mpsc::Receiver<Frame>,
    wait_timeout: Duration,
) -> Result<(), ConnectFailure> {
    timeout(wait_timeout, async {
        tokio::select! {
            biased;
            frame = rx_conn.recv() => match frame {
                Some(frame) if frame.msg_type == MsgType::Connected => Ok(()),
                Some(frame) if frame.msg_type == MsgType::Close => {
                    let reason = match CloseReason::from_payload(&frame.payload) {
                        CloseReason::Normal => CloseReason::GeneralFailure,
                        other => other,
                    };
                    // 对端主动关闭：它已经知道这条连接结束，无需回发 Close。
                    Err(ConnectFailure {
                        reason,
                        notify_peer: false,
                    })
                }
                // 槽位通道已拆除（引擎 shutdown 或槽位被注销）：对端同样已知。
                None => Err(ConnectFailure {
                    reason: CloseReason::GeneralFailure,
                    notify_peer: false,
                }),
                // 协议异常（收到非 Connected / Close 帧）：保守通知对端拆除。
                Some(_) => Err(ConnectFailure {
                    reason: CloseReason::GeneralFailure,
                    notify_peer: true,
                }),
            },
            _ = engine.cancelled_or_conn(conn_id) => Err(ConnectFailure {
                reason: CloseReason::GeneralFailure,
                notify_peer: false,
            }),
        }
    })
    .await
    .map_err(|_| ConnectFailure {
        // 本地等待超时：对端可能仍在慢速拨号，必须发 Close 让对端中止并释放槽位。
        reason: CloseReason::TimedOut,
        notify_peer: true,
    })??;
    tokio::select! {
        biased;
        _ = engine.cancelled_or_conn(conn_id) => Err(ConnectFailure {
            reason: CloseReason::GeneralFailure,
            notify_peer: false,
        }),
        _ = async {} => Ok(()),
    }
}

/// 代理一条 TCP 连接与磁盘隧道引擎之间的双向数据流。
///
/// 包括：
/// - 下行 (Tunnel -> TCP): 读取 `rx_conn` 中的 Frame 并写入 TCP Socket
/// - 上行 (TCP -> Tunnel): 读取 TCP Socket 并构造 `MsgType::Data` 帧发送到隧道引擎（具备 Tokio 背压）
/// - 协同退出信标 (abort watch channel): 仅异常时中止另一侧，包括正在等待的 I/O
/// - 正常 FIN 只关闭对应半边，双向 join 等待另一侧 EOF；引擎/连接取消覆盖整个转发 future
/// - TCP FIN: 严格走 DATA 通道发送 `MsgType::Fin`，保证排在所有已发送的 `MsgType::Data` 之后，杜绝乱序截断
///
/// 调用方负责在 `accept` / `connect` 之后立即对 `stream` 调用 [`configure_accepted_stream`]
/// （设置 `TCP_NODELAY` 与 Keep-Alive）。它必须发生在代理握手 / 读写之前——那些阶段
/// 已经在该 socket 上收发数据，因此不在本函数入口重复设置。
pub(super) async fn handle_proxy_stream_with_rx(
    stream: TcpStream,
    guard: ConnGuard,
    rx_conn: mpsc::Receiver<Frame>,
    initial_rx_bytes: u64,
) {
    handle_proxy_stream_with_timeout(
        stream,
        guard,
        rx_conn,
        initial_rx_bytes,
        PEER_RESET_DRAIN_TIMEOUT,
    )
    .await;
}

async fn handle_proxy_stream_with_timeout(
    stream: TcpStream,
    mut guard: ConnGuard,
    mut rx_conn: mpsc::Receiver<Frame>,
    initial_rx_bytes: u64,
    peer_reset_drain_timeout: Duration,
) {
    let conn_id = guard.conn_id;
    let (mut reader, mut writer) = stream.into_split();

    let start_time = std::time::Instant::now();

    // sender 在 join 全程保活，正常 FIN 不发 abort；异常取消覆盖 loop 内全部 await。
    let (abort_tx, mut abort_rx_for_read) = watch::channel(false);
    let mut abort_rx_for_write = abort_tx.subscribe();
    let (peer_reset_tx, mut peer_reset_rx) = watch::channel(false);
    let mut rx_from_tunnel = 0u64;
    let mut tx_to_tunnel_additional = 0u64;

    let write_loop = async {
        let transfer = async {
            loop {
                let frame = rx_conn
                    .recv()
                    .await
                    .ok_or_else(|| "隧道槽位已注销 (会话重置/连接拆除)".to_string())?;
                match frame.msg_type {
                    MsgType::Data => {
                        if *peer_reset_tx.borrow() {
                            // 本端 socket 已收到对端 RST 且已走 DATA 通道发 FIN；丢弃在途下发数据，
                            // 避免写死套接字触发 Err -> CTRL Close 超车截断我们刚发出的尾部响应。
                            continue;
                        }
                        if let Err(e) = writer.write_all(&frame.payload).await {
                            if *peer_reset_tx.borrow() && is_peer_disconnect_error(&e) {
                                continue;
                            }
                            return Err(format!("写 TCP 异常 ({e})"));
                        }
                        rx_from_tunnel += frame.payload.len() as u64;
                    }
                    MsgType::Fin => {
                        return match writer.shutdown().await {
                            Ok(()) => Ok(()),
                            Err(e) if is_peer_disconnect_error(&e) => Ok(()),
                            Err(e) => Err(format!("TCP 半关闭失败 ({e})")),
                        };
                    }
                    MsgType::Close => return Err("后端主动断开 (Tunnel CLOSE)".to_string()),
                    MsgType::Connected => {}
                    MsgType::Connect | MsgType::ConfigSync => {
                        unreachable!(
                            "MsgType::Connect / ConfigSync 由 reader_loop 直接拦截，不进入连接槽位"
                        )
                    }
                }
            }
        };
        let peer_reset_timeout = async {
            if peer_reset_rx.wait_for(|reset| *reset).await.is_ok() {
                tokio::time::sleep(peer_reset_drain_timeout).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let result = tokio::select! {
            biased;
            _ = abort_rx_for_write.changed() => Ok(()),
            result = transfer => result,
            _ = peer_reset_timeout => Err("对端重置后等待半关闭超时".to_string()),
        };
        if result.is_err() {
            let _ = abort_tx.send(true);
        }
        result
    };

    let engine = &guard.engine;
    let read_loop = async {
        let transfer = async {
            let mut buf = BytesMut::with_capacity(READ_CHUNK_SIZE);
            loop {
                if buf.capacity() < MIN_READ_CAP {
                    buf.reserve(READ_CHUNK_SIZE);
                }
                let n = match reader.read_buf(&mut buf).await {
                    Ok(n) => n,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ) && (initial_rx_bytes + tx_to_tunnel_additional) > 0 =>
                    {
                        // 后端发完数据后立即 RST 时，若直接返回 Err 会由 ConnGuard::drop 走高优先级
                        // CTRL 通道发 Close 并超车截断在途 Data；先置位复位标记再经 DATA 通道发 Fin 保证尾部字节严格保序送达。
                        debug!(
                            "读 TCP 遇到对端重置 ({e})，经 DATA 通道发送 FIN 保序冲刷已读数据 conn_id={conn_id}"
                        );
                        peer_reset_tx.send_replace(true);
                        engine
                            .send_data(Frame::new(conn_id, MsgType::Fin, Bytes::new()))
                            .await
                            .map_err(|send_err| format!("隧道发送 FIN 失败 ({send_err})"))?;
                        return Ok(());
                    }
                    Err(e) => return Err(format!("读 TCP 异常 ({e})")),
                };
                if n == 0 {
                    // FIN 与 DATA 共用有序 DATA 通道，且发送失败必须拆除另一半。
                    engine
                        .send_data(Frame::new(conn_id, MsgType::Fin, Bytes::new()))
                        .await
                        .map_err(|e| format!("隧道发送 FIN 失败 ({e})"))?;
                    return Ok(());
                }
                let payload = buf.split().freeze();
                tx_to_tunnel_additional += n as u64;
                engine
                    .send_data(Frame::new(conn_id, MsgType::Data, payload))
                    .await
                    .map_err(|e| format!("隧道发送数据失败 ({e})"))?;
            }
        };
        let result = tokio::select! {
            biased;
            _ = abort_rx_for_read.changed() => Ok(()),
            result = transfer => result,
        };
        if result.is_err() {
            let _ = abort_tx.send(true);
        }
        result
    };

    let outcome = tokio::select! {
        biased;
        _ = engine.cancelled_or_conn(conn_id) => Err("隧道连接或引擎已取消".to_string()),
        result = async {
            let (write_result, read_result) = tokio::join!(write_loop, read_loop);
            write_result.and(read_result)
        } => result,
    };
    let tx_to_tunnel = initial_rx_bytes + tx_to_tunnel_additional;
    let duration = start_time.elapsed();
    let reason = match outcome {
        Ok(()) => {
            guard.disarm_close();
            "正常双向 EOF".to_string()
        }
        Err(reason) => reason,
    };

    let engine = guard.engine.clone();
    drop(guard);
    debug!(
        "连接结束并注销 conn_id={} (耗时 {}, 上行 tx_to_tunnel={}, 下行 rx_from_tunnel={}, 原因: {}, 剩余在途连接: {})",
        conn_id,
        format_duration(duration),
        format_bytes(tx_to_tunnel),
        format_bytes(rx_from_tunnel),
        reason,
        engine.conn_count()
    );
}

/// 派生异步任务处理单条对端发起的未决连接 (`MsgType::Connect`)。
fn spawn_unhandled_conn_handler(
    engine: Arc<TunnelAsyncEngine>,
    unhandled: UnhandledConn,
    role: Role,
) {
    let conn_id = unhandled.conn_id;
    let target_addr = unhandled.target_addr;
    let Some(rx_conn) = engine.accept_conn(conn_id) else {
        warn!("忽略无法接管的连接请求 conn_id={conn_id}：槽位已不存在或 rx 已被取走");
        return;
    };
    let mut guard = ConnGuard::new(engine, conn_id);

    debug!("[{role}] 收到对端发起的连接请求 conn_id={conn_id}, target={target_addr}");
    tokio::spawn(async move {
        let connect_target = normalize_addr(&target_addr);
        let connect_start = std::time::Instant::now();
        let connect_result = tokio::select! {
            biased;
            _ = guard.engine.cancelled_or_conn(conn_id) => {
                guard.disarm_close();
                return;
            }
            result = timeout(OUTBOUND_CONNECT_TIMEOUT, TcpStream::connect(connect_target)) => result,
        };
        let stream = match connect_result {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                warn!(
                    "[{role}] 无法连接到目标服务 conn_id={} -> {}: {} (耗时 {})",
                    conn_id,
                    connect_target,
                    e,
                    format_duration(connect_start.elapsed())
                );
                guard.set_close_reason(CloseReason::from_io_error(&e));
                return;
            }
            Err(_) => {
                warn!(
                    "[{role}] 连接目标服务超时 (>{}s) conn_id={} -> {}",
                    OUTBOUND_CONNECT_TIMEOUT.as_secs(),
                    conn_id,
                    connect_target
                );
                guard.set_close_reason(CloseReason::TimedOut);
                return;
            }
        };
        configure_accepted_stream(&stream);
        if let Err(e) =
            guard
                .engine
                .send_ctrl(Frame::new(conn_id, MsgType::Connected, Bytes::new()))
        {
            warn!("[{role}] 发送 MsgType::Connected 失败 conn_id={conn_id}: {e}");
            guard.set_close_reason(CloseReason::GeneralFailure);
            return;
        }
        debug!(
            "[{role}] 成功连通目标服务 conn_id={} -> {} (耗时 {})",
            conn_id,
            connect_target,
            format_duration(connect_start.elapsed())
        );
        handle_proxy_stream_with_rx(stream, guard, rx_conn, 0).await;
    });
}

/// 循环处理来自 `unhandled_rx` 的所有连接请求。当通道关闭（隧道会话失效）时返回。
pub async fn process_unhandled_loop(
    engine: Arc<TunnelAsyncEngine>,
    mut unhandled_rx: mpsc::UnboundedReceiver<UnhandledConn>,
    role: Role,
) {
    loop {
        tokio::select! {
            biased;
            _ = engine.cancelled() => return,
            unhandled = unhandled_rx.recv() => match unhandled {
                Some(unhandled) => spawn_unhandled_conn_handler(engine.clone(), unhandled, role),
                None => return,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::bind_tcp_listener;
    use crate::proxy::test_helpers::{linked_engines, tcp_pair, wait_for_empty_slots};
    use tokio::net::TcpListener;
    use tokio::time::sleep;

    /// 槽位在 classify 与 accept 之间失效（被抢先接管/拆除）或 conn_id 从未注册时，
    /// 应记录告警并跳过，既不能 panic，也不能仍向目标发起拨号。
    #[tokio::test]
    async fn test_unhandled_conn_with_stale_slot_does_not_dial() {
        let target = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("目标监听失败");
        let target_addr = target.local_addr().expect("local_addr").to_string();

        let (_dir, host_engine, peer_engine, mut peer_unhandled) =
            linked_engines("unhandled_stale_slot");

        let _host_rx = host_engine.register_conn(11);
        host_engine
            .send_ctrl(Frame::new(
                11,
                MsgType::Connect,
                target_addr.clone().into_bytes(),
            ))
            .expect("发送 MsgType::Connect 失败");
        let unhandled = timeout(Duration::from_secs(5), peer_unhandled.recv())
            .await
            .expect("等待 CONNECT 上报超时")
            .expect("unhandled 通道已关闭");

        let rx_taken = peer_engine.accept_conn(11);
        assert!(rx_taken.is_some(), "首次接管应成功");
        drop(rx_taken);

        spawn_unhandled_conn_handler(peer_engine.clone(), unhandled, Role::Peer);
        spawn_unhandled_conn_handler(
            peer_engine.clone(),
            UnhandledConn {
                conn_id: 12,
                target_addr,
            },
            Role::Peer,
        );

        assert!(
            timeout(Duration::from_millis(100), target.accept())
                .await
                .is_err(),
            "槽位失效的连接请求不应向目标拨号"
        );
        host_engine.shutdown_all_conns();
        peer_engine.shutdown_all_conns();
    }

    #[tokio::test]
    async fn test_proxy_half_close_preserves_delayed_response_and_cleans_both_slots() {
        let (_dir, host, peer, unhandled) = linked_engines("delayed_half_close");
        let dispatcher = tokio::spawn(process_unhandled_loop(peer.clone(), unhandled, Role::Peer));
        let target = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let response = vec![0xA5; 128 * 1024];
        let expected = response.clone();
        let target_task = tokio::spawn(async move {
            let (mut stream, _) = target.accept().await.unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"request then FIN");
            sleep(Duration::from_millis(50)).await;
            stream.write_all(&response).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let (mut client, stream) = tcp_pair().await;
        let conn_id = 31;
        let rx = host.register_conn(conn_id);
        let guard = ConnGuard::new(host.clone(), conn_id);
        host.send_ctrl(Frame::new(
            conn_id,
            MsgType::Connect,
            target_addr.to_string().into_bytes(),
        ))
        .unwrap();
        let proxy = tokio::spawn(handle_proxy_stream_with_rx(stream, guard, rx, 0));
        client.write_all(b"request then FIN").await.unwrap();
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("半关闭后延迟响应不应被截断")
            .unwrap();
        assert_eq!(response, expected);
        timeout(Duration::from_secs(5), proxy)
            .await
            .unwrap()
            .unwrap();
        target_task.await.unwrap();
        wait_for_empty_slots(&host, &peer).await;
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
        timeout(Duration::from_secs(5), dispatcher)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn test_proxy_blocked_tcp_write_cancelled_by_shutdown_or_close() {
        for remote_close in [false, true] {
            let tag = if remote_close {
                "blocked_close"
            } else {
                "blocked_shutdown"
            };
            let (_dir, host, peer, _unhandled) = linked_engines(tag);
            let conn_id = 41;
            let _engine_rx = host.register_conn(conn_id);
            let guard = ConnGuard::new(host.clone(), conn_id);
            let (client, stream) = tcp_pair().await;
            socket2::SockRef::from(&client)
                .set_recv_buffer_size(4096)
                .unwrap();
            socket2::SockRef::from(&stream)
                .set_send_buffer_size(4096)
                .unwrap();
            let (tx, rx) = mpsc::channel(1);
            let proxy = tokio::spawn(handle_proxy_stream_with_rx(stream, guard, rx, 0));
            tx.send(Frame::new(conn_id, MsgType::Data, vec![7; 8 * 1024 * 1024]))
                .await
                .unwrap();
            timeout(Duration::from_secs(5), async {
                while tx.capacity() == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            sleep(Duration::from_millis(50)).await;
            assert!(!proxy.is_finished(), "慢消费者应让写操作保持阻塞");
            if remote_close {
                peer.send_ctrl(Frame::new(conn_id, MsgType::Close, vec![]))
                    .unwrap();
                timeout(Duration::from_secs(5), host.conn_cancelled(conn_id))
                    .await
                    .expect("CLOSE 必须直接取消 conn，不依赖代理 rx");
            } else {
                host.shutdown_all_conns();
            }
            timeout(Duration::from_secs(5), proxy)
                .await
                .expect("取消必须能打断阻塞的 write_all")
                .unwrap();
            assert_eq!(host.conn_count(), 0);
            assert!(tx.is_closed());
            drop(client);
            host.shutdown_all_conns();
            peer.shutdown_all_conns();
        }
    }

    #[tokio::test]
    async fn test_proxy_close_after_fin_cancels_live_reader() {
        let (_dir, host, peer, _unhandled) = linked_engines("close_after_fin");
        let conn_id = 42;
        let _engine_rx = host.register_conn(conn_id);
        let guard = ConnGuard::new(host.clone(), conn_id);
        let (mut client, stream) = tcp_pair().await;
        let (tx, rx) = mpsc::channel(1);
        let proxy = tokio::spawn(handle_proxy_stream_with_rx(stream, guard, rx, 0));
        tx.send(Frame::new(conn_id, MsgType::Fin, vec![]))
            .await
            .unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(5), client.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert!(!proxy.is_finished(), "FIN 后仍需等待读半边，不能 abort");
        peer.send_ctrl(Frame::new(conn_id, MsgType::Close, vec![]))
            .unwrap();
        timeout(Duration::from_secs(5), proxy)
            .await
            .expect("写半边已完成后 CLOSE 仍须取消读半边")
            .unwrap();
        assert_eq!(host.conn_count(), 0);
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
    }

    #[tokio::test]
    async fn test_proxy_closed_rx_aborts_reader_and_sends_close() {
        let (_dir, host, peer, _unhandled) = linked_engines("rx_closed");
        let conn_id = 43;
        let _host_rx = host.register_conn(conn_id);
        let _peer_rx = peer.register_conn(conn_id);
        let guard = ConnGuard::new(host.clone(), conn_id);
        let (_client, stream) = tcp_pair().await;
        let (tx, rx) = mpsc::channel(1);
        let proxy = tokio::spawn(handle_proxy_stream_with_rx(stream, guard, rx, 0));
        drop(tx);
        timeout(Duration::from_secs(5), proxy)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), peer.conn_cancelled(conn_id))
            .await
            .expect("rx 异常必须通知对端 CLOSE");
        assert_eq!(host.conn_count(), 0);
        peer.unregister_conn(conn_id);
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
    }

    #[tokio::test]
    async fn test_wait_for_connected_failure_modes() {
        let (_dir, host, peer, _unhandled) = linked_engines("wait_failures");
        let conn_id = 52;
        let _engine_rx = host.register_conn(conn_id);
        let (tx, mut rx) = mpsc::channel(1);
        tx.send(Frame::new(
            conn_id,
            MsgType::Close,
            CloseReason::ConnectionRefused.to_payload(),
        ))
        .await
        .unwrap();
        host.unregister_conn(conn_id);
        assert_eq!(
            wait_for_connected(&host, conn_id, &mut rx, Duration::from_secs(1)).await,
            Err(ConnectFailure {
                reason: CloseReason::ConnectionRefused,
                notify_peer: false,
            }),
            "已入队 CLOSE 优先于 conn 取消，保留 refused 原因，且对端已知关闭无需回发 Close"
        );
        tx.send(Frame::new(conn_id, MsgType::Connected, vec![]))
            .await
            .unwrap();
        assert_eq!(
            wait_for_connected(&host, conn_id, &mut rx, Duration::from_secs(1)).await,
            Err(ConnectFailure {
                reason: CloseReason::GeneralFailure,
                notify_peer: false,
            }),
            "已取消的连接不能因排队的 CONNECTED 回复成功，且引擎已取消时无需通知对端"
        );

        let _engine_rx = host.register_conn(conn_id);
        drop(tx);
        assert_eq!(
            wait_for_connected(&host, conn_id, &mut rx, Duration::from_secs(1)).await,
            Err(ConnectFailure {
                reason: CloseReason::GeneralFailure,
                notify_peer: false,
            }),
            "槽位通道已拆除时对端已知连接结束"
        );
        let (tx, mut rx) = mpsc::channel(1);
        assert_eq!(
            wait_for_connected(&host, conn_id, &mut rx, Duration::from_millis(20)).await,
            Err(ConnectFailure {
                reason: CloseReason::TimedOut,
                notify_peer: true,
            }),
            "对端无响应时应触发本地兜底超时而非永久悬挂，且必须通知对端取消拨号"
        );
        tx.send(Frame::new(conn_id, MsgType::Data, b"unexpected".to_vec()))
            .await
            .unwrap();
        assert_eq!(
            wait_for_connected(&host, conn_id, &mut rx, Duration::from_secs(1)).await,
            Err(ConnectFailure {
                reason: CloseReason::GeneralFailure,
                notify_peer: true,
            }),
            "非预期帧应保守通知对端拆除"
        );
        host.unregister_conn(conn_id);
        assert_eq!(
            wait_for_connected(&host, conn_id, &mut rx, Duration::from_secs(1)).await,
            Err(ConnectFailure {
                reason: CloseReason::GeneralFailure,
                notify_peer: false,
            })
        );
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
    }

    /// 目标不可达（连接被拒）：拨号失败应注销槽位并补发 MsgType::Close 通知发起方拆除。
    #[tokio::test]
    async fn test_unhandled_conn_to_refused_target_sends_close() {
        let (_dir, host_engine, peer_engine, mut peer_unhandled) =
            linked_engines("unhandled_refused");

        let closed = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("临时监听失败");
        let closed_addr = closed.local_addr().expect("local_addr");
        drop(closed);

        let conn_id = 21;
        let mut host_rx = host_engine.register_conn(conn_id);
        host_engine
            .send_ctrl(Frame::new(
                conn_id,
                MsgType::Connect,
                closed_addr.to_string().into_bytes(),
            ))
            .expect("发送 MsgType::Connect 失败");
        let unhandled = timeout(Duration::from_secs(5), peer_unhandled.recv())
            .await
            .expect("等待 CONNECT 上报超时")
            .expect("unhandled 通道已关闭");
        spawn_unhandled_conn_handler(peer_engine.clone(), unhandled, Role::Peer);

        // Windows loopback `TcpStream::connect` to a closed port spends ~2.0–2.1s in TCP SYN
        // retransmissions before returning `WSAECONNREFUSED`; allow ample headroom plus disk RTT.
        timeout(Duration::from_secs(8), host_engine.conn_cancelled(conn_id))
            .await
            .expect("拨号失败必须通过 MsgType::Close 取消发起方连接");
        if let Ok(frame) = host_rx.try_recv() {
            assert_eq!(frame.msg_type, MsgType::Close);
            assert_eq!(frame.conn_id, conn_id);
            assert_eq!(
                CloseReason::from_payload(&frame.payload),
                CloseReason::ConnectionRefused
            );
        }
        host_engine.unregister_conn(conn_id);
        wait_for_empty_slots(&host_engine, &peer_engine).await;
        host_engine.shutdown_all_conns();
        peer_engine.shutdown_all_conns();
    }

    #[tokio::test]
    async fn test_proxy_peer_reset_after_data_sends_ordered_fin() {
        let (_dir, host, peer, _unhandled) = linked_engines("rst_ordered_fin");
        let conn_id = 61;
        let host_rx = host.register_conn(conn_id);
        let mut peer_rx = peer.register_conn(conn_id);
        let (mut client_sock, stream) = tcp_pair().await;
        let proxy = tokio::spawn(handle_proxy_stream_with_rx(
            stream,
            ConnGuard::new(host.clone(), conn_id),
            host_rx,
            0,
        ));

        client_sock.write_all(b"tail-response").await.unwrap();
        let data_frame = timeout(Duration::from_secs(5), peer_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data_frame.msg_type, MsgType::Data);
        assert_eq!(data_frame.payload.as_ref(), b"tail-response");

        // 以 SO_LINGER(0) 强制触发 OS TCP RST，验证读端走 DATA 通道保序 FIN 而非 CTRL 通道 Close 超车
        socket2::SockRef::from(&client_sock)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client_sock);

        let fin_frame = timeout(Duration::from_secs(5), peer_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fin_frame.msg_type, MsgType::Fin);

        peer.send_data(Frame::new(conn_id, MsgType::Fin, vec![]))
            .await
            .unwrap();
        timeout(Duration::from_secs(5), proxy)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(host.conn_count(), 0);
        peer.unregister_conn(conn_id);
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
    }

    #[tokio::test]
    async fn test_proxy_peer_reset_with_initial_bytes_and_inbound_data_preserves_fin() {
        let (_dir, host, peer, mut peer_unhandled) = linked_engines("rst_initial_bytes");
        let conn_id = 62;
        let host_rx = host.register_conn(conn_id);
        let mut peer_rx = peer.register_conn(conn_id);
        let (client_sock, stream) = tcp_pair().await;

        host.send_data(Frame::new(conn_id, MsgType::Data, b"initial-body".to_vec()))
            .await
            .unwrap();
        let proxy = tokio::spawn(handle_proxy_stream_with_timeout(
            stream,
            ConnGuard::new(host.clone(), conn_id),
            host_rx,
            12,
            Duration::from_secs(5),
        ));

        let initial_frame = timeout(Duration::from_secs(5), peer_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(initial_frame.msg_type, MsgType::Data);
        assert_eq!(initial_frame.payload.as_ref(), b"initial-body");

        // 客户端仅通过 initial_rx_bytes 发送过首包即 RST（tx_to_tunnel_additional == 0）
        socket2::SockRef::from(&client_sock)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client_sock);

        let fin_frame = timeout(Duration::from_secs(5), peer_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fin_frame.msg_type, MsgType::Fin);

        // 对端随后下发在途数据与 FIN：write_loop 不得因写死 socket 而补发 CTRL Close 超车
        peer.send_data(Frame::new(
            conn_id,
            MsgType::Data,
            b"late-client-bytes".to_vec(),
        ))
        .await
        .unwrap();
        peer.send_data(Frame::new(conn_id, MsgType::Fin, vec![]))
            .await
            .unwrap();

        timeout(Duration::from_secs(5), proxy)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(host.conn_count(), 0);

        // 用 CTRL 哨兵帧验证本端未向对端发过任何多余的 MsgType::Close
        let sentinel_id = 9062;
        host.send_ctrl(Frame::new(
            sentinel_id,
            MsgType::Connect,
            b"127.0.0.1:1".to_vec(),
        ))
        .unwrap();
        let sentinel = timeout(Duration::from_secs(5), peer_unhandled.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sentinel.conn_id, sentinel_id);

        let cancelled = peer.conn_cancelled(conn_id);
        tokio::pin!(cancelled);
        std::future::poll_fn(|cx| {
            assert!(
                std::future::Future::poll(cancelled.as_mut(), cx).is_pending(),
                "对端 RST 保序 FIN 后不得补发 CTRL Close 截断在途帧"
            );
            std::task::Poll::Ready(())
        })
        .await;

        peer.unregister_conn(conn_id);
        peer.unregister_conn(sentinel_id);
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
    }

    #[tokio::test]
    async fn test_proxy_peer_reset_half_open_peer_times_out_and_cleans_slot() {
        let (_dir, host, peer, _unhandled) = linked_engines("rst_half_open_timeout");
        let conn_id = 63;
        let host_rx = host.register_conn(conn_id);
        let mut peer_rx = peer.register_conn(conn_id);
        let (mut client_sock, stream) = tcp_pair().await;
        let proxy = tokio::spawn(handle_proxy_stream_with_timeout(
            stream,
            ConnGuard::new(host.clone(), conn_id),
            host_rx,
            0,
            Duration::from_millis(80),
        ));

        client_sock.write_all(b"partial-tail").await.unwrap();
        let data_frame = timeout(Duration::from_secs(5), peer_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data_frame.msg_type, MsgType::Data);
        assert_eq!(data_frame.payload.as_ref(), b"partial-tail");

        socket2::SockRef::from(&client_sock)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client_sock);

        let fin_frame = timeout(Duration::from_secs(5), peer_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fin_frame.msg_type, MsgType::Fin);

        // 远端不回复 FIN/Close 时，宽限超时后应退出任务并通过 Close 回收两端槽位
        timeout(Duration::from_secs(5), proxy)
            .await
            .unwrap()
            .unwrap();
        timeout(Duration::from_secs(5), peer.conn_cancelled(conn_id))
            .await
            .expect("半开超时后必须通过 Close 通知对端释放槽位");
        assert_eq!(host.conn_count(), 0);
        peer.unregister_conn(conn_id);
        host.shutdown_all_conns();
        peer.shutdown_all_conns();
    }
}
