mod gateway;
mod mapping;
mod tunnel;

pub use gateway::{ProxyGatewayConfig, ProxyProtocol, bind_gateway, serve_gateway_reloadable};
pub use mapping::{MappingSpec, bind_mapping, serve_mapping_on, serve_mapping_reloadable};
pub use tunnel::process_unhandled_loop;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use log::warn;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::tunnel_async::TunnelAsyncEngine;

/// 监听器获取当前活跃隧道引擎的通道接收端：Host 为静态/按区重建引擎，Peer 随重连动态替换。
pub type EngineRx = watch::Receiver<Option<Arc<TunnelAsyncEngine>>>;

/// 为静态固定的隧道引擎构造 [`EngineRx`]。
pub fn static_engine_rx(engine: Arc<TunnelAsyncEngine>) -> EngineRx {
    watch::channel(Some(engine)).1
}

/// 为 TCP 连接设置 Keep-Alive 参数（10 秒空闲探测，3 秒重试间隔）。
fn apply_tcp_keepalive(stream: &TcpStream) -> std::io::Result<()> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(3));
    let sock_ref = socket2::SockRef::from(stream);
    sock_ref.set_tcp_keepalive(&keepalive)?;
    Ok(())
}

/// 为已建立的 TCP 连接应用统一的低延迟/探活选项。
///
/// `TCP_NODELAY` 必须显式设置在 accepted socket 上：监听 socket 的该选项是否会继承
/// 取决于平台与运行时实现，不能作为可靠保证。Keep-Alive 参数则用于尽早发现静默断链。
pub fn configure_accepted_stream(stream: &TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        warn!("设置 TCP_NODELAY 失败: {e}");
    }
    if let Err(e) = apply_tcp_keepalive(stream) {
        warn!("设置 TCP Keep-Alive 失败: {e}");
    }
}

/// 创建非阻塞 TcpListener，带 TCP_NODELAY 与 backlog 1024。
///
/// 地址复用选项仅在非 Windows 平台设置（见 `bind_socket`）：Unix 上 SO_REUSEADDR
/// 只是允许复用 TIME_WAIT 端口（便于快速重启），Windows 上它会让其他进程可抢占本进程
/// 正在监听的端口，因此在 Windows 保持与 `TcpListener::bind` 一致的默认语义。
///
/// `addr_str` 支持 `IP:Port`、`[IPv6]:Port` 与主机名（如 `localhost:8080`），
/// 行为对齐 `TcpListener::bind`：解析出多个候选地址时逐个尝试绑定，全部失败才返回错误。
pub async fn bind_tcp_listener(addr_str: &str) -> std::io::Result<TcpListener> {
    let addrs = tokio::net::lookup_host(addr_str).await.map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("无法解析监听地址 '{addr_str}': {e}"),
        )
    })?;

    let mut last_err = None;
    for addr in addrs {
        match bind_socket(addr) {
            Ok(listener) => return Ok(listener),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("监听地址 '{addr_str}' 未解析出任何地址"),
        )
    }))
}

/// 以 TCP_NODELAY + backlog 1024 绑定单个已解析地址；地址复用选项按平台区分（见下）。
fn bind_socket(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    // 平台差异（显式决定，勿随手去掉 cfg）：
    // - Unix：SO_REUSEADDR 只放宽 TIME_WAIT 端口的复用，进程重启时不会 EADDRINUSE，
    //   且不允许两个活跃监听套接字共用同一 ip:port（抢占需要 SO_REUSEPORT），无劫持风险。
    // - Windows：SO_REUSEADDR 语义完全不同，Microsoft 文档 "Using SO_REUSEADDR and
    //   SO_EXCLUSIVEADDRUSE" 明确：第二个 bind 携带该选项时可以抢占（hijack）已被其他
    //   进程监听的端口，且"哪个套接字收到数据"变得不确定。本项目主战场是 Windows，
    //   因此这里刻意不设置它，保持 `TcpListener::bind` 的默认（第二次绑定同一 ip:port 失败）。
    #[cfg(not(windows))]
    socket.set_reuse_address(true)?;
    socket.set_tcp_nodelay(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use crate::disk_session::DiskSession;
    use crate::disk_transport::DiskTransportConfig;
    use crate::tunnel_async::UnhandledConn;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::sync::mpsc;
    use tokio::time::{sleep, timeout};

    /// RAII 临时目录守卫：为每个测试分配唯一路径并在 Drop 时清理。
    pub(crate) struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        pub(crate) fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let safe_tag: String = tag
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let path = std::env::temp_dir().join(format!(
                "disk_proxy_proxy_test_{safe_tag}_{}_{seq}_{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("failed to create test temp dir");
            Self { path }
        }

        pub(crate) fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    pub(crate) fn fast_test_transport_config() -> DiskTransportConfig {
        DiskTransportConfig {
            batch_window: Duration::from_millis(2),
            max_batch_bytes: 512 * 1024,
            max_inflight_batches: 16,
            max_inflight_bytes: 16 * 1024 * 1024,
            poll_interval: Duration::from_millis(5),
            idle_poll_interval: Duration::from_millis(10),
            enable_change_notify: false,
            ..DiskTransportConfig::default()
        }
    }

    pub(crate) fn linked_engines(
        tag: &str,
    ) -> (
        TestDir,
        Arc<TunnelAsyncEngine>,
        Arc<TunnelAsyncEngine>,
        mpsc::UnboundedReceiver<UnhandledConn>,
    ) {
        let dir = TestDir::new(tag);
        let cfg = fast_test_transport_config();
        let host = DiskSession::new_host(dir.path(), "default", "test", Duration::ZERO).unwrap();
        let peer = DiskSession::attach(dir.path(), "default", "test", 0).unwrap();
        let (host_engine, _) = TunnelAsyncEngine::new(host, cfg.clone());
        let (peer_engine, unhandled) = TunnelAsyncEngine::new(peer, cfg);
        (dir, host_engine, peer_engine, unhandled)
    }

    pub(crate) async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        configure_accepted_stream(&server);
        (client, server)
    }

    pub(crate) async fn wait_for_empty_slots(
        host: &TunnelAsyncEngine,
        peer: &TunnelAsyncEngine,
    ) {
        timeout(Duration::from_secs(5), async {
            while host.conn_count() != 0 || peer.conn_count() != 0 {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("连接结束后两端 conn 槽位必须全部注销");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn test_bind_tcp_listener_bind_and_connect() {
        let listener = bind_tcp_listener("127.0.0.1:0")
            .await
            .expect("Failed to create listener");
        let local_addr = listener.local_addr().expect("Failed to get local addr");

        let handle = tokio::spawn(async move {
            let (stream, _peer) = listener.accept().await.expect("Accept failed");
            configure_accepted_stream(&stream);
            let mut buf = [0u8; 4];
            let mut reader = stream;
            reader.read_exact(&mut buf).await.expect("Read failed");
            assert_eq!(&buf, b"ping");
        });

        let mut client = TcpStream::connect(local_addr)
            .await
            .expect("Connect failed");
        client.write_all(b"ping").await.expect("Write failed");

        handle.await.expect("Server task failed");
    }

    /// 主机名监听：与 `TcpListener::bind` 一致，解析出多个候选地址时逐个尝试绑定。
    #[tokio::test]
    async fn test_bind_tcp_listener_accepts_hostname() {
        let listener = bind_tcp_listener("localhost:0")
            .await
            .expect("主机名监听地址应可绑定");
        assert!(listener.local_addr().expect("local_addr").port() > 0);

        let err = bind_tcp_listener("not a valid address")
            .await
            .expect_err("非法监听地址必须报错而不是 panic");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// 安全回归：监听套接字不得静默抢占已被同地址活跃监听的端口。
    #[tokio::test]
    async fn test_bind_tcp_listener_rejects_active_port_conflict() {
        let first = bind_tcp_listener("127.0.0.1:0")
            .await
            .expect("首个监听应成功");
        let addr = first.local_addr().expect("local_addr");

        let err = bind_tcp_listener(&addr.to_string())
            .await
            .expect_err("同一地址的第二次监听必须失败，而不是抢占活跃端口");
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
            ),
            "第二次绑定应以地址冲突类错误失败，实际: {err}"
        );

        assert!(first.local_addr().is_ok());
    }
}
