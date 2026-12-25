use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use disk_proxy_lib::config::{MappingDirection, MappingEntry, PeerRuntimeConfig};
use disk_proxy_lib::disk_io;
use disk_proxy_lib::disk_session::{
    DEFAULT_HEARTBEAT_TIMEOUT, DiskSession, HeartbeatTracker, generate_epoch,
};
use disk_proxy_lib::disk_transport::{DiskTransportConfig, TransportMode};
use disk_proxy_lib::listener_manager::{MappingManager, ProxyGatewayManager};
use disk_proxy_lib::protocol::{HOST_CONN_ID_BASE, PEER_CONN_ID_BASE, Role};
use disk_proxy_lib::proxy::{
    MappingSpec, ProxyGatewayConfig, bind_tcp_listener, process_unhandled_loop,
    serve_gateway_reloadable, serve_mapping_on, static_engine_rx,
};
use disk_proxy_lib::tunnel_async::TunnelAsyncEngine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

/// RAII temporary root directory removed automatically on drop.
struct TempRoot {
    path: PathBuf,
}

impl TempRoot {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "disk_proxy_it_{label}_{}_{seq}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp integration dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn fast_transport_cfg() -> DiskTransportConfig {
    DiskTransportConfig {
        mode: TransportMode::Spool,
        batch_window: Duration::from_millis(2),
        max_batch_bytes: 256 * 1024,
        max_inflight_batches: 16,
        max_inflight_bytes: 8 * 1024 * 1024,
        poll_interval: Duration::from_millis(5),
        idle_poll_interval: Duration::from_millis(10),
        enable_change_notify: false,
        ..DiskTransportConfig::default()
    }
}

fn fast_slot_transport_cfg(ctrl_slots: usize, data_slots: usize) -> DiskTransportConfig {
    DiskTransportConfig {
        mode: TransportMode::Slot,
        ctrl_slots,
        data_slots,
        corrupt_grace: Duration::from_secs(3),
        batch_window: Duration::from_millis(2),
        max_batch_bytes: 256 * 1024,
        max_inflight_batches: data_slots,
        max_inflight_bytes: 8 * 1024 * 1024,
        poll_interval: Duration::from_millis(5),
        idle_poll_interval: Duration::from_millis(10),
        enable_change_notify: false,
    }
}

async fn reserve_free_port() -> u16 {
    let listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let _ = stream.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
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

async fn wait_for_empty_slots(host: &TunnelAsyncEngine, peer: &TunnelAsyncEngine) {
    timeout(Duration::from_secs(5), async {
        while host.conn_count() != 0 || peer.conn_count() != 0 {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("both endpoints must unregister all conn slots");
}

async fn stream_echo_verify(addr: SocketAddr, payload: Vec<u8>) {
    let stream = TcpStream::connect(addr).await.expect("connect proxy");
    let _ = stream.set_nodelay(true);
    let (mut reader, mut writer) = stream.into_split();
    let expected = payload.clone();

    let write_task = tokio::spawn(async move {
        for chunk in payload.chunks(32 * 1024) {
            writer.write_all(chunk).await.expect("write stream chunk");
        }
        writer.shutdown().await.expect("half-close client");
    });

    let mut received = Vec::with_capacity(expected.len());
    timeout(Duration::from_secs(20), reader.read_to_end(&mut received))
        .await
        .expect("echo stream timed out")
        .expect("read echoed stream");
    write_task.await.expect("write task panicked");

    assert_eq!(received.len(), expected.len(), "byte count mismatch");
    assert_eq!(received, expected, "stream byte corruption detected");
}

async fn socks4_connect(client: &mut TcpStream, target: SocketAddr) -> [u8; 8] {
    let IpAddr::V4(ip) = target.ip() else {
        panic!("IPv4 target required");
    };
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&target.port().to_be_bytes());
    req.extend_from_slice(&ip.octets());
    req.push(0x00);
    client.write_all(&req).await.unwrap();
    let mut reply = [0u8; 8];
    timeout(Duration::from_secs(5), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    reply
}

async fn socks4a_connect(client: &mut TcpStream, domain: &str, port: u16) -> [u8; 8] {
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&port.to_be_bytes());
    req.extend_from_slice(&[0, 0, 0, 1]);
    req.extend_from_slice(b"it\0");
    req.extend_from_slice(domain.as_bytes());
    req.push(0x00);
    client.write_all(&req).await.unwrap();
    let mut reply = [0u8; 8];
    timeout(Duration::from_secs(5), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    reply
}

async fn socks5_connect_ipv4(client: &mut TcpStream, target: SocketAddr) -> [u8; 10] {
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting_reply = [0u8; 2];
    timeout(
        Duration::from_secs(5),
        client.read_exact(&mut greeting_reply),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(greeting_reply, [0x05, 0x00]);

    let IpAddr::V4(ip) = target.ip() else {
        panic!("IPv4 target required");
    };
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&req).await.unwrap();

    let mut reply = [0u8; 10];
    timeout(Duration::from_secs(5), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    reply
}

async fn socks5_connect_domain(client: &mut TcpStream, domain: &str, port: u16) -> [u8; 10] {
    client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut greeting_reply = [0u8; 2];
    timeout(
        Duration::from_secs(5),
        client.read_exact(&mut greeting_reply),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(greeting_reply, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    client.write_all(&req).await.unwrap();

    let mut reply = [0u8; 10];
    timeout(Duration::from_secs(5), client.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    reply
}

/// 1. Static forward (`HostToPeer`) & reverse (`PeerToHost`) mappings with multi-MB streaming
///    under tight sliding-window backpressure (`max_inflight_batches = 3`).
#[tokio::test]
async fn test_static_forward_and_reverse_mappings_with_streaming_backpressure() {
    let root = TempRoot::new("mappings_backpressure");
    let cfg = DiskTransportConfig {
        mode: TransportMode::Spool,
        batch_window: Duration::from_millis(2),
        max_batch_bytes: 64 * 1024,
        max_inflight_batches: 3,
        max_inflight_bytes: 256 * 1024,
        poll_interval: Duration::from_millis(5),
        idle_poll_interval: Duration::from_millis(10),
        enable_change_notify: false,
        ..DiskTransportConfig::default()
    };
    cfg.validate().unwrap();

    let host_session = DiskSession::new_host(root.path(), "default", "zone1", Duration::ZERO)
        .expect("init host session");
    let peer_session =
        DiskSession::attach(root.path(), "default", "zone1", 0).expect("attach peer session");
    let (host_engine, host_unhandled) = TunnelAsyncEngine::new(host_session, cfg.clone());
    let (peer_engine, peer_unhandled) = TunnelAsyncEngine::new(peer_session, cfg);

    let host_dispatch = tokio::spawn(process_unhandled_loop(
        host_engine.clone(),
        host_unhandled,
        Role::Host,
    ));
    let peer_dispatch = tokio::spawn(process_unhandled_loop(
        peer_engine.clone(),
        peer_unhandled,
        Role::Peer,
    ));

    let peer_echo_addr = spawn_echo_server().await;
    let host_echo_addr = spawn_echo_server().await;
    let fwd_port = reserve_free_port().await;
    let rev_port = reserve_free_port().await;

    let entries = vec![
        MappingEntry {
            host_addr: format!("127.0.0.1:{fwd_port}"),
            peer_addr: peer_echo_addr.to_string(),
            direction: MappingDirection::HostToPeer,
        },
        MappingEntry {
            host_addr: host_echo_addr.to_string(),
            peer_addr: format!("127.0.0.1:{rev_port}"),
            direction: MappingDirection::PeerToHost,
        },
    ];

    let mut host_mgr = MappingManager::empty(
        Role::Host,
        "zone1".to_string(),
        static_engine_rx(host_engine.clone()),
        Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
    );
    let mut peer_mgr = MappingManager::empty(
        Role::Peer,
        "zone1".to_string(),
        static_engine_rx(peer_engine.clone()),
        Arc::new(AtomicU32::new(PEER_CONN_ID_BASE)),
    );
    assert_eq!(host_mgr.reconcile_mappings(&entries).await.added, 1);
    assert_eq!(peer_mgr.reconcile_mappings(&entries).await.added, 1);

    // Forward multi-MB stream (2.5 MiB > 10x max_inflight_bytes -> exercises sliding window!)
    let fwd_payload: Vec<u8> = (0usize..(2_560 * 1024))
        .map(|i| ((i.wrapping_mul(31) + 17) & 0xFF) as u8)
        .collect();
    stream_echo_verify(format!("127.0.0.1:{fwd_port}").parse().unwrap(), fwd_payload).await;

    // Reverse multi-MB stream (1.5 MiB PeerToHost)
    let rev_payload: Vec<u8> = (0usize..(1_536 * 1024))
        .map(|i| ((i.wrapping_mul(17) + 53) & 0xFF) as u8)
        .collect();
    stream_echo_verify(format!("127.0.0.1:{rev_port}").parse().unwrap(), rev_payload).await;

    wait_for_empty_slots(&host_engine, &peer_engine).await;

    host_mgr.shutdown_all().await;
    peer_mgr.shutdown_all().await;
    host_engine.shutdown_all_conns();
    peer_engine.shutdown_all_conns();
    timeout(Duration::from_secs(2), host_dispatch)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), peer_dispatch)
        .await
        .unwrap()
        .unwrap();
}

/// 2. Dynamic gateways: SOCKS4, SOCKS4a, SOCKS5 (IPv4 + domain), HTTP CONNECT (with trailing bytes),
///    plain HTTP rewrite, Mixed auto-detection in BOTH directions (Host->Peer & Peer->Host),
///    and refused-target protocol error replies (SOCKS4 0x5B, SOCKS5 0x05, HTTP 502).
#[tokio::test]
async fn test_dynamic_gateways_all_protocols_both_directions_and_error_replies() {
    let root = TempRoot::new("dynamic_gateways");
    let cfg = fast_transport_cfg();
    let host_session = DiskSession::new_host(root.path(), "default", "gw", Duration::ZERO).unwrap();
    let peer_session = DiskSession::attach(root.path(), "default", "gw", 0).unwrap();
    let (host_engine, host_unhandled) = TunnelAsyncEngine::new(host_session, cfg.clone());
    let (peer_engine, peer_unhandled) = TunnelAsyncEngine::new(peer_session, cfg);

    let host_dispatch = tokio::spawn(process_unhandled_loop(
        host_engine.clone(),
        host_unhandled,
        Role::Host,
    ));
    let peer_dispatch = tokio::spawn(process_unhandled_loop(
        peer_engine.clone(),
        peer_unhandled,
        Role::Peer,
    ));

    let echo_addr = spawn_echo_server().await;

    // Plain HTTP backend validating rewritten request line and Connection: close.
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let http_backend = tokio::spawn(async move {
        let (mut stream, _) = http_listener.accept().await.unwrap();
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            req_buf.extend_from_slice(&tmp[..n]);
            if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8(req_buf).unwrap();
        assert!(
            text.starts_with("GET /api/ping?x=1 HTTP/1.1\r\n"),
            "unexpected rewritten request: {text}"
        );
        assert!(
            !text.to_ascii_lowercase().contains("proxy-connection"),
            "proxy-connection must be stripped: {text}"
        );
        assert!(
            text.contains("Connection: close\r\n\r\n"),
            "Connection: close must be injected: {text}"
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });

    // Closed port for ConnectionRefused checks.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    // Host->Peer Mixed gateway
    let host_gw_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let host_gw_addr = host_gw_listener.local_addr().unwrap();
    let (host_gw_tx, host_gw_rx) = watch::channel(
        ProxyGatewayConfig::parse(&format!("mixed://{host_gw_addr}")).unwrap(),
    );
    let host_gw_task = tokio::spawn(serve_gateway_reloadable(
        host_gw_listener,
        host_gw_rx,
        static_engine_rx(host_engine.clone()),
        Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
        Role::Host,
    ));

    // Peer->Host Mixed gateway
    let peer_gw_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let peer_gw_addr = peer_gw_listener.local_addr().unwrap();
    let (peer_gw_tx, peer_gw_rx) = watch::channel(
        ProxyGatewayConfig::parse(&format!("mixed://{peer_gw_addr}")).unwrap(),
    );
    let peer_gw_task = tokio::spawn(serve_gateway_reloadable(
        peer_gw_listener,
        peer_gw_rx,
        static_engine_rx(peer_engine.clone()),
        Arc::new(AtomicU32::new(PEER_CONN_ID_BASE)),
        Role::Peer,
    ));

    // (a) SOCKS4 via Host->Peer Mixed
    {
        let mut c = TcpStream::connect(host_gw_addr).await.unwrap();
        let reply = socks4_connect(&mut c, echo_addr).await;
        assert_eq!(&reply[..2], &[0x00, 0x5A]);
        c.write_all(b"hello-socks4").await.unwrap();
        c.shutdown().await.unwrap();
        let mut out = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out, b"hello-socks4");
    }

    // (b) SOCKS4a (domain) via Host->Peer Mixed
    {
        let mut c = TcpStream::connect(host_gw_addr).await.unwrap();
        let reply = socks4a_connect(&mut c, "localhost", echo_addr.port()).await;
        assert_eq!(&reply[..2], &[0x00, 0x5A]);
        c.write_all(b"hello-socks4a").await.unwrap();
        c.shutdown().await.unwrap();
        let mut out = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out, b"hello-socks4a");
    }

    // (c) SOCKS5 (IPv4 & domain) via Host->Peer Mixed
    {
        let mut c = TcpStream::connect(host_gw_addr).await.unwrap();
        let reply = socks5_connect_ipv4(&mut c, echo_addr).await;
        assert_eq!(&reply[..2], &[0x05, 0x00]);
        c.write_all(b"hello-socks5-v4").await.unwrap();
        c.shutdown().await.unwrap();
        let mut out = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out, b"hello-socks5-v4");

        let mut c2 = TcpStream::connect(host_gw_addr).await.unwrap();
        let reply2 = socks5_connect_domain(&mut c2, "localhost", echo_addr.port()).await;
        assert_eq!(&reply2[..2], &[0x05, 0x00]);
        c2.write_all(b"hello-socks5-dom").await.unwrap();
        c2.shutdown().await.unwrap();
        let mut out2 = Vec::new();
        timeout(Duration::from_secs(5), c2.read_to_end(&mut out2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out2, b"hello-socks5-dom");
    }

    // (d) HTTP CONNECT with pipelined trailing bytes via Host->Peer Mixed
    {
        let mut c = TcpStream::connect(host_gw_addr).await.unwrap();
        let req = format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\nearly-payload"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp_header = vec![0u8; "HTTP/1.1 200 Connection Established\r\n\r\n".len()];
        timeout(Duration::from_secs(5), c.read_exact(&mut resp_header))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp_header, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        c.write_all(b"+later").await.unwrap();
        c.shutdown().await.unwrap();
        let mut body = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"early-payload+later");
    }

    // (e) Plain HTTP proxy request rewrite via Host->Peer Mixed
    {
        let mut c = TcpStream::connect(host_gw_addr).await.unwrap();
        let req = format!(
            "GET http://{http_addr}/api/ping?x=1 HTTP/1.1\r\nHost: {http_addr}\r\nProxy-Connection: keep-alive\r\n\r\n"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        timeout(Duration::from_secs(5), c.read_to_string(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(resp.contains("200 OK") && resp.ends_with("pong"), "{resp}");
    }
    timeout(Duration::from_secs(2), http_backend)
        .await
        .unwrap()
        .unwrap();

    // (f) Peer->Host reverse direction via Peer Mixed gateway (SOCKS5 + HTTP CONNECT)
    {
        let mut c = TcpStream::connect(peer_gw_addr).await.unwrap();
        let reply = socks5_connect_ipv4(&mut c, echo_addr).await;
        assert_eq!(&reply[..2], &[0x05, 0x00]);
        c.write_all(b"reverse-socks5").await.unwrap();
        c.shutdown().await.unwrap();
        let mut out = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out, b"reverse-socks5");

        let mut c2 = TcpStream::connect(peer_gw_addr).await.unwrap();
        let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\nrev-http");
        c2.write_all(req.as_bytes()).await.unwrap();
        let mut resp_header = vec![0u8; "HTTP/1.1 200 Connection Established\r\n\r\n".len()];
        timeout(Duration::from_secs(5), c2.read_exact(&mut resp_header))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp_header, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        c2.shutdown().await.unwrap();
        let mut body = Vec::new();
        timeout(Duration::from_secs(5), c2.read_to_end(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"rev-http");
    }

    // (g) Refused-target protocol error replies: SOCKS4 0x5B, SOCKS5 0x05, HTTP 502
    {
        let mut c4 = TcpStream::connect(host_gw_addr).await.unwrap();
        let r4 = socks4_connect(&mut c4, closed_addr).await;
        assert_eq!(&r4[..2], &[0x00, 0x5B]);

        let mut c5 = TcpStream::connect(host_gw_addr).await.unwrap();
        let r5 = socks5_connect_ipv4(&mut c5, closed_addr).await;
        assert_eq!(&r5[..2], &[0x05, 0x05]);

        let mut ch = TcpStream::connect(host_gw_addr).await.unwrap();
        ch.write_all(
            format!("CONNECT {closed_addr} HTTP/1.1\r\nHost: {closed_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = String::new();
        timeout(Duration::from_secs(5), ch.read_to_string(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(resp.contains("502 Bad Gateway"), "{resp}");
    }

    wait_for_empty_slots(&host_engine, &peer_engine).await;

    drop(host_gw_tx);
    drop(peer_gw_tx);
    timeout(Duration::from_secs(2), host_gw_task)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), peer_gw_task)
        .await
        .unwrap()
        .unwrap();
    host_engine.shutdown_all_conns();
    peer_engine.shutdown_all_conns();
    timeout(Duration::from_secs(2), host_dispatch)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), peer_dispatch)
        .await
        .unwrap()
        .unwrap();
}

/// 3. TCP half-close: FIN strictly ordered after DATA preserves delayed backend response.
#[tokio::test]
async fn test_tcp_half_close_fin_ordered_after_data_preserves_delayed_response() {
    let root = TempRoot::new("half_close");
    let cfg = fast_transport_cfg();
    let host_session = DiskSession::new_host(root.path(), "default", "fin", Duration::ZERO).unwrap();
    let peer_session = DiskSession::attach(root.path(), "default", "fin", 0).unwrap();
    let (host_engine, _) = TunnelAsyncEngine::new(host_session, cfg.clone());
    let (peer_engine, peer_unhandled) = TunnelAsyncEngine::new(peer_session, cfg);
    let peer_dispatch = tokio::spawn(process_unhandled_loop(
        peer_engine.clone(),
        peer_unhandled,
        Role::Peer,
    ));

    let req_bytes: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
    let resp_bytes: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    let expected_req = req_bytes.clone();
    let expected_resp = resp_bytes.clone();

    let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend_listener.local_addr().unwrap();
    let backend_task = tokio::spawn(async move {
        let (mut s, _) = backend_listener.accept().await.unwrap();
        let mut received = Vec::new();
        s.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, expected_req);
        // Delay response AFTER receiving client's FIN to ensure reverse half stays open.
        sleep(Duration::from_millis(80)).await;
        s.write_all(&resp_bytes).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let proxy_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let map_task = tokio::spawn(serve_mapping_on(
        proxy_listener,
        MappingSpec {
            target_addr: backend_addr.to_string(),
            role: Role::Host,
        },
        static_engine_rx(host_engine.clone()),
        Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
    ));

    let mut client = TcpStream::connect(proxy_addr).await.unwrap();
    client.write_all(&req_bytes).await.unwrap();
    client.shutdown().await.unwrap();

    let mut got_resp = Vec::new();
    timeout(Duration::from_secs(10), client.read_to_end(&mut got_resp))
        .await
        .expect("delayed half-close response timed out")
        .unwrap();
    assert_eq!(got_resp, expected_resp);

    backend_task.await.unwrap();
    wait_for_empty_slots(&host_engine, &peer_engine).await;

    map_task.abort();
    host_engine.shutdown_all_conns();
    peer_engine.shutdown_all_conns();
    timeout(Duration::from_secs(2), peer_dispatch)
        .await
        .unwrap()
        .unwrap();
}

/// 4. `MsgType::ConfigSync` end-to-end push: encode `PeerRuntimeConfig` on Host, push via
///    `send_config_sync`, decode on Peer, bind listeners via `MappingManager`/`ProxyGatewayManager`,
///    and verify live TCP traffic plus hot removal.
#[tokio::test]
async fn test_config_sync_end_to_end_push_and_serve_traffic() {
    let root = TempRoot::new("config_sync");
    let cfg = fast_transport_cfg();
    let host_session =
        DiskSession::new_host(root.path(), "default", "cfg", Duration::ZERO).unwrap();
    let peer_session = DiskSession::attach(root.path(), "default", "cfg", 0).unwrap();
    let (host_engine, host_unhandled) = TunnelAsyncEngine::new(host_session, cfg.clone());
    let (peer_engine, _peer_unhandled, mut config_rx) =
        TunnelAsyncEngine::new_with_config_channel(peer_session, cfg);

    let host_dispatch = tokio::spawn(process_unhandled_loop(
        host_engine.clone(),
        host_unhandled,
        Role::Host,
    ));

    let host_echo_addr = spawn_echo_server().await;
    let peer_gw_port = reserve_free_port().await;
    let peer_map_port = reserve_free_port().await;

    let runtime_cfg = PeerRuntimeConfig {
        peer_proxies: vec![format!("mixed://127.0.0.1:{peer_gw_port}")],
        reverse_mappings: vec![MappingEntry {
            host_addr: host_echo_addr.to_string(),
            peer_addr: format!("127.0.0.1:{peer_map_port}"),
            direction: MappingDirection::PeerToHost,
        }],
    };
    let encoded = runtime_cfg.encode_json().expect("encode PeerRuntimeConfig");
    host_engine
        .send_config_sync(encoded)
        .expect("send_config_sync");

    let received_bytes = timeout(Duration::from_secs(5), config_rx.recv())
        .await
        .expect("ConfigSync recv timed out")
        .expect("config_rx closed");
    let decoded = PeerRuntimeConfig::decode_json(&received_bytes).expect("decode ConfigSync");
    assert_eq!(decoded, runtime_cfg);

    let peer_engine_rx = static_engine_rx(peer_engine.clone());
    let next_conn_id = Arc::new(AtomicU32::new(PEER_CONN_ID_BASE));
    let mut peer_map_mgr = MappingManager::empty(
        Role::Peer,
        "cfg".to_string(),
        peer_engine_rx.clone(),
        next_conn_id.clone(),
    );
    let mut peer_gw_mgr = ProxyGatewayManager::empty(
        Role::Peer,
        "cfg".to_string(),
        peer_engine_rx,
        next_conn_id,
    );

    let parsed_gateways: Vec<ProxyGatewayConfig> = decoded
        .peer_proxies
        .iter()
        .map(|u| ProxyGatewayConfig::parse(u).unwrap())
        .collect();
    assert_eq!(
        peer_map_mgr
            .reconcile_mappings(&decoded.reverse_mappings)
            .await
            .added,
        1
    );
    assert_eq!(
        peer_gw_mgr.reconcile_gateways(&parsed_gateways).await.added,
        1
    );

    // Verify synced reverse mapping serves live traffic.
    stream_echo_verify(
        format!("127.0.0.1:{peer_map_port}").parse().unwrap(),
        b"config-sync-mapping-payload".to_vec(),
    )
    .await;

    // Verify synced Peer Mixed gateway serves SOCKS5 traffic.
    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{peer_gw_port}"))
            .await
            .unwrap();
        let reply = socks5_connect_ipv4(&mut c, host_echo_addr).await;
        assert_eq!(&reply[..2], &[0x05, 0x00]);
        c.write_all(b"config-sync-gateway-payload").await.unwrap();
        c.shutdown().await.unwrap();
        let mut out = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out, b"config-sync-gateway-payload");
    }

    // Push updated ConfigSync removing the reverse mapping and verify port release.
    let updated_cfg = PeerRuntimeConfig {
        peer_proxies: runtime_cfg.peer_proxies.clone(),
        reverse_mappings: Vec::new(),
    };
    host_engine
        .send_config_sync(updated_cfg.encode_json().unwrap())
        .unwrap();
    let updated_bytes = timeout(Duration::from_secs(5), config_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let decoded2 = PeerRuntimeConfig::decode_json(&updated_bytes).unwrap();
    let map_summary = peer_map_mgr
        .reconcile_mappings(&decoded2.reverse_mappings)
        .await;
    assert_eq!(map_summary.removed, 1);
    assert_eq!(peer_map_mgr.active_count(), 0);
    assert!(
        bind_tcp_listener(&format!("127.0.0.1:{peer_map_port}"))
            .await
            .is_ok()
    );

    wait_for_empty_slots(&host_engine, &peer_engine).await;
    peer_map_mgr.shutdown_all().await;
    peer_gw_mgr.shutdown_all().await;
    host_engine.shutdown_all_conns();
    peer_engine.shutdown_all_conns();
    timeout(Duration::from_secs(2), host_dispatch)
        .await
        .unwrap()
        .unwrap();
}

/// 5. Session takeover & clock-skew-immune recovery:
///    Host resets to `gen + 1`, old engines cancel, old `g<old>` dir is cleaned up,
///    Peer observes monotonic `HeartbeatTracker` progression, re-attaches via `attach_managed`,
///    and serves new TCP traffic cleanly.
#[tokio::test]
async fn test_session_takeover_and_clock_skew_immune_recovery() {
    let root = TempRoot::new("takeover_recovery");
    let cfg = fast_transport_cfg();
    let peer_epoch = generate_epoch();
    let mut host_hb = HeartbeatTracker::new(DEFAULT_HEARTBEAT_TIMEOUT);

    // Gen 1 init + clock-skew-immune heartbeat confirmation.
    let host1 = DiskSession::new_host(root.path(), "default", "rec", Duration::ZERO).unwrap();
    assert_eq!(host1.session_gen, 1);
    let zone_dir = host1.zone_dir().to_path_buf();

    let t0 = Instant::now();
    let hb1 = DiskSession::read_host_heartbeat_at(&zone_dir)
        .unwrap()
        .unwrap();
    host_hb.observe(hb1.session_gen, hb1.hb_seq, t0);
    assert!(
        DiskSession::attach_managed(root.path(), "default", "rec", 0, peer_epoch, &host_hb, t0)
            .is_err(),
        "single heartbeat sample must not confirm liveness"
    );

    host1.touch_host_heartbeat().unwrap();
    let hb2 = DiskSession::read_host_heartbeat_at(&zone_dir)
        .unwrap()
        .unwrap();
    let t1 = t0 + Duration::from_millis(50);
    host_hb.observe(hb2.session_gen, hb2.hb_seq, t1);
    assert!(host_hb.is_confirmed_live(t1));

    let peer1 =
        DiskSession::attach_managed(root.path(), "default", "rec", 0, peer_epoch, &host_hb, t1)
            .expect("peer1 managed attach should succeed");
    assert_eq!(peer1.session_gen, 1);

    let (host_engine1, _) = TunnelAsyncEngine::new(host1, cfg.clone());
    let (peer_engine1, peer_unhandled1) = TunnelAsyncEngine::new(peer1, cfg.clone());
    let peer_dispatch1 = tokio::spawn(process_unhandled_loop(
        peer_engine1.clone(),
        peer_unhandled1,
        Role::Peer,
    ));

    let echo_addr = spawn_echo_server().await;
    let proxy_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (engine_tx, engine_rx) = watch::channel(Some(host_engine1.clone()));
    let map_task = tokio::spawn(serve_mapping_on(
        proxy_listener,
        MappingSpec {
            target_addr: echo_addr.to_string(),
            role: Role::Host,
        },
        engine_rx,
        Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
    ));

    // Confirm gen 1 serves TCP traffic cleanly.
    stream_echo_verify(proxy_addr, b"gen1-traffic-ok".to_vec()).await;
    wait_for_empty_slots(&host_engine1, &peer_engine1).await;

    // Host takeover to gen 2: old g1 dir is removed and both gen 1 engines cancel automatically.
    let host2 =
        DiskSession::new_host(root.path(), "default", "rec", Duration::from_millis(20)).unwrap();
    assert_eq!(host2.session_gen, 2);
    assert!(
        !disk_io::gen_dir(&zone_dir, 1).exists(),
        "stale g1 directory must be cleaned up on takeover"
    );

    timeout(Duration::from_secs(3), host_engine1.cancelled())
        .await
        .expect("old host engine must cancel after takeover");
    timeout(Duration::from_secs(3), peer_engine1.cancelled())
        .await
        .expect("old peer engine must cancel after takeover");
    timeout(Duration::from_secs(2), peer_dispatch1)
        .await
        .unwrap()
        .unwrap();

    // Peer observes gen 2 heartbeat progression through the same HeartbeatTracker.
    let t2 = t1 + Duration::from_millis(100);
    let hb_g2_1 = DiskSession::read_host_heartbeat_at(&zone_dir)
        .unwrap()
        .unwrap();
    assert_eq!(hb_g2_1.session_gen, 2);
    host_hb.observe(hb_g2_1.session_gen, hb_g2_1.hb_seq, t2);
    assert!(!host_hb.is_confirmed_live(t2));
    assert!(
        DiskSession::attach_managed(root.path(), "default", "rec", 1, peer_epoch, &host_hb, t2)
            .is_err(),
        "gen 2 requires fresh monotonic progression before attach"
    );

    host2.touch_host_heartbeat().unwrap();
    let hb_g2_2 = DiskSession::read_host_heartbeat_at(&zone_dir)
        .unwrap()
        .unwrap();
    let t3 = t2 + Duration::from_millis(50);
    host_hb.observe(hb_g2_2.session_gen, hb_g2_2.hb_seq, t3);
    assert!(host_hb.is_confirmed_live(t3));

    let peer2 =
        DiskSession::attach_managed(root.path(), "default", "rec", 1, peer_epoch, &host_hb, t3)
            .expect("peer2 managed attach on gen 2 should succeed");
    assert_eq!(peer2.session_gen, 2);

    let (host_engine2, _) = TunnelAsyncEngine::new(host2, cfg.clone());
    let (peer_engine2, peer_unhandled2) = TunnelAsyncEngine::new(peer2, cfg);
    let peer_dispatch2 = tokio::spawn(process_unhandled_loop(
        peer_engine2.clone(),
        peer_unhandled2,
        Role::Peer,
    ));

    // Swap live engine in existing listener and confirm gen 2 TCP traffic works seamlessly.
    engine_tx.send_replace(Some(host_engine2.clone()));
    stream_echo_verify(proxy_addr, b"gen2-recovered-traffic-ok".to_vec()).await;
    wait_for_empty_slots(&host_engine2, &peer_engine2).await;

    map_task.abort();
    host_engine2.shutdown_all_conns();
    peer_engine2.shutdown_all_conns();
    timeout(Duration::from_secs(2), peer_dispatch2)
        .await
        .unwrap()
        .unwrap();
}

/// 6. Concurrent multi-connection stress test: 16 simultaneous bidirectional TCP streams
///    (8 static mapping + 8 SOCKS5 over Mixed gateway) over one disk tunnel, verifying
///    100% byte integrity and zero leaked `conn_count()` after close.
#[tokio::test]
async fn test_concurrent_multi_connection_stress_and_zero_leaked_slots() {
    let root = TempRoot::new("concurrent_16");
    let cfg = fast_transport_cfg();
    let host_session =
        DiskSession::new_host(root.path(), "default", "stress", Duration::ZERO).unwrap();
    let peer_session = DiskSession::attach(root.path(), "default", "stress", 0).unwrap();
    let (host_engine, _) = TunnelAsyncEngine::new(host_session, cfg.clone());
    let (peer_engine, peer_unhandled) = TunnelAsyncEngine::new(peer_session, cfg);
    let peer_dispatch = tokio::spawn(process_unhandled_loop(
        peer_engine.clone(),
        peer_unhandled,
        Role::Peer,
    ));

    let echo_addr = spawn_echo_server().await;
    let conn_ids = Arc::new(AtomicU32::new(HOST_CONN_ID_BASE));
    let engine_rx = static_engine_rx(host_engine.clone());

    let map_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let map_addr = map_listener.local_addr().unwrap();
    let map_task = tokio::spawn(serve_mapping_on(
        map_listener,
        MappingSpec {
            target_addr: echo_addr.to_string(),
            role: Role::Host,
        },
        engine_rx.clone(),
        conn_ids.clone(),
    ));

    let gw_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let (gw_tx, gw_rx) = watch::channel(
        ProxyGatewayConfig::parse(&format!("mixed://{gw_addr}")).unwrap(),
    );
    let gw_task = tokio::spawn(serve_gateway_reloadable(
        gw_listener,
        gw_rx,
        engine_rx,
        conn_ids,
        Role::Host,
    ));

    const NUM_STREAMS: usize = 16;
    const STREAM_BYTES: usize = 64 * 1024;
    let mut handles = Vec::with_capacity(NUM_STREAMS);

    for idx in 0..NUM_STREAMS {
        let payload: Vec<u8> = (0..STREAM_BYTES)
            .map(|i| ((idx.wrapping_mul(131) + i.wrapping_mul(17)) & 0xFF) as u8)
            .collect();
        if idx < NUM_STREAMS / 2 {
            handles.push(tokio::spawn(async move {
                stream_echo_verify(map_addr, payload).await;
            }));
        } else {
            handles.push(tokio::spawn(async move {
                let mut client = TcpStream::connect(gw_addr).await.unwrap();
                let _ = client.set_nodelay(true);
                let reply = socks5_connect_ipv4(&mut client, echo_addr).await;
                assert_eq!(&reply[..2], &[0x05, 0x00]);
                let (mut reader, mut writer) = client.into_split();
                let expected = payload.clone();
                let w = tokio::spawn(async move {
                    for chunk in payload.chunks(16 * 1024) {
                        writer.write_all(chunk).await.unwrap();
                    }
                    writer.shutdown().await.unwrap();
                });
                let mut got = Vec::with_capacity(expected.len());
                timeout(Duration::from_secs(20), reader.read_to_end(&mut got))
                    .await
                    .expect("concurrent socks5 echo timed out")
                    .unwrap();
                w.await.unwrap();
                assert_eq!(got, expected, "stream {idx} byte mismatch");
            }));
        }
    }

    for handle in handles {
        handle.await.expect("concurrent stream task failed");
    }

    wait_for_empty_slots(&host_engine, &peer_engine).await;
    assert_eq!(host_engine.conn_count(), 0);
    assert_eq!(peer_engine.conn_count(), 0);

    drop(gw_tx);
    timeout(Duration::from_secs(2), gw_task)
        .await
        .unwrap()
        .unwrap();
    map_task.abort();
    host_engine.shutdown_all_conns();
    peer_engine.shutdown_all_conns();
    timeout(Duration::from_secs(2), peer_dispatch)
        .await
        .unwrap()
        .unwrap();
}

/// 7. `TransportMode::Slot` multi-MB forward & reverse streaming forcing >8 full slot ring
///    wrap-arounds (`data_slots = 4`, `max_batch_bytes = 64 KiB`, >2 MiB each way) with strict
///    ACK backpressure, zero-config Peer slot inheritance, and zero runtime file creation.
#[tokio::test]
async fn test_slot_mode_multi_mb_ring_wraparound_forward_and_reverse() {
    let root = TempRoot::new("slot_wraparound");
    let host_cfg = DiskTransportConfig {
        mode: TransportMode::Slot,
        ctrl_slots: 4,
        data_slots: 4,
        corrupt_grace: Duration::from_secs(3),
        batch_window: Duration::from_millis(2),
        max_batch_bytes: 64 * 1024,
        max_inflight_batches: 4,
        max_inflight_bytes: 4 * 1024 * 1024,
        poll_interval: Duration::from_millis(5),
        idle_poll_interval: Duration::from_millis(10),
        enable_change_notify: false,
    };
    host_cfg.validate().unwrap();

    // Peer uses default slot counts (8/16) in its local config to verify automatic inheritance
    // of Host's (4/4) from `session.bin`.
    let peer_cfg = DiskTransportConfig {
        mode: TransportMode::Slot,
        ctrl_slots: 8,
        data_slots: 16,
        corrupt_grace: Duration::from_secs(3),
        batch_window: Duration::from_millis(2),
        max_batch_bytes: 64 * 1024,
        max_inflight_batches: 16,
        max_inflight_bytes: 4 * 1024 * 1024,
        poll_interval: Duration::from_millis(5),
        idle_poll_interval: Duration::from_millis(10),
        enable_change_notify: false,
    };

    let host_session = DiskSession::new_host_with_mode(
        root.path(),
        "default",
        "slot_wrap",
        Duration::ZERO,
        TransportMode::Slot,
        4,
        4,
    )
    .expect("init slot host session");
    let zone_dir = host_session.zone_dir().to_path_buf();
    let peer_session = DiskSession::attach_with_mode(
        root.path(),
        "default",
        "slot_wrap",
        0,
        TransportMode::Slot,
    )
    .expect("attach slot peer session");
    assert_eq!(peer_session.mode(), TransportMode::Slot);
    assert_eq!(peer_session.ctrl_slots(), 4);
    assert_eq!(peer_session.data_slots(), 4);

    let (host_engine, host_unhandled) = TunnelAsyncEngine::new(host_session, host_cfg);
    let (peer_engine, peer_unhandled) = TunnelAsyncEngine::new(peer_session, peer_cfg);

    let host_dispatch = tokio::spawn(process_unhandled_loop(
        host_engine.clone(),
        host_unhandled,
        Role::Host,
    ));
    let peer_dispatch = tokio::spawn(process_unhandled_loop(
        peer_engine.clone(),
        peer_unhandled,
        Role::Peer,
    ));

    let peer_echo_addr = spawn_echo_server().await;
    let host_echo_addr = spawn_echo_server().await;
    let fwd_port = reserve_free_port().await;
    let rev_port = reserve_free_port().await;

    let entries = vec![
        MappingEntry {
            host_addr: format!("127.0.0.1:{fwd_port}"),
            peer_addr: peer_echo_addr.to_string(),
            direction: MappingDirection::HostToPeer,
        },
        MappingEntry {
            host_addr: host_echo_addr.to_string(),
            peer_addr: format!("127.0.0.1:{rev_port}"),
            direction: MappingDirection::PeerToHost,
        },
    ];

    let mut host_mgr = MappingManager::empty(
        Role::Host,
        "slot_wrap".to_string(),
        static_engine_rx(host_engine.clone()),
        Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
    );
    let mut peer_mgr = MappingManager::empty(
        Role::Peer,
        "slot_wrap".to_string(),
        static_engine_rx(peer_engine.clone()),
        Arc::new(AtomicU32::new(PEER_CONN_ID_BASE)),
    );
    assert_eq!(host_mgr.reconcile_mappings(&entries).await.added, 1);
    assert_eq!(peer_mgr.reconcile_mappings(&entries).await.added, 1);

    // 2.5 MiB forward + 2.2 MiB reverse with 64 KiB max_batch_bytes and data_slots = 4
    // => >35 batches per direction (>8 full slot ring wrap-arounds with ACK backpressure).
    let fwd_payload: Vec<u8> = (0usize..(2_560 * 1024))
        .map(|i| ((i.wrapping_mul(37) + 11) & 0xFF) as u8)
        .collect();
    stream_echo_verify(format!("127.0.0.1:{fwd_port}").parse().unwrap(), fwd_payload).await;

    let rev_payload: Vec<u8> = (0usize..(2_240 * 1024))
        .map(|i| ((i.wrapping_mul(19) + 73) & 0xFF) as u8)
        .collect();
    stream_echo_verify(format!("127.0.0.1:{rev_port}").parse().unwrap(), rev_payload).await;

    wait_for_empty_slots(&host_engine, &peer_engine).await;

    // Verify slot directories still contain ONLY the 4 ctrl + 4 data + 1 ack fixed files (no .tmp/spool).
    for dir in [
        disk_io::h2p_slot_dir(&zone_dir),
        disk_io::p2h_slot_dir(&zone_dir),
    ] {
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "ack.bin",
                "c_slot_00.bin",
                "c_slot_01.bin",
                "c_slot_02.bin",
                "c_slot_03.bin",
                "d_slot_00.bin",
                "d_slot_01.bin",
                "d_slot_02.bin",
                "d_slot_03.bin",
            ],
            "unexpected files in slot dir {}",
            dir.display()
        );
    }

    host_mgr.shutdown_all().await;
    peer_mgr.shutdown_all().await;
    host_engine.shutdown_all_conns();
    peer_engine.shutdown_all_conns();
    timeout(Duration::from_secs(2), host_dispatch)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), peer_dispatch)
        .await
        .unwrap()
        .unwrap();
}

/// 8. `TransportMode::Slot`: SOCKS5 / HTTP CONNECT / Mixed gateways (both directions),
///    TCP half-close FIN strictly ordered after DATA, and `ConfigSync` push + hot removal.
#[tokio::test]
async fn test_slot_mode_gateways_half_close_fin_and_config_sync() {
    let root = TempRoot::new("slot_gw_fin_cfg");
    let cfg = fast_slot_transport_cfg(8, 16);

    let host_session = DiskSession::new_host_with_mode(
        root.path(),
        "default",
        "slot_gw",
        Duration::ZERO,
        TransportMode::Slot,
        8,
        16,
    )
    .unwrap();
    let peer_session = DiskSession::attach_with_mode(
        root.path(),
        "default",
        "slot_gw",
        0,
        TransportMode::Slot,
    )
    .unwrap();

    let (host_engine, host_unhandled) = TunnelAsyncEngine::new(host_session, cfg.clone());
    let (peer_engine, peer_unhandled, mut config_rx) =
        TunnelAsyncEngine::new_with_config_channel(peer_session, cfg);

    let host_dispatch = tokio::spawn(process_unhandled_loop(
        host_engine.clone(),
        host_unhandled,
        Role::Host,
    ));
    let peer_dispatch = tokio::spawn(process_unhandled_loop(
        peer_engine.clone(),
        peer_unhandled,
        Role::Peer,
    ));

    let echo_addr = spawn_echo_server().await;

    // Closed port for refused-target error replies.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = closed_listener.local_addr().unwrap();
    drop(closed_listener);

    // Host->Peer Mixed gateway
    let host_gw_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let host_gw_addr = host_gw_listener.local_addr().unwrap();
    let (host_gw_tx, host_gw_rx) = watch::channel(
        ProxyGatewayConfig::parse(&format!("mixed://{host_gw_addr}")).unwrap(),
    );
    let host_gw_task = tokio::spawn(serve_gateway_reloadable(
        host_gw_listener,
        host_gw_rx,
        static_engine_rx(host_engine.clone()),
        Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
        Role::Host,
    ));

    // (a) SOCKS5 (IPv4 + domain) over Slot mode
    {
        let mut c = TcpStream::connect(host_gw_addr).await.unwrap();
        let reply = socks5_connect_ipv4(&mut c, echo_addr).await;
        assert_eq!(&reply[..2], &[0x05, 0x00]);
        c.write_all(b"slot-socks5-v4").await.unwrap();
        c.shutdown().await.unwrap();
        let mut out = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut out))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out, b"slot-socks5-v4");

        let mut c2 = TcpStream::connect(host_gw_addr).await.unwrap();
        let reply2 = socks5_connect_domain(&mut c2, "localhost", echo_addr.port()).await;
        assert_eq!(&reply2[..2], &[0x05, 0x00]);
        c2.write_all(b"slot-socks5-dom").await.unwrap();
        c2.shutdown().await.unwrap();
        let mut out2 = Vec::new();
        timeout(Duration::from_secs(5), c2.read_to_end(&mut out2))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out2, b"slot-socks5-dom");
    }

    // (b) HTTP CONNECT with pipelined trailing bytes + refused target replies
    {
        let mut c = TcpStream::connect(host_gw_addr).await.unwrap();
        let req = format!(
            "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\nslot-early"
        );
        c.write_all(req.as_bytes()).await.unwrap();
        let mut hdr = vec![0u8; "HTTP/1.1 200 Connection Established\r\n\r\n".len()];
        timeout(Duration::from_secs(5), c.read_exact(&mut hdr))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        c.write_all(b"+tail").await.unwrap();
        c.shutdown().await.unwrap();
        let mut body = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"slot-early+tail");

        let mut c5 = TcpStream::connect(host_gw_addr).await.unwrap();
        let r5 = socks5_connect_ipv4(&mut c5, closed_addr).await;
        assert_eq!(&r5[..2], &[0x05, 0x05]);

        let mut ch = TcpStream::connect(host_gw_addr).await.unwrap();
        ch.write_all(
            format!("CONNECT {closed_addr} HTTP/1.1\r\nHost: {closed_addr}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = String::new();
        timeout(Duration::from_secs(5), ch.read_to_string(&mut resp))
            .await
            .unwrap()
            .unwrap();
        assert!(resp.contains("502 Bad Gateway"), "{resp}");
    }

    // (c) Half-close FIN strictly ordered after 256 KiB DATA preserves delayed backend response
    {
        let req_bytes: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 241) as u8).collect();
        let resp_bytes: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 5 + 9) % 241) as u8).collect();
        let expected_req = req_bytes.clone();
        let expected_resp = resp_bytes.clone();

        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut s, _) = backend_listener.accept().await.unwrap();
            let mut received = Vec::new();
            s.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, expected_req);
            sleep(Duration::from_millis(80)).await;
            s.write_all(&resp_bytes).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let mut c = TcpStream::connect(host_gw_addr).await.unwrap();
        let reply = socks5_connect_ipv4(&mut c, backend_addr).await;
        assert_eq!(&reply[..2], &[0x05, 0x00]);
        c.write_all(&req_bytes).await.unwrap();
        c.shutdown().await.unwrap();
        let mut got_resp = Vec::new();
        timeout(Duration::from_secs(10), c.read_to_end(&mut got_resp))
            .await
            .expect("slot half-close delayed response timed out")
            .unwrap();
        assert_eq!(got_resp, expected_resp);
        backend_task.await.unwrap();
    }

    // (d) ConfigSync push over Slot mode: bind Peer reverse mapping + Mixed gateway, test both,
    //     then remove reverse mapping and verify port release.
    let peer_gw_port = reserve_free_port().await;
    let peer_map_port = reserve_free_port().await;
    let runtime_cfg = PeerRuntimeConfig {
        peer_proxies: vec![format!("mixed://127.0.0.1:{peer_gw_port}")],
        reverse_mappings: vec![MappingEntry {
            host_addr: echo_addr.to_string(),
            peer_addr: format!("127.0.0.1:{peer_map_port}"),
            direction: MappingDirection::PeerToHost,
        }],
    };
    host_engine
        .send_config_sync(runtime_cfg.encode_json().unwrap())
        .unwrap();
    let sync_bytes = timeout(Duration::from_secs(5), config_rx.recv())
        .await
        .expect("slot ConfigSync timed out")
        .expect("config_rx closed");
    let decoded = PeerRuntimeConfig::decode_json(&sync_bytes).unwrap();
    assert_eq!(decoded, runtime_cfg);

    let peer_engine_rx = static_engine_rx(peer_engine.clone());
    let next_peer_cid = Arc::new(AtomicU32::new(PEER_CONN_ID_BASE));
    let mut peer_map_mgr = MappingManager::empty(
        Role::Peer,
        "slot_gw".to_string(),
        peer_engine_rx.clone(),
        next_peer_cid.clone(),
    );
    let mut peer_gw_mgr = ProxyGatewayManager::empty(
        Role::Peer,
        "slot_gw".to_string(),
        peer_engine_rx,
        next_peer_cid,
    );
    let parsed_gws: Vec<ProxyGatewayConfig> = decoded
        .peer_proxies
        .iter()
        .map(|u| ProxyGatewayConfig::parse(u).unwrap())
        .collect();
    assert_eq!(
        peer_map_mgr
            .reconcile_mappings(&decoded.reverse_mappings)
            .await
            .added,
        1
    );
    assert_eq!(peer_gw_mgr.reconcile_gateways(&parsed_gws).await.added, 1);

    stream_echo_verify(
        format!("127.0.0.1:{peer_map_port}").parse().unwrap(),
        b"slot-config-sync-reverse-mapping".to_vec(),
    )
    .await;

    {
        let mut c = TcpStream::connect(format!("127.0.0.1:{peer_gw_port}"))
            .await
            .unwrap();
        let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\nslot-rev-gw");
        c.write_all(req.as_bytes()).await.unwrap();
        let mut hdr = vec![0u8; "HTTP/1.1 200 Connection Established\r\n\r\n".len()];
        timeout(Duration::from_secs(5), c.read_exact(&mut hdr))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");
        c.shutdown().await.unwrap();
        let mut body = Vec::new();
        timeout(Duration::from_secs(5), c.read_to_end(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, b"slot-rev-gw");
    }

    let updated_cfg = PeerRuntimeConfig {
        peer_proxies: runtime_cfg.peer_proxies.clone(),
        reverse_mappings: Vec::new(),
    };
    host_engine
        .send_config_sync(updated_cfg.encode_json().unwrap())
        .unwrap();
    let sync_bytes2 = timeout(Duration::from_secs(5), config_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let decoded2 = PeerRuntimeConfig::decode_json(&sync_bytes2).unwrap();
    assert_eq!(
        peer_map_mgr
            .reconcile_mappings(&decoded2.reverse_mappings)
            .await
            .removed,
        1
    );
    assert!(
        bind_tcp_listener(&format!("127.0.0.1:{peer_map_port}"))
            .await
            .is_ok()
    );

    wait_for_empty_slots(&host_engine, &peer_engine).await;
    peer_map_mgr.shutdown_all().await;
    peer_gw_mgr.shutdown_all().await;
    drop(host_gw_tx);
    timeout(Duration::from_secs(2), host_gw_task)
        .await
        .unwrap()
        .unwrap();
    host_engine.shutdown_all_conns();
    peer_engine.shutdown_all_conns();
    timeout(Duration::from_secs(2), host_dispatch)
        .await
        .unwrap()
        .unwrap();
    timeout(Duration::from_secs(2), peer_dispatch)
        .await
        .unwrap()
        .unwrap();
}

/// 9. `TransportMode::Slot` session takeover: verifies existing pre-allocated slot files are
///    reused across `gen -> gen + 1` (never deleted/recreated), old engines cancel automatically,
///    and Peer re-attaches cleanly via fixed-file `HeartbeatTracker`.
#[tokio::test]
async fn test_slot_mode_session_takeover_reuses_files_and_heartbeat_recovery() {
    let root = TempRoot::new("slot_takeover");
    let cfg = fast_slot_transport_cfg(4, 8);
    let peer_epoch = generate_epoch();
    let mut host_hb = HeartbeatTracker::new(DEFAULT_HEARTBEAT_TIMEOUT);

    let host1 = DiskSession::new_host_with_mode(
        root.path(),
        "default",
        "slot_rec",
        Duration::ZERO,
        TransportMode::Slot,
        4,
        8,
    )
    .unwrap();
    assert_eq!(host1.session_gen, 1);
    assert_eq!(host1.mode(), TransportMode::Slot);
    let zone_dir = host1.zone_dir().to_path_buf();

    assert!(disk_io::session_slot_meta_path(&zone_dir).is_file());
    assert!(disk_io::host_slot_hb_path(&zone_dir).is_file());
    assert!(disk_io::peer_slot_hb_path(&zone_dir).is_file());
    assert!(!disk_io::session_meta_path(&zone_dir).exists());

    let tracked_files = [
        disk_io::h2p_slot_dir(&zone_dir).join("c_slot_00.bin"),
        disk_io::h2p_slot_dir(&zone_dir).join("d_slot_00.bin"),
        disk_io::h2p_slot_dir(&zone_dir).join("ack.bin"),
        disk_io::p2h_slot_dir(&zone_dir).join("c_slot_00.bin"),
        disk_io::p2h_slot_dir(&zone_dir).join("d_slot_00.bin"),
        disk_io::p2h_slot_dir(&zone_dir).join("ack.bin"),
    ];
    for p in &tracked_files {
        assert!(p.is_file(), "pre-allocated slot file missing: {}", p.display());
    }
    #[cfg(unix)]
    let inodes_before: Vec<u64> = {
        use std::os::unix::fs::MetadataExt;
        tracked_files
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().ino())
            .collect()
    };

    // Gen 1 fixed-file HeartbeatTracker liveness confirmation.
    let t0 = Instant::now();
    let hb1 = DiskSession::read_host_heartbeat_at_with_mode(&zone_dir, TransportMode::Slot)
        .unwrap()
        .unwrap();
    host_hb.observe(hb1.session_gen, hb1.hb_seq, t0);
    assert!(
        DiskSession::attach_managed_with_mode(
            root.path(),
            "default",
            "slot_rec",
            0,
            peer_epoch,
            &host_hb,
            t0,
            TransportMode::Slot,
        )
        .is_err(),
        "single slot heartbeat sample must not confirm liveness"
    );

    host1.touch_host_heartbeat().unwrap();
    let hb2 = DiskSession::read_host_heartbeat_at_with_mode(&zone_dir, TransportMode::Slot)
        .unwrap()
        .unwrap();
    let t1 = t0 + Duration::from_millis(50);
    host_hb.observe(hb2.session_gen, hb2.hb_seq, t1);
    assert!(host_hb.is_confirmed_live(t1));

    let peer1 = DiskSession::attach_managed_with_mode(
        root.path(),
        "default",
        "slot_rec",
        0,
        peer_epoch,
        &host_hb,
        t1,
        TransportMode::Slot,
    )
    .expect("peer1 slot managed attach should succeed");
    assert_eq!(peer1.session_gen, 1);
    assert_eq!(peer1.ctrl_slots(), 4);
    assert_eq!(peer1.data_slots(), 8);

    let (host_engine1, _) = TunnelAsyncEngine::new(host1, cfg.clone());
    let (peer_engine1, peer_unhandled1) = TunnelAsyncEngine::new(peer1, cfg.clone());
    let peer_dispatch1 = tokio::spawn(process_unhandled_loop(
        peer_engine1.clone(),
        peer_unhandled1,
        Role::Peer,
    ));

    let echo_addr = spawn_echo_server().await;
    let proxy_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (engine_tx, engine_rx) = watch::channel(Some(host_engine1.clone()));
    let map_task = tokio::spawn(serve_mapping_on(
        proxy_listener,
        MappingSpec {
            target_addr: echo_addr.to_string(),
            role: Role::Host,
        },
        engine_rx,
        Arc::new(AtomicU32::new(HOST_CONN_ID_BASE)),
    ));

    stream_echo_verify(proxy_addr, b"slot-gen1-traffic-ok".to_vec()).await;
    wait_for_empty_slots(&host_engine1, &peer_engine1).await;

    // Host takeover to gen 2: pre-allocated slot files are reused in place (never deleted/recreated).
    let host2 = DiskSession::new_host_with_mode(
        root.path(),
        "default",
        "slot_rec",
        Duration::from_millis(20),
        TransportMode::Slot,
        4,
        8,
    )
    .unwrap();
    assert_eq!(host2.session_gen, 2);

    for p in &tracked_files {
        assert!(p.is_file(), "slot file missing after takeover: {}", p.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let inodes_after: Vec<u64> = tracked_files
            .iter()
            .map(|p| std::fs::metadata(p).unwrap().ino())
            .collect();
        assert_eq!(
            inodes_before, inodes_after,
            "Slot mode takeover must reuse existing pre-allocated files without delete/recreate"
        );
    }

    timeout(Duration::from_secs(3), host_engine1.cancelled())
        .await
        .expect("old slot host engine must cancel after takeover");
    timeout(Duration::from_secs(3), peer_engine1.cancelled())
        .await
        .expect("old slot peer engine must cancel after takeover");
    timeout(Duration::from_secs(2), peer_dispatch1)
        .await
        .unwrap()
        .unwrap();

    // Peer observes gen 2 heartbeat progression through fixed-file hb_host.bin and re-attaches.
    let t2 = t1 + Duration::from_millis(100);
    let hb_g2_1 = DiskSession::read_host_heartbeat_at_with_mode(&zone_dir, TransportMode::Slot)
        .unwrap()
        .unwrap();
    assert_eq!(hb_g2_1.session_gen, 2);
    host_hb.observe(hb_g2_1.session_gen, hb_g2_1.hb_seq, t2);
    assert!(!host_hb.is_confirmed_live(t2));
    assert!(
        DiskSession::attach_managed_with_mode(
            root.path(),
            "default",
            "slot_rec",
            1,
            peer_epoch,
            &host_hb,
            t2,
            TransportMode::Slot,
        )
        .is_err()
    );

    host2.touch_host_heartbeat().unwrap();
    let hb_g2_2 = DiskSession::read_host_heartbeat_at_with_mode(&zone_dir, TransportMode::Slot)
        .unwrap()
        .unwrap();
    let t3 = t2 + Duration::from_millis(50);
    host_hb.observe(hb_g2_2.session_gen, hb_g2_2.hb_seq, t3);
    assert!(host_hb.is_confirmed_live(t3));

    let peer2 = DiskSession::attach_managed_with_mode(
        root.path(),
        "default",
        "slot_rec",
        1,
        peer_epoch,
        &host_hb,
        t3,
        TransportMode::Slot,
    )
    .expect("peer2 slot managed attach on gen 2 should succeed");
    assert_eq!(peer2.session_gen, 2);

    let (host_engine2, _) = TunnelAsyncEngine::new(host2, cfg.clone());
    let (peer_engine2, peer_unhandled2) = TunnelAsyncEngine::new(peer2, cfg);
    let peer_dispatch2 = tokio::spawn(process_unhandled_loop(
        peer_engine2.clone(),
        peer_unhandled2,
        Role::Peer,
    ));

    engine_tx.send_replace(Some(host_engine2.clone()));
    stream_echo_verify(proxy_addr, b"slot-gen2-recovered-traffic-ok".to_vec()).await;
    wait_for_empty_slots(&host_engine2, &peer_engine2).await;

    map_task.abort();
    host_engine2.shutdown_all_conns();
    peer_engine2.shutdown_all_conns();
    timeout(Duration::from_secs(2), peer_dispatch2)
        .await
        .unwrap()
        .unwrap();
}

/// 10. `TransportMode::Slot` concurrent 16-stream stress test (8 static mapping + 8 SOCKS5
///     over Mixed gateway) verifying 100% byte integrity and `conn_count() == 0` after close.
#[tokio::test]
async fn test_slot_mode_concurrent_16_streams_and_zero_leaked_slots() {
    let root = TempRoot::new("slot_concurrent_16");
    let cfg = fast_slot_transport_cfg(8, 8);
    let host_session = DiskSession::new_host_with_mode(
        root.path(),
        "default",
        "slot_stress",
        Duration::ZERO,
        TransportMode::Slot,
        8,
        8,
    )
    .unwrap();
    let peer_session = DiskSession::attach_with_mode(
        root.path(),
        "default",
        "slot_stress",
        0,
        TransportMode::Slot,
    )
    .unwrap();

    let (host_engine, _) = TunnelAsyncEngine::new(host_session, cfg.clone());
    let (peer_engine, peer_unhandled) = TunnelAsyncEngine::new(peer_session, cfg);
    let peer_dispatch = tokio::spawn(process_unhandled_loop(
        peer_engine.clone(),
        peer_unhandled,
        Role::Peer,
    ));

    let echo_addr = spawn_echo_server().await;
    let conn_ids = Arc::new(AtomicU32::new(HOST_CONN_ID_BASE));
    let engine_rx = static_engine_rx(host_engine.clone());

    let map_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let map_addr = map_listener.local_addr().unwrap();
    let map_task = tokio::spawn(serve_mapping_on(
        map_listener,
        MappingSpec {
            target_addr: echo_addr.to_string(),
            role: Role::Host,
        },
        engine_rx.clone(),
        conn_ids.clone(),
    ));

    let gw_listener = bind_tcp_listener("127.0.0.1:0").await.unwrap();
    let gw_addr = gw_listener.local_addr().unwrap();
    let (gw_tx, gw_rx) = watch::channel(
        ProxyGatewayConfig::parse(&format!("mixed://{gw_addr}")).unwrap(),
    );
    let gw_task = tokio::spawn(serve_gateway_reloadable(
        gw_listener,
        gw_rx,
        engine_rx,
        conn_ids,
        Role::Host,
    ));

    const NUM_STREAMS: usize = 16;
    const STREAM_BYTES: usize = 64 * 1024;
    let mut handles = Vec::with_capacity(NUM_STREAMS);

    for idx in 0..NUM_STREAMS {
        let payload: Vec<u8> = (0..STREAM_BYTES)
            .map(|i| ((idx.wrapping_mul(137) + i.wrapping_mul(23)) & 0xFF) as u8)
            .collect();
        if idx < NUM_STREAMS / 2 {
            handles.push(tokio::spawn(async move {
                stream_echo_verify(map_addr, payload).await;
            }));
        } else {
            handles.push(tokio::spawn(async move {
                let mut client = TcpStream::connect(gw_addr).await.unwrap();
                let _ = client.set_nodelay(true);
                let reply = socks5_connect_ipv4(&mut client, echo_addr).await;
                assert_eq!(&reply[..2], &[0x05, 0x00]);
                let (mut reader, mut writer) = client.into_split();
                let expected = payload.clone();
                let w = tokio::spawn(async move {
                    for chunk in payload.chunks(16 * 1024) {
                        writer.write_all(chunk).await.unwrap();
                    }
                    writer.shutdown().await.unwrap();
                });
                let mut got = Vec::with_capacity(expected.len());
                timeout(Duration::from_secs(20), reader.read_to_end(&mut got))
                    .await
                    .expect("concurrent slot socks5 echo timed out")
                    .unwrap();
                w.await.unwrap();
                assert_eq!(got, expected, "slot stream {idx} byte mismatch");
            }));
        }
    }

    for handle in handles {
        handle.await.expect("concurrent slot stream task failed");
    }

    wait_for_empty_slots(&host_engine, &peer_engine).await;
    assert_eq!(host_engine.conn_count(), 0);
    assert_eq!(peer_engine.conn_count(), 0);

    drop(gw_tx);
    timeout(Duration::from_secs(2), gw_task)
        .await
        .unwrap()
        .unwrap();
    map_task.abort();
    host_engine.shutdown_all_conns();
    peer_engine.shutdown_all_conns();
    timeout(Duration::from_secs(2), peer_dispatch)
        .await
        .unwrap()
        .unwrap();
}
