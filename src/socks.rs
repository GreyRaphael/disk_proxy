use crate::protocol::CloseReason;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// SOCKS4/4a 变长字段（USERID / DOMAIN）的最大读取字节数，防御恶意客户端无界发送。
const SOCKS4_MAX_VARLEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocksVersion {
    Socks4,
    Socks5,
}

/// SOCKS4/4a & SOCKS5 无认证握手处理函数，返回目标地址（如 `"10.237.6.96:13011"` 或 `"[::1]:8080"`）。
pub(crate) async fn handle_socks_handshake(
    stream: &mut TcpStream,
    version: SocksVersion,
    handshake_timeout: Duration,
) -> Result<String, String> {
    let handshake = async {
        match version {
            SocksVersion::Socks4 => handle_socks4_handshake(stream).await,
            SocksVersion::Socks5 => handle_socks5_handshake(stream).await,
        }
    };
    match timeout(handshake_timeout, handshake).await {
        Ok(result) => result,
        Err(_) => Err(format!(
            "SOCKS 握手超时 ({handshake_timeout:?} 内未收到完整握手)"
        )),
    }
}

async fn read_exact_ctx(stream: &mut TcpStream, buf: &mut [u8], ctx: &str) -> Result<(), String> {
    stream
        .read_exact(buf)
        .await
        .map(|_| ())
        .map_err(|e| format!("{ctx}: {e}"))
}

async fn write_all_ctx(stream: &mut TcpStream, buf: &[u8], ctx: &str) -> Result<(), String> {
    stream
        .write_all(buf)
        .await
        .map_err(|e| format!("{ctx}: {e}"))
}

/// 发送 SOCKS 握手成功回复包给客户端。
pub(crate) async fn send_socks_success_reply(
    stream: &mut TcpStream,
    version: SocksVersion,
) -> std::io::Result<()> {
    match version {
        SocksVersion::Socks4 => {
            // SOCKS4 reply: VN(0x00) + CD(0x5A Granted) + 6 bytes zeroed
            stream
                .write_all(&[0x00, 0x5A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await
        }
        SocksVersion::Socks5 => {
            // SOCKS5 reply: VER(0x05) + REP(0x00 Success) + RSV(0x00) + ATYP(0x01) + BNDADDR(4 zeros) + BNDPORT(2 zeros)
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await
        }
    }
}

/// 远端 CONNECT 失败：将传输层 [`CloseReason`] 映射为协议特定的失败回复。
pub(crate) async fn send_socks_failure_reply(
    stream: &mut TcpStream,
    version: SocksVersion,
    reason: CloseReason,
) -> std::io::Result<()> {
    match version {
        SocksVersion::Socks4 => {
            stream
                .write_all(&[0x00, 0x5B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await
        }
        SocksVersion::Socks5 => {
            let rep = match reason {
                CloseReason::ConnectionRefused => 0x05,
                CloseReason::Unreachable => 0x04,
                CloseReason::Normal | CloseReason::GeneralFailure | CloseReason::TimedOut => 0x01,
            };
            stream
                .write_all(&[0x05, rep, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await
        }
    }
}

async fn handle_socks4_handshake(stream: &mut TcpStream) -> Result<String, String> {
    // SOCKS4 Header: VN(1) + CD(1) + DSTPORT(2) + DSTIP(4) = 8 bytes
    let mut header = [0u8; 8];
    read_exact_ctx(stream, &mut header, "读取 SOCKS4 头失败").await?;

    let vn = header[0];
    let cd = header[1];
    if vn != 0x04 {
        return Err(format!("期望 SOCKS4 版本号 0x04，收到 0x{vn:02X}"));
    }
    if cd != 0x01 {
        return Err(format!(
            "目前仅支持 SOCKS4 CONNECT (0x01) 指令，收到 0x{cd:02X}"
        ));
    }

    let port = u16::from_be_bytes([header[2], header[3]]);
    let is_socks4a = header[4] == 0 && header[5] == 0 && header[6] == 0 && header[7] != 0;
    let ip = Ipv4Addr::new(header[4], header[5], header[6], header[7]);

    read_null_terminated(stream, "SOCKS4 USERID", "读取 SOCKS4 USERID 失败").await?;
    if is_socks4a {
        let domain_bytes =
            read_null_terminated(stream, "SOCKS4a 域名", "读取 SOCKS4a 域名失败").await?;
        let domain = String::from_utf8(domain_bytes)
            .map_err(|_| "SOCKS4a 域名不是有效 UTF-8".to_string())?;
        return Ok(format!("{domain}:{port}"));
    }
    Ok(format!("{ip}:{port}"))
}

/// 读取以 0x00 结尾的变长字段（USERID / DOMAIN），返回终结符之前的有效字节。
/// 限长内未出现 0x00 终结符即判非法，避免客户端无界发送。
async fn read_null_terminated(
    stream: &mut TcpStream,
    what: &str,
    io_context: &str,
) -> Result<Vec<u8>, String> {
    let mut field = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        read_exact_ctx(stream, &mut byte, io_context).await?;
        if byte[0] == 0 {
            return Ok(field);
        }
        field.push(byte[0]);
        if field.len() > SOCKS4_MAX_VARLEN {
            return Err(format!("{what} 超过最大长度 {SOCKS4_MAX_VARLEN} 字节"));
        }
    }
}

async fn handle_socks5_handshake(stream: &mut TcpStream) -> Result<String, String> {
    // 阶段 1: 协商 NO_AUTH (0x00)，不启用任何鉴权
    let mut ver_nmethods = [0u8; 2];
    read_exact_ctx(stream, &mut ver_nmethods, "读取 SOCKS5 协商头失败").await?;
    if ver_nmethods[0] != 0x05 {
        return Err(format!(
            "期望 SOCKS5 版本号 0x05，收到 0x{:02X}",
            ver_nmethods[0]
        ));
    }
    let mut methods = vec![0u8; ver_nmethods[1] as usize];
    read_exact_ctx(stream, &mut methods, "读取 SOCKS5 METHODS 失败").await?;

    if methods.contains(&0x00) {
        write_all_ctx(stream, &[0x05, 0x00], "发送 SOCKS5 NO_AUTH 回复失败").await?;
    } else {
        let _ = stream.write_all(&[0x05, 0xFF]).await;
        return Err("不支持客户端要求的 SOCKS5 认证方法（仅支持无认证 0x00）".to_string());
    }

    // 阶段 2: 请求连接 VER(1) + CMD(1) + RSV(1) + ATYP(1) = 4 bytes
    let mut req_header = [0u8; 4];
    read_exact_ctx(stream, &mut req_header, "读取 SOCKS5 请求头失败").await?;
    if req_header[0] != 0x05 {
        return Err(format!(
            "期望 SOCKS5 版本号 0x05，收到 0x{:02X}",
            req_header[0]
        ));
    }
    if req_header[1] != 0x01 {
        return Err(format!(
            "目前仅支持 SOCKS5 CONNECT (0x01) 指令，收到 0x{:02X}",
            req_header[1]
        ));
    }

    let atyp = req_header[3];
    let target_host = match atyp {
        0x01 => {
            let mut ip_bytes = [0u8; 4];
            read_exact_ctx(stream, &mut ip_bytes, "读取 SOCKS5 IPv4 失败").await?;
            Ipv4Addr::from(ip_bytes).to_string()
        }
        0x03 => {
            let mut len_byte = [0u8; 1];
            read_exact_ctx(stream, &mut len_byte, "读取 SOCKS5 域名长度失败").await?;
            let mut domain_bytes = vec![0u8; len_byte[0] as usize];
            read_exact_ctx(stream, &mut domain_bytes, "读取 SOCKS5 域名失败").await?;
            String::from_utf8(domain_bytes).map_err(|_| "SOCKS5 域名不是有效 UTF-8".to_string())?
        }
        0x04 => {
            let mut ip_bytes = [0u8; 16];
            read_exact_ctx(stream, &mut ip_bytes, "读取 SOCKS5 IPv6 失败").await?;
            format!("[{}]", Ipv6Addr::from(ip_bytes))
        }
        _ => return Err(format!("不支持的 SOCKS5 ATYP 地址类型: 0x{atyp:02X}")),
    };

    let mut port_bytes = [0u8; 2];
    read_exact_ctx(stream, &mut port_bytes, "读取 SOCKS5 端口失败").await?;
    let port = u16::from_be_bytes(port_bytes);

    Ok(format!("{target_host}:{port}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let _ = client.set_nodelay(true);
        let _ = server.set_nodelay(true);
        (client, server)
    }

    async fn spawn_handshake(
        version: SocksVersion,
    ) -> (TcpStream, tokio::task::JoinHandle<Result<String, String>>) {
        let (client, mut server) = tcp_pair().await;
        let handle = tokio::spawn(async move {
            handle_socks_handshake(&mut server, version, Duration::from_secs(10)).await
        });
        (client, handle)
    }

    async fn socks5_negotiate(client: &mut TcpStream, methods: &[u8]) -> [u8; 2] {
        let mut greeting = Vec::with_capacity(2 + methods.len());
        greeting.extend_from_slice(&[0x05, methods.len() as u8]);
        greeting.extend_from_slice(methods);
        client.write_all(&greeting).await.unwrap();
        let mut reply = [0u8; 2];
        client.read_exact(&mut reply).await.unwrap();
        reply
    }

    #[tokio::test]
    async fn test_socks4_and_4a_handshake() {
        let cases: [(&[u8], &str); 2] = [
            // SOCKS4: IP=10.237.6.96, PORT=13011 (0x32D3), USERID="test\0"
            (
                b"\x04\x01\x32\xD3\x0A\xED\x06\x60test\0",
                "10.237.6.96:13011",
            ),
            // SOCKS4a: IP=0.0.0.1, PORT=80 (0x0050), USERID="user\0", DOMAIN="example.com\0"
            (
                b"\x04\x01\x00\x50\x00\x00\x00\x01user\0example.com\0",
                "example.com:80",
            ),
        ];
        for (req, expected) in cases {
            let (mut client, handle) = spawn_handshake(SocksVersion::Socks4).await;
            client.write_all(req).await.unwrap();
            assert_eq!(handle.await.unwrap().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn test_socks5_handshake_address_types() {
        let mut ipv6_req = vec![0x05, 0x01, 0x00, 0x04];
        ipv6_req.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        ipv6_req.extend_from_slice(&[0x1F, 0x90]);

        let cases: [(Vec<u8>, &str); 3] = [
            // IPv4: 10.237.6.96:13011
            (
                vec![0x05, 0x01, 0x00, 0x01, 0x0A, 0xED, 0x06, 0x60, 0x32, 0xD3],
                "10.237.6.96:13011",
            ),
            // Domain: example.com:80
            (
                b"\x05\x01\x00\x03\x0bexample.com\x00\x50".to_vec(),
                "example.com:80",
            ),
            // IPv6: [::1]:8080
            (ipv6_req, "[::1]:8080"),
        ];

        for (req, expected) in cases {
            let (mut client, handle) = spawn_handshake(SocksVersion::Socks5).await;
            assert_eq!(socks5_negotiate(&mut client, &[0x00]).await, [0x05, 0x00]);
            client.write_all(&req).await.unwrap();
            assert_eq!(handle.await.unwrap().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn test_socks4_handshake_rejections() {
        let mut long_userid = vec![0x04, 0x01, 0x00, 0x50, 127, 0, 0, 1];
        long_userid.extend(std::iter::repeat_n(b'A', SOCKS4_MAX_VARLEN + 16));

        let mut long_domain = vec![0x04, 0x01, 0x00, 0x50, 0, 0, 0, 1];
        long_domain.extend_from_slice(b"user\0");
        long_domain.extend(std::iter::repeat_n(b'B', SOCKS4_MAX_VARLEN + 16));

        let cases: [(Vec<u8>, &str); 4] = [
            // 非法版本 0x05
            (
                vec![0x05, 0x01, 0x00, 0x50, 127, 0, 0, 1, 0],
                "期望 SOCKS4 版本号",
            ),
            // 不支持的 BIND 指令 (0x02)
            (
                vec![0x04, 0x02, 0x00, 0x50, 127, 0, 0, 1, 0],
                "目前仅支持 SOCKS4 CONNECT",
            ),
            // 超长 USERID（无终结符）
            (long_userid, "USERID 超过最大长度"),
            // 超长 SOCKS4a DOMAIN（无终结符）
            (long_domain, "SOCKS4a 域名 超过最大长度"),
        ];

        for (req, expected_err) in cases {
            let (mut client, handle) = spawn_handshake(SocksVersion::Socks4).await;
            client.write_all(&req).await.unwrap();
            let err = handle.await.unwrap().unwrap_err();
            assert!(
                err.contains(expected_err),
                "期望包含 '{expected_err}'，实际: {err}"
            );
        }
    }

    #[tokio::test]
    async fn test_socks5_handshake_rejections() {
        // 1. 拒绝仅提供 GSSAPI (0x01) 或 USER/PASS (0x02) 的客户端并回 0xFF
        for method in [0x01u8, 0x02] {
            let (mut client, handle) = spawn_handshake(SocksVersion::Socks5).await;
            assert_eq!(socks5_negotiate(&mut client, &[method]).await, [0x05, 0xFF]);
            assert!(
                handle
                    .await
                    .unwrap()
                    .unwrap_err()
                    .contains("不支持客户端要求的 SOCKS5 认证方法")
            );
        }

        // 2. 非法版本号 (0x04)
        let (mut client, handle) = spawn_handshake(SocksVersion::Socks5).await;
        client.write_all(&[0x04, 0x01, 0x00]).await.unwrap();
        assert!(
            handle
                .await
                .unwrap()
                .unwrap_err()
                .contains("期望 SOCKS5 版本号")
        );

        // 3. 不支持的 ATYP (0x09)
        let (mut client, handle) = spawn_handshake(SocksVersion::Socks5).await;
        assert_eq!(socks5_negotiate(&mut client, &[0x00]).await, [0x05, 0x00]);
        client.write_all(&[0x05, 0x01, 0x00, 0x09]).await.unwrap();
        assert!(
            handle
                .await
                .unwrap()
                .unwrap_err()
                .contains("不支持的 SOCKS5 ATYP 地址类型")
        );
    }

    #[tokio::test]
    async fn test_send_socks_success_and_failure_replies() {
        let (mut client, mut server) = tcp_pair().await;

        send_socks_success_reply(&mut server, SocksVersion::Socks4)
            .await
            .unwrap();
        let mut buf4 = [0u8; 8];
        client.read_exact(&mut buf4).await.unwrap();
        assert_eq!(&buf4[..2], &[0x00, 0x5A]);

        send_socks_success_reply(&mut server, SocksVersion::Socks5)
            .await
            .unwrap();
        let mut buf5 = [0u8; 10];
        client.read_exact(&mut buf5).await.unwrap();
        assert_eq!(&buf5[..2], &[0x05, 0x00]);

        send_socks_failure_reply(
            &mut server,
            SocksVersion::Socks4,
            CloseReason::ConnectionRefused,
        )
        .await
        .unwrap();
        client.read_exact(&mut buf4).await.unwrap();
        assert_eq!(buf4, [0x00, 0x5B, 0, 0, 0, 0, 0, 0]);

        for (reason, expected) in [
            (CloseReason::ConnectionRefused, 0x05),
            (CloseReason::Unreachable, 0x04),
            (CloseReason::Normal, 0x01),
            (CloseReason::GeneralFailure, 0x01),
            (CloseReason::TimedOut, 0x01),
        ] {
            send_socks_failure_reply(&mut server, SocksVersion::Socks5, reason)
                .await
                .unwrap();
            client.read_exact(&mut buf5).await.unwrap();
            assert_eq!(buf5, [0x05, expected, 0, 1, 0, 0, 0, 0, 0, 0]);
        }
    }

    #[tokio::test]
    async fn test_socks_handshake_slow_loris_timeout() {
        let (_client, mut server) = tcp_pair().await;

        // 客户端连接后保持静默（不发送任何字节），握手必须在超时后失败而非永久悬挂
        let res = handle_socks_handshake(
            &mut server,
            SocksVersion::Socks5,
            Duration::from_millis(100),
        )
        .await;
        assert!(res.unwrap_err().contains("SOCKS 握手超时"));
    }
}
