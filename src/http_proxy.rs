use crate::protocol::CloseReason;
use crate::util::validate_host_port;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout_at};

const MAX_HTTP_PROXY_HEADER_SIZE: usize = 64 * 1024;
const MAX_HTTP_PROXY_HEADERS: usize = 128;

/// 解析后的无鉴权 HTTP 代理请求。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HttpProxyRequest {
    /// HTTPS / 通用 TCP 隧道请求：`CONNECT host:port HTTP/1.1`（保留同包管线化粘连的尾随字节）
    Connect {
        target_addr: String,
        trailing: Vec<u8>,
    },
    /// 明文 HTTP 代理请求：已将绝对 URI 改写为相对路径并注入 `Connection: close`，保留预读请求体。
    Plain {
        target_addr: String,
        rewritten_request: Vec<u8>,
    },
}

/// 读取并解析客户端发来的 HTTP 代理首包（无鉴权），支持 `CONNECT` 隧道与明文 HTTP 请求改写。
pub(crate) async fn handle_http_proxy_handshake(
    stream: &mut TcpStream,
    handshake_timeout: Duration,
) -> Result<HttpProxyRequest, String> {
    let (buf, header_end) = read_http_header(stream, handshake_timeout).await?;

    let mut headers = [httparse::EMPTY_HEADER; MAX_HTTP_PROXY_HEADERS];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(&buf[..header_end]) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Err("HTTP 代理请求头不完整".to_string()),
        Err(e) => return Err(format!("HTTP 代理请求格式无效: {e}")),
    }

    let method = req.method.ok_or_else(|| "缺少 HTTP 方法".to_string())?;
    let raw_target = req.path.ok_or_else(|| "缺少 HTTP 请求目标".to_string())?;
    let version = req.version.unwrap_or(1);

    if method.eq_ignore_ascii_case("CONNECT") {
        let target_addr = raw_target.trim().to_string();
        validate_host_port(&target_addr)
            .map_err(|e| format!("HTTP CONNECT 目标地址无效 ({target_addr}): {e}"))?;
        return Ok(HttpProxyRequest::Connect {
            target_addr,
            trailing: buf[header_end..].to_vec(),
        });
    }

    let host_header = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("host"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .map(str::trim);

    let (target_addr, origin_path) = resolve_plain_target(raw_target, host_header)?;

    let mut rewritten = Vec::with_capacity(buf.len() + 32);
    rewritten.extend_from_slice(format!("{method} {origin_path} HTTP/1.{version}\r\n").as_bytes());
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("proxy-connection")
            || h.name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        rewritten.extend_from_slice(h.name.as_bytes());
        rewritten.extend_from_slice(b": ");
        rewritten.extend_from_slice(h.value);
        rewritten.extend_from_slice(b"\r\n");
    }
    rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
    rewritten.extend_from_slice(&buf[header_end..]);

    Ok(HttpProxyRequest::Plain {
        target_addr,
        rewritten_request: rewritten,
    })
}

/// 发送 `CONNECT` 隧道建立成功响应。
pub(crate) async fn send_http_connect_established(stream: &mut TcpStream) -> std::io::Result<()> {
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
}

/// 远端建连失败或区离线时回写 HTTP 代理错误响应。
pub(crate) async fn send_http_proxy_failure(
    stream: &mut TcpStream,
    reason: CloseReason,
) -> std::io::Result<()> {
    let resp: &[u8] = match reason {
        CloseReason::TimedOut => {
            b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        }
        _ => b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    };
    stream.write_all(resp).await
}

async fn read_http_header(
    stream: &mut TcpStream,
    handshake_timeout: Duration,
) -> Result<(Vec<u8>, usize), String> {
    let deadline = Instant::now() + handshake_timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let mut search_from = 0usize;

    loop {
        let n = timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| format!("HTTP 代理握手超时 ({handshake_timeout:?} 内未收到完整请求头)"))?
            .map_err(|e| format!("读取 HTTP 代理请求头失败: {e}"))?;
        if n == 0 {
            return Err("客户端在发送完整 HTTP 代理请求头前已断开".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);

        if let Some(pos) = buf[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            let header_end = search_from + pos + 4;
            return Ok((buf, header_end));
        }
        if buf.len() > MAX_HTTP_PROXY_HEADER_SIZE {
            return Err(format!(
                "HTTP 代理请求头超过上限 ({} KB)",
                MAX_HTTP_PROXY_HEADER_SIZE / 1024
            ));
        }
        search_from = buf.len().saturating_sub(3);
    }
}

/// 从明文 HTTP 代理的绝对 URI（或 `Host` 头）解析 `(host:port, 相对路径)`，缺省端口补 `80`。
fn resolve_plain_target(
    raw_target: &str,
    host_header: Option<&str>,
) -> Result<(String, String), String> {
    let trimmed = raw_target.trim();
    let (authority, origin_path) = if let Some(after_scheme) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    {
        match after_scheme.find(['/', '?']) {
            Some(idx) if after_scheme.as_bytes()[idx] == b'?' => {
                (&after_scheme[..idx], format!("/{}", &after_scheme[idx..]))
            }
            Some(idx) => (&after_scheme[..idx], after_scheme[idx..].to_string()),
            None => (after_scheme, "/".to_string()),
        }
    } else if trimmed.starts_with('/') {
        let host = host_header.ok_or_else(|| "明文 HTTP 请求缺少 Host 头与绝对 URI".to_string())?;
        (host, trimmed.to_string())
    } else {
        return Err(format!("不支持的 HTTP 代理请求目标: {trimmed}"));
    };

    let target_addr = ensure_default_http_port(authority)?;
    Ok((target_addr, origin_path))
}

/// 为缺少端口的 authority 补充默认 `:80` 并校验合法性（兼容 IPv4 / 域名 / `[IPv6]`）。
fn ensure_default_http_port(authority: &str) -> Result<String, String> {
    let authority = authority.trim();
    if authority.is_empty() {
        return Err("HTTP 代理目标主机为空".to_string());
    }
    let with_port = if authority.starts_with('[') {
        if authority.contains("]:") {
            authority.to_string()
        } else {
            format!("{authority}:80")
        }
    } else if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    validate_host_port(&with_port)
        .map_err(|e| format!("HTTP 代理目标地址无效 ({with_port}): {e}"))?;
    Ok(with_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (server_res, client_res) = tokio::join!(listener.accept(), TcpStream::connect(addr));
        (client_res.unwrap(), server_res.unwrap().0)
    }

    #[tokio::test]
    async fn test_http_connect_handshake() {
        for (req, expected_target, expected_trailing) in [
            (
                "CONNECT api.deepseek.com:443 HTTP/1.1\r\nHost: api.deepseek.com:443\r\n\r\n",
                "api.deepseek.com:443",
                b"".as_slice(),
            ),
            (
                "CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\n\r\n",
                "[::1]:8443",
                b"".as_slice(),
            ),
            (
                "CONNECT api.deepseek.com:443 HTTP/1.1\r\nHost: api.deepseek.com:443\r\n\r\nearly-hello",
                "api.deepseek.com:443",
                b"early-hello".as_slice(),
            ),
        ] {
            let (mut client, mut server) = tcp_pair().await;
            let handle = tokio::spawn(async move {
                handle_http_proxy_handshake(&mut server, Duration::from_secs(2)).await
            });
            client.write_all(req.as_bytes()).await.unwrap();
            assert_eq!(
                handle.await.unwrap().unwrap(),
                HttpProxyRequest::Connect {
                    target_addr: expected_target.to_string(),
                    trailing: expected_trailing.to_vec(),
                }
            );
        }
    }

    #[tokio::test]
    async fn test_plain_http_proxy_rewrites_uri_headers_and_preserves_body() {
        let (mut client, mut server) = tcp_pair().await;
        let handle = tokio::spawn(async move {
            handle_http_proxy_handshake(&mut server, Duration::from_secs(2)).await
        });

        let raw = concat!(
            "POST http://example.com/v1/chat?k=1 HTTP/1.1\r\n",
            "Host: example.com\r\n",
            "Proxy-Connection: keep-alive\r\n",
            "Connection: keep-alive\r\n",
            "Content-Length: 5\r\n",
            "\r\n",
            "hello"
        );
        client.write_all(raw.as_bytes()).await.unwrap();

        let HttpProxyRequest::Plain {
            target_addr,
            rewritten_request,
        } = handle.await.unwrap().unwrap()
        else {
            panic!("期望 Plain 请求");
        };
        assert_eq!(target_addr, "example.com:80");
        let text = String::from_utf8(rewritten_request).unwrap();
        assert!(text.starts_with("POST /v1/chat?k=1 HTTP/1.1\r\n"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("proxy-connection"));
        assert!(text.contains("Connection: close\r\n\r\nhello"), "{text}");
    }

    #[tokio::test]
    async fn test_http_proxy_replies() {
        let (mut client, mut server) = tcp_pair().await;
        send_http_connect_established(&mut server).await.unwrap();
        send_http_proxy_failure(&mut server, CloseReason::Unreachable)
            .await
            .unwrap();
        send_http_proxy_failure(&mut server, CloseReason::TimedOut)
            .await
            .unwrap();
        drop(server);

        let mut all = String::new();
        client.read_to_string(&mut all).await.unwrap();
        assert!(all.contains("200 Connection Established"));
        assert!(all.contains("502 Bad Gateway"));
        assert!(all.contains("504 Gateway Timeout"));
    }
}
