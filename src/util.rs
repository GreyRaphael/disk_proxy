use std::time::Duration;

/// 格式化传输流量为易读单位 (B, KB, MB, GB)
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// 格式化耗时持续时间为易读单位 (µs, ms, s, m s)
pub fn format_duration(d: Duration) -> String {
    let secs = d.as_secs_f64();
    if secs < 0.001 {
        format!("{} µs", d.as_micros())
    } else if secs < 1.0 {
        format!("{:.1} ms", secs * 1000.0)
    } else if secs < 60.0 {
        format!("{secs:.2}s")
    } else {
        let mins = (secs / 60.0).floor() as u64;
        let rem_secs = secs - (mins as f64 * 60.0);
        format!("{mins}m {rem_secs:.1}s")
    }
}

const IDLE_SPIN_LIMIT: u32 = 8;
const IDLE_YIELD_LIMIT: u32 = 32;

/// 同步线程空闲/等待轮询退避策略：前 8 次自旋、24 次 yield，之后从 100µs 起每 64 轮翻倍、封顶约 3.2ms。
/// 渐进封顶避免常驻高频唤醒（空闲 CPU 永不归零），同时保留新事件到达后的低延迟唤醒。
pub fn idle(spins: &mut u32) {
    *spins = spins.saturating_add(1);
    if *spins <= IDLE_SPIN_LIMIT {
        std::hint::spin_loop();
    } else if *spins <= IDLE_YIELD_LIMIT {
        std::thread::yield_now();
    } else {
        // 100µs << 0..=5 → 100µs, 200µs, 400µs, 800µs, 1.6ms, 3.2ms（封顶）
        let level = ((*spins - IDLE_YIELD_LIMIT) / 64).min(5);
        std::thread::sleep(Duration::from_micros(100 << level));
    }
}

/// 异步任务空闲/背压分级退避：与 [`idle`] 共用自旋与让步阈值，深度退避休眠 1ms（契合 Windows 定时器精度）。
pub async fn idle_async(spins: &mut u32) {
    *spins = spins.saturating_add(1);
    if *spins <= IDLE_SPIN_LIMIT {
        std::hint::spin_loop();
    } else if *spins <= IDLE_YIELD_LIMIT {
        tokio::task::yield_now().await;
    } else {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// 校验 `host:port` / `[IPv6]:port` 形式的本端监听地址或代理目标地址。
///
/// 只做语法校验，不做 DNS 解析：目标地址可能只在对端节点一侧可解析，
/// 这里只保证“有主机、有端口、没有 path/query/fragment”。
pub fn validate_host_port(addr: &str) -> Result<(), String> {
    let addr = addr.trim();
    if addr.is_empty() {
        return Err("地址为空".to_string());
    }
    if addr.contains(['/', '?', '#']) {
        return Err("地址不应包含路径、查询参数或片段".to_string());
    }

    let port = if let Some(rest) = addr.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or_else(|| "IPv6 地址必须使用 [addr]:port 格式".to_string())?;
        if host.is_empty() {
            return Err("IPv6 主机为空".to_string());
        }
        port
    } else {
        let (host, port) = addr
            .rsplit_once(':')
            .ok_or_else(|| "地址缺少端口，应为 host:port".to_string())?;
        if host.is_empty() {
            return Err("主机名为空".to_string());
        }
        if host.contains(':') {
            return Err("IPv6 地址必须使用 [addr]:port 格式".to_string());
        }
        port
    };

    port.parse::<u16>()
        .map_err(|_| format!("端口无效: {port}"))?;
    Ok(())
}

/// 去除 URL 协议前缀（如 http://, https:// 等）、用户凭据（user:pass@）、路径（/path）、查询参数（?query）及哈希（#frag），
/// 提取出纯净的标准 Host:Port 或 IP:Port 字符串。
pub fn normalize_addr(addr: &str) -> &str {
    let s = addr.trim();

    // 1. 剥离 protocol scheme (如 http://, https://, ws:// 等)
    let s = s.split_once("://").map_or(s, |(_, rest)| rest);

    // 2. 剥离 path、query、fragment 等后续内容（以第一个 '/', '?', '#' 截断）
    let host_port = s.split_once(['/', '?', '#']).map_or(s, |(head, _)| head);

    // 3. 剥离 userinfo（如 admin:pass@host:port）
    let host_port = host_port
        .rsplit_once('@')
        .map_or(host_port, |(_, rest)| rest);

    host_port.trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_addr() {
        assert_eq!(normalize_addr("10.48.104.17:8443"), "10.48.104.17:8443");
        assert_eq!(
            normalize_addr("https://10.48.104.17:8443/api/v1"),
            "10.48.104.17:8443"
        );
        assert_eq!(
            normalize_addr("http://admin:pass@example.com:8080/path?a=1#frag"),
            "example.com:8080"
        );
        assert_eq!(
            normalize_addr("http://[::1]:8080/status?ok=1"),
            "[::1]:8080"
        );
        assert_eq!(normalize_addr("  0.0.0.0:4001  "), "0.0.0.0:4001");
    }

    #[test]
    fn test_validate_host_port() {
        assert!(validate_host_port("127.0.0.1:4001").is_ok());
        assert!(validate_host_port("localhost:0").is_ok());
        assert!(validate_host_port("[::1]:8080").is_ok());
        assert!(validate_host_port("host:65535").is_ok());

        for (input, expected) in [
            ("", "地址为空"),
            ("   ", "地址为空"),
            ("localhost", "缺少端口"),
            (":8080", "主机名为空"),
            ("[]:8080", "IPv6 主机为空"),
            ("host:", "端口无效"),
            ("host:65536", "端口无效: 65536"),
            ("host:abc", "端口无效: abc"),
            ("host:80/path", "路径"),
            ("host:80?q=1", "路径"),
            ("host:80#frag", "路径"),
            ("::1:80", "IPv6"),
            ("[::1]", "IPv6"),
        ] {
            let err = validate_host_port(input).unwrap_err();
            assert!(err.contains(expected), "{input} -> {err}");
        }
    }

    #[test]
    fn test_format_bytes_and_duration() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(2048), "2.00 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MB");
        assert_eq!(format_bytes(3 * 1024 * 1024 * 1024), "3.00 GB");

        assert_eq!(format_duration(Duration::from_nanos(500)), "0 µs");
        assert_eq!(format_duration(Duration::from_micros(500)), "500 µs");
        assert_eq!(format_duration(Duration::from_millis(50)), "50.0 ms");
        assert_eq!(format_duration(Duration::from_secs(5)), "5.00s");
        assert_eq!(format_duration(Duration::from_secs(65)), "1m 5.0s");
    }

    #[test]
    fn test_idle_backoff_progression_and_saturation() {
        let mut spins = 0u32;
        idle(&mut spins);
        assert_eq!(spins, 1);

        spins = IDLE_SPIN_LIMIT;
        idle(&mut spins);
        assert_eq!(spins, IDLE_SPIN_LIMIT + 1);

        spins = IDLE_YIELD_LIMIT;
        idle(&mut spins);
        assert_eq!(spins, IDLE_YIELD_LIMIT + 1);

        spins = u32::MAX;
        idle(&mut spins);
        assert_eq!(spins, u32::MAX);
    }

    #[tokio::test]
    async fn test_idle_async_backoff_progression() {
        let mut spins = 0u32;
        idle_async(&mut spins).await;
        assert_eq!(spins, 1);

        spins = IDLE_SPIN_LIMIT;
        idle_async(&mut spins).await;
        assert_eq!(spins, IDLE_SPIN_LIMIT + 1);

        spins = IDLE_YIELD_LIMIT;
        idle_async(&mut spins).await;
        assert_eq!(spins, IDLE_YIELD_LIMIT + 1);

        spins = u32::MAX;
        idle_async(&mut spins).await;
        assert_eq!(spins, u32::MAX);
    }
}
