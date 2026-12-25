use flexi_logger::{
    Age, Cleanup, Criterion, Duplicate, FileSpec, FlexiLoggerError, Logger, LoggerHandle, Naming,
};
use std::path::{Path, PathBuf};

/// 获取并创建可执行文件同目录下的 log 目录（与配置文件的定位基准一致）。
/// 无法确定可执行文件路径时回退到当前工作目录。
pub fn get_log_dir() -> PathBuf {
    let base_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let log_dir = base_dir.join("log");
    let _ = std::fs::create_dir_all(&log_dir);
    log_dir
}

/// 解析控制台日志输出级别（默认 Info）
fn parse_duplicate_level(level_str: &str) -> Duplicate {
    match level_str.trim().to_ascii_lowercase().as_str() {
        "trace" => Duplicate::Trace,
        "debug" => Duplicate::Debug,
        "info" => Duplicate::Info,
        "warn" | "warning" => Duplicate::Warn,
        "error" => Duplicate::Error,
        "off" => Duplicate::None,
        _ => Duplicate::Info,
    }
}

/// 根据控制台输出级别决定全局采集级别：文件默认 debug，仅在控制台为 trace 时整体提升至 trace。
fn overall_level_for(console_duplicate: &Duplicate) -> &'static str {
    match console_duplicate {
        Duplicate::Trace => "trace",
        _ => "debug",
    }
}

/// 格式化日志输出：[YYYY-MM-DD HH:MM:SS.mmm] [LEVEL] MSG
fn custom_log_format(
    w: &mut dyn std::io::Write,
    now: &mut flexi_logger::DeferredNow,
    record: &log::Record<'_>,
) -> Result<(), std::io::Error> {
    write!(
        w,
        "[{}] [{}] {}",
        now.format("%Y-%m-%d %H:%M:%S%.3f"),
        record.level(),
        record.args()
    )
}

/// 生成 Host 进程的隔离日志基础名：默认命名空间为 `disk_proxy_host`，其余为 `disk_proxy_host_<ns>`。
pub fn host_log_basename(namespace: &str) -> String {
    if namespace == crate::protocol::DEFAULT_NAMESPACE {
        "disk_proxy_host".to_string()
    } else {
        format!("disk_proxy_host_{namespace}")
    }
}

/// 生成 Peer 进程的隔离日志基础名：多区共用同一可执行文件目录时互不争抢日志文件句柄。
pub fn peer_log_basename(namespace: &str, zone: &str) -> String {
    if namespace == crate::protocol::DEFAULT_NAMESPACE {
        format!("disk_proxy_peer_{zone}")
    } else {
        format!("disk_proxy_peer_{namespace}_{zone}")
    }
}

/// 初始化全局日志：
/// 1. 控制台默认输出 info 级别（可通过 `console_level_str` 自定义）
/// 2. 文件默认输出 debug 级别（控制台为 trace 时整体提升为 trace）
/// 3. 日志存放在可执行文件同目录下的 `log` 目录下
/// 4. 每天轮转，且只保留最近 3 天的日志
pub fn init_logger(
    bin_name: &str,
    console_level_str: &str,
) -> Result<LoggerHandle, FlexiLoggerError> {
    let log_dir = get_log_dir();
    let console_duplicate = parse_duplicate_level(console_level_str);
    let overall_level = overall_level_for(&console_duplicate);

    Logger::try_with_str(overall_level)?
        .log_to_file(
            FileSpec::default()
                .directory(log_dir)
                .basename(bin_name)
                .suppress_timestamp(),
        )
        .rotate(
            Criterion::Age(Age::Day),
            Naming::Timestamps,
            Cleanup::KeepLogFiles(3),
        )
        .duplicate_to_stdout(console_duplicate)
        .format(custom_log_format)
        .start()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_duplicate_level() {
        assert!(matches!(parse_duplicate_level("trace"), Duplicate::Trace));
        assert!(matches!(parse_duplicate_level(" DEBUG "), Duplicate::Debug));
        assert!(matches!(parse_duplicate_level("Info"), Duplicate::Info));
        assert!(matches!(parse_duplicate_level("warn"), Duplicate::Warn));
        assert!(matches!(parse_duplicate_level("WARNING"), Duplicate::Warn));
        assert!(matches!(parse_duplicate_level("error"), Duplicate::Error));
        assert!(matches!(parse_duplicate_level("off"), Duplicate::None));
        assert!(matches!(parse_duplicate_level(""), Duplicate::Info));
        assert!(matches!(parse_duplicate_level("unknown"), Duplicate::Info));
    }

    #[test]
    fn test_overall_level_for() {
        assert_eq!(overall_level_for(&Duplicate::Trace), "trace");
        assert_eq!(overall_level_for(&Duplicate::Debug), "debug");
        assert_eq!(overall_level_for(&Duplicate::Info), "debug");
        assert_eq!(overall_level_for(&Duplicate::Warn), "debug");
        assert_eq!(overall_level_for(&Duplicate::Error), "debug");
        assert_eq!(overall_level_for(&Duplicate::None), "debug");
    }

    #[test]
    fn test_get_log_dir() {
        let log_dir = get_log_dir();
        assert!(log_dir.ends_with("log"));
        assert!(log_dir.exists());
    }

    #[test]
    fn test_role_log_basenames() {
        assert_eq!(
            host_log_basename(crate::protocol::DEFAULT_NAMESPACE),
            "disk_proxy_host"
        );
        assert_eq!(host_log_basename("cluster2"), "disk_proxy_host_cluster2");
        assert_eq!(
            peer_log_basename(crate::protocol::DEFAULT_NAMESPACE, "work"),
            "disk_proxy_peer_work"
        );
        assert_eq!(
            peer_log_basename("cluster2", "dev"),
            "disk_proxy_peer_cluster2_dev"
        );
    }

    #[test]
    fn test_init_logger_writes_debug_and_info_to_file() {
        let unique_id = format!(
            "{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock before UNIX_EPOCH")
                .as_nanos()
        );
        let basename = format!("disk_proxy_logger_test_{unique_id}");
        let debug_message = format!("Debug log for {unique_id}");
        let info_message = format!("Info log for {unique_id}");
        let handle = init_logger(&basename, "off").expect("init_logger should succeed");

        let log_dir = get_log_dir();
        assert!(log_dir.exists(), "log dir must exist");

        log::debug!("{debug_message}");
        log::info!("{info_message}");
        handle.flush();

        let prefix = format!("{basename}_");
        let log_files: Vec<_> = std::fs::read_dir(&log_dir)
            .expect("failed to read log dir")
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.starts_with(&prefix))
            })
            .collect();

        assert!(!log_files.is_empty(), "log file should be created");
        let content: String = log_files
            .iter()
            .map(|file| std::fs::read_to_string(file).expect("read log file"))
            .collect();
        assert!(
            content.contains(&format!("[DEBUG] {debug_message}")),
            "log file should contain formatted debug message: {content}"
        );
        assert!(
            content.contains(&format!("[INFO] {info_message}")),
            "log file should contain formatted info message: {content}"
        );

        handle.shutdown();
        for file in log_files {
            let _ = std::fs::remove_file(file);
        }
    }
}
