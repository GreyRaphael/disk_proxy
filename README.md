# disk_proxy

基于 Rust 与 Tokio 构建的 **TCP-over-Disk / Windows SMB 共享盘多区代理套件**，专为网络隔离、仅共享企业 NAS / SMB 网络驱动器（如双节点 SMB 集群）的跨机环境设计。

**核心形态：一侧唯一 Host 进程 + 唯一 `disk_proxy.toml` 配置文件，对端 Peer 进程零配置接入；全双工多路复用流量与控制信令均经共享磁盘上的单向批次文件队列（Batch-File Spool）可靠传输。**

---

## 为什么采用双单向 Batch-File Spool？

相比共享内存（SHM / `mmap`）或单文件追加日志（Append-Only Log），在 **Windows 10 SMB 客户端 + 企业双节点 NAS 集群** 场景下，`disk_proxy` 的双单向批次文件设计规避了四类典型分布式文件系统陷阱：

1. **避免跨机 `mmap` / 共享内存不可用**：SHM 仅适用于同宿主机隔离环境；跨物理机/跨网络隔离域只能依赖共享存储，而在 SMB 上对同一文件做并发读写 `mmap` 既无原子内存语义又会触发频繁缓写冲突。
2. **避免 SMB Oplock / Lease 争抢与单文件写锁**：传统单文件环或双向共享日志会让 Host 与 Peer 同时打开并修改同一文件，触发 SMB Oplock/Lease Break 退化、共享违例（`ERROR_SHARING_VIOLATION`）与高尾延迟。`disk_proxy` 将所有活动文件严格按写入方物理隔离：
   - Host 独占写 `session.json`、`hb_host.json` 及 `g<gen>/h2p/`；
   - Peer 运行期独占写 `hb_peer.json` 及 `g<gen>/p2h/`；
   - 每个批次文件一次原子发布（同目录唯一 `.tmp` 写入 → `flush` & 关闭句柄 → 原子 `rename` 为 `.bin`），读端校验消费后即删除，绝不原地覆写。
3. **规避 Windows SMB 5 秒 `FileNotFoundCache` 负缓存**：Windows SMB 客户端会对探测不存在文件名的 `CreateFile/open` 调用缓存约 5 秒 `STATUS_OBJECT_NAME_NOT_FOUND`。`disk_proxy` 的读写端与会话元数据读取**全部通过 `read_dir` 目录扫描发现文件**，从不猜测并 `open` 尚不存在的序号文件名，同时配合读端严格递增序号门禁（仅消费 `front.seq == expected_seq`）防止双节点 NAS 元数据滞后导致的帧乱序。
4. **跨机时钟偏移免疫（Clock-Skew-Immune）**：不同隔离网主机可能存在数秒至数分钟系统时钟偏差。`disk_proxy` 绝不跨机比对墙钟时间戳，而是基于 `hb_seq` 单调递增 + 本机单调时钟 `Instant`（`HeartbeatTracker`）确认对端实时活性，避免误判离线或误附着已崩溃残留会话。

---

## 核心特性

- **单 Host 托管多区 + 零配置 Peer**：Host 仅维护 1 份 `disk_proxy.toml` 即可托管多个独立 Zone；Peer 启动只需指定 `--root` 与区名，反向映射与 `peer_proxies` 由 Host 经 `MsgType::ConfigSync` 控制帧自动下发并热生效。
- **双通道优先级与滑动窗口背压**：
  - 控制帧（`c_{seq:016}.bin`：`Connect`/`Connected`/`Close`/`ConfigSync`）立即刷盘且绕过数据滑动窗口，确保建连、断连与配置同步在满载下仍保持低延迟；
  - 数据帧（`d_{seq:016}.bin`：`Data`/`Fin`）按 `batch_window_ms` / `max_batch_bytes` 合并批写，显著压低 SMB 元数据 IOPS，并受 `max_inflight_batches` / `max_inflight_bytes` 滑动窗口背压保护，防止磁盘堆积。
- **端到端 CRC32 完整性校验**：每个批次文件携带 36 字节定长头与 IEEE 802.3 CRC32（覆盖前 32 字节头与全部载荷字节），发现截断、篡改或跨代际残片时立即中止消费并触发会话复位。
- **Windows 目录事件唤醒 + 自适应轮询**：Windows 平台默认启用 `ReadDirectoryChangesW` 异步唤醒，读端在流量活跃期按 `poll_interval_ms` 快速响应、空闲期自动退避至 `idle_poll_interval_ms`，非 Windows 平台或通知不可用时无缝回退轮询。
- **多协议无鉴权代理网关 & 静态端口映射**：统一支持 `mixed://`（单端口自动识别 HTTP/HTTPS `CONNECT`、明文 HTTP、SOCKS4/4a、SOCKS5）、`http://`、`socks5://`、`socks4://` 及正/反向静态 TCP 端口映射（`host_to_peer` / `peer_to_host`），支持配置文件保存后约 1 秒免重启热重载。
- **内置共享盘性能探测工具（`disk_proxy probe`）**：部署前可一键实测目标 NAS/SMB 目录的原子写、目录扫描、读回与删除延迟分布，直接给出推荐的 `batch_window_ms` 与 `poll_interval_ms`。

---

## 目录布局与线协议概览

### 共享目录结构

```text
<root_dir>/
└── <namespace>/                  # 默认 "default"（[a-z0-9_-]，<= 32 字符）
    └── <zone>/                   # 默认 "default"（[a-z0-9_-]，<= 64 字符）
        ├── session.json          # Host 独占写：magic, version, session_gen, status, host_epoch
        ├── hb_host.json          # Host 独占写：session_gen, host_epoch, hb_seq
        ├── hb_peer.json          # Peer 独占写：session_gen, peer_epoch, status, hb_seq
        └── g<session_gen>/       # 按代际物理隔离，Host 接管时自动清理旧 g<old> 与残余 .tmp
            ├── h2p/              # Host -> Peer 单向队列
            │   ├── c_0000000000000001.bin   # CTRL 优先批次（1-based 严格递增）
            │   └── d_0000000000000001.bin   # DATA 合并批次（1-based 严格递增）
            └── p2h/              # Peer -> Host 单向队列
                ├── c_0000000000000001.bin
                └── d_0000000000000001.bin
```

### 批次文件二进制格式（小端序）

```text
+-------------------------------------------------------------------+
| Batch Header (36 bytes)                                           |
| [0..8]   magic       : "DSKPROXY" (8B)                            |
| [8..12]  version     : u32 LE (= 1)                               |
| [12..20] session_gen : u64 LE (非零代际号)                         |
| [20..28] batch_seq   : u64 LE (1-based 批次序号)                   |
| [28..32] payload_len : u32 LE (<= 64 MiB)                         |
| [32..36] crc32       : u32 LE (IEEE 802.3 CRC32 over [0..32]+body)|
+-------------------------------------------------------------------+
| Concatenated Frames (payload_len bytes)                           |
| Each Frame:                                                       |
|   [0..4] frame_len   : u32 LE (= 9 + frame_payload.len())         |
|   [4..8] conn_id     : u32 LE (Host MSB=0 跳过0; Peer MSB=1)       |
|   [8..9] msg_type    : u8 (0=Connect, 1=Data, 2=Close,            |
|                            3=Connected, 4=Fin, 5=ConfigSync)      |
|   [9..]  payload     : [u8; frame_len - 9] (单帧 <= 16 MiB)        |
+-------------------------------------------------------------------+
```

---

## 快速开始

### 1. 编译构建

需要 Rust `1.100+`（Edition `2024`）：

```bash
# 本机发布构建
cargo build --release

# 在 Linux 上交叉编译 Windows 64 位可执行文件（需安装 x86_64-pc-windows-gnu 目标与 mingw-w64）
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

> Host 与 Peer 两侧请保持同版本构建（协议版本 `PROTOCOL_VERSION = 1`）。

### 2. 部署前探测共享盘延迟（推荐）

先在目标 SMB 共享目录上运行 `probe`，验证读写权限、目录通知支持并获取调优建议：

```powershell
.\disk_proxy.exe probe --root \\bgnas.csc.com.cn\share\disk_proxy --iterations 20 --payload-bytes 65536
```

`probe` 会在 `--root` 下创建独立临时子目录，依次测试 `write_atomic`、`read_dir`、`read_file_retry`、`remove_file_ignore_not_found` 及 `DirChangeNotifier`，输出 min / avg / p95 / max 延迟与建议参数，结束后自动删除临时目录。

### 3. 准备配置文件（仅 Host 侧需要）

复制仓库内的 [disk_proxy.toml.example](disk_proxy.toml.example) 为 `disk_proxy.toml`（默认位于可执行文件同目录），按需修改 `root_dir` 与各区配置：

```toml
# 共享磁盘/SMB 根目录（Host 与 Peer 均需可见；TOML 单引号字面量无需双写反斜杠）
root_dir = '\\bgnas.csc.com.cn\share\disk_proxy'
namespace = "default"

# 传输与心跳调优（均可选，以下为默认值）
[transport]
batch_window_ms = 10
max_batch_bytes = 524288
max_inflight_batches = 16
max_inflight_bytes = 16777216
poll_interval_ms = 15
idle_poll_interval_ms = 50
enable_change_notify = true
heartbeat_interval_ms = 1000
heartbeat_timeout_ms = 6000
takeover_quiesce_ms = 150

# Zone 示例：work
[zones.work]
# Host 侧监听的动态代理网关（支持 mixed://, http://, socks5://, socks4://，均无鉴权）
host_proxies = ["mixed://127.0.0.1:10801"]
# 下发给 Peer 侧自动开启的动态代理网关（零配置生效）
peer_proxies = ["mixed://127.0.0.1:10811"]

# 可选：静态 TCP 端口映射（默认 direction = "host_to_peer"，反向设为 "peer_to_host"）
[[zones.work.mappings]]
host_addr = "127.0.0.1:4001"
peer_addr = "127.0.0.1:4000"
direction = "host_to_peer"
```

### 4. 启动服务

**Host 端：**

```powershell
# 默认读取可执行文件同目录的 disk_proxy.toml
.\disk_proxy.exe host

# 指定配置文件路径与控制台日志级别（trace/debug/info/warn/error/off）
.\disk_proxy.exe host -c .\disk_proxy.toml --log-level info
```

**Peer 端（零配置文件，按区名接入）：**

```powershell
# 接入 [zones.work]
.\disk_proxy.exe peer work --root \\bgnas.csc.com.cn\share\disk_proxy

# 单区配置为 [zones.default] 时可省略区名，并可按需覆盖轮询/合批/心跳参数：
.\disk_proxy.exe peer --root \\bgnas.csc.com.cn\share\disk_proxy ^
  --namespace default ^
  --poll-ms 15 ^
  --batch-window-ms 10 ^
  --heartbeat-timeout-ms 6000 ^
  --log-level info

# 如 NAS 不支持或希望禁用 SMB 目录变更通知，可加 --no-change-notify 退回纯轮询：
.\disk_proxy.exe peer work --root \\bgnas.csc.com.cn\share\disk_proxy --no-change-notify
```

日志文件自动写入可执行文件同目录下的 `log/` 子目录（`disk_proxy_host[_<ns>].log` 与 `disk_proxy_peer[_<ns>]_<zone>.log`），按天轮转并保留最近 3 天。

---

## CLI 与配置参数参考

### 命令行子命令

| 子命令 | 参数 | 说明 |
| --- | --- | --- |
| `host` | `[-c <config>] [--log-level <level>]` | 启动 Host 多区托管进程并每 1 秒检测配置热重载（修改 `root_dir`/`namespace` 需重启） |
| `peer` | `[ZONE] --root <DIR> [--namespace <NS>] [--poll-ms <N>] [--batch-window-ms <N>] [--heartbeat-timeout-ms <N>] [--no-change-notify] [--log-level <level>]` | 启动零配置 Peer 进程，自动通过 `HeartbeatTracker` 确认 Host 存活后附着并应用 `ConfigSync` |
| `probe` | `--root <DIR> [--iterations <N>] [--payload-bytes <N>]` | 探测目标共享目录的原子写/列目录/读/删延迟与目录通知可用性，输出调优建议 |

### `[transport]` 调优参数

| 字段 | 默认值 | 作用与调优建议 |
| --- | --- | --- |
| `batch_window_ms` | `10` | DATA 帧合批等待窗口（ms）。高元数据延迟 NAS 可适当增至 `15~30` 以减少小文件数 |
| `max_batch_bytes` | `524288` (512 KiB) | 单个 DATA 批次文件的软上限（范围 `9B ~ 64 MiB`）；大流量吞吐可调至 `1~2 MiB` |
| `max_inflight_batches` | `16` | 单方向未消费 DATA 批次文件数量上限，超过后写端触发背压（CTRL 不受限） |
| `max_inflight_bytes` | `16777216` (16 MiB) | 单方向未消费 DATA 字节上限，限制突发流量占用的共享盘空间 |
| `poll_interval_ms` | `15` | 流量活跃期目录扫描间隔（ms），配合 `DirChangeNotifier` 兜底唤醒 |
| `idle_poll_interval_ms` | `50` | 空闲期退避轮询间隔（ms，`>= poll_interval_ms`），显著降低空闲态 NAS 元数据 IOPS |
| `enable_change_notify` | `true` | Windows 上启用 `ReadDirectoryChangesW` 降低空闲唤醒延迟；部分老旧 NAS 可设为 `false` |
| `heartbeat_interval_ms` | `1000` | 双端心跳刷新间隔（ms） |
| `heartbeat_timeout_ms` | `6000` | 单调心跳超时判定阈值（ms），需大于 `heartbeat_interval_ms` 与 NAS 故障切换抖动 |
| `takeover_quiesce_ms` | `150` | Host 接管发布 `STATUS_RESETTING` 后的静止等待窗口（ms），确保旧代际对端退出后再清理目录 |

---

## 企业 NAS / SMB 运维注意事项

- **关闭回收站与短周期快照（强烈建议）**：`disk_proxy` 在高吞吐期间会高频创建并删除 `c_*.bin` / `d_*.bin` 批次文件。请将 `root_dir` 放置在**关闭 SMB 回收站（Recycle Bin）、排除防病毒实时扫描、且未开启高频定时快照/审计归档**的专用临时交换子目录，否则回收站或快照元空间会迅速膨胀。
- **合理控制元数据 IOPS**：在多区或高并发场景下，优先通过 `disk_proxy probe` 测量真实延迟；若 NAS 侧元数据压力偏高，适当调大 `batch_window_ms`（如 `20~30ms`）和 `idle_poll_interval_ms`（如 `100ms`），可成倍降低 `create/rename/unlink/read_dir` 频率。
- **双节点 SMB 集群一致性与重连**：若双节点集群发生主备切换或短暂网络抖动导致心跳超时，Host 与 Peer 会自动递增 `session_gen`、丢弃旧代际残片并清理旧 `g<old>` 目录，无需人工介入。
- **单 Host 约束**：同一 `<root_dir>/<namespace>/<zone>` 在任意时刻只应运行一个 Host 进程；请勿在不同主机上对同一 Zone 同时启动多个 `disk_proxy host`。
- **合规与安全边界**：`disk_proxy` 仅用于在合规授权的内部隔离环境间建立受控代理通道；动态代理网关默认绑定本地回环地址（`127.0.0.1`）且不启用鉴权，请勿将其直接暴露至不可信网段，并遵循所在组织的数据传输与安全审计策略。

---

## 开发与验证

```bash
# 运行全部单元测试与端到端集成测试
cargo test

# 严格 Clippy 门禁（本机 + Windows 交叉检查）
cargo clippy --all-targets -- -D warnings
cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings

# 文档链接检查
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```
