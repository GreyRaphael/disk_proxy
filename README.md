# disk_proxy

基于 Rust 与 Tokio 构建的 **TCP-over-Disk / Windows SMB 共享盘多区代理套件**，专为网络隔离、仅共享企业 NAS / SMB 网络驱动器（如双节点 SMB 集群）的跨机环境设计。

**核心形态：一侧唯一 Host 进程 + 唯一 `disk_proxy.toml` 配置文件，对端 Peer 进程零配置接入；默认采用固定预分配 SMB 槽位环（`slot` 模式），在企业双节点 SMB NAS 上实测往返延迟（RTT）约 `~60ms`（相较传统批次文件队列 `~2027ms` 提速 `~30x`），运行期零文件创建/改名/删除、无回收站与快照膨胀，同时保留 `spool` 模式作为 WebDAV / 对象存储挂载的兼容兜底。**

---

## 为什么采用 `slot`（默认）与 `spool`（兜底）双传输模式？

在 **Windows 10 SMB 客户端 + 企业双节点 NAS 集群** 真实压测中，传统批次文件队列（`spool`：创建 `.tmp` → `rename` → `read_dir` → `unlink`）虽然隔离了写冲突，但双节点 NAS 跨节点目录元数据同步每次引入约 `~1s` 单向延迟（往返 RTT 高达 `~2027ms`），并且高频创建/删除文件会令开启了回收站或短周期快照的 NAS 存储空间迅速膨胀。

`disk_proxy` 提供两种传输模式，并默认启用低延迟的 **`slot`（Fixed Pre-Allocated SMB Slot Ring）** 模式：

### 1. `slot` 模式（默认，企业 SMB NAS 首选）

1. **实测 ~60ms RTT，提速 ~30x**：初始化时由 Host 一次性预分配固定数量的槽位文件（`c_slot_*` / `d_slot_*`）、进度确认文件（`ack.bin`）以及固定元数据/心跳文件（`session.bin` / `hb_host.bin` / `hb_peer.bin`）。运行期彻底绕开目录元数据变更路径，**零文件创建、零 `rename`、零 `unlink`、零 `read_dir`**。
2. **WriteThrough + 共享读 + 严格单写者隔离**：
   - 写端每次以不截断方式（`truncate(false)`）打开目标槽位，在 Windows 上附带 `FILE_FLAG_WRITE_THROUGH` 与 `share_mode(7)`（允许共享读写删），从偏移 0 完整写入并 `flush` 后关闭句柄，绕过客户端写缓存直达 SMB 服务端；
   - 读端仅按期望序号探测对应槽位文件（`seq - 1 mod slots`），每次新开共享句柄读取头部与载荷，单次 RPC 覆盖小包（CTRL 4 KiB / DATA 16 KiB 初始预读），大包在同一句柄继续读完；
   - 运行期每个文件严格单一写者（`h2p/c_slot_*` 与 `h2p/d_slot_*` 仅 Host 写、`h2p/ack.bin` 仅 Peer 写；`p2h/*` 方向相反），彻底避免双端并发写同一文件触发的 SMB Oplock/Lease 冲突与共享违例。
3. **显式 `ack.bin` 背压 + CRC32 撕裂读容错**：
   - 写端在覆盖循环槽位前严格检查 `next_seq - cached_acked <= window`（CTRL 与 DATA 均受保护），仅在本地缓存窗口耗尽时刷新 `ack.bin`，**绝不覆盖对端尚未消费的槽位**；
   - 读端按批量阈值与每轮末尾（`flush_ack_if_dirty`）及时刷写 `ack.bin` 释放窗口；若在写端写入中途读到不完整/CRC32 校验失败的槽位，在 `corrupt_grace_ms` 宽限期内自动静默重试，仅在持续损坏超时后才触发会话复位。
4. **零回收站 / 零快照文件膨胀 + 跨代际文件复用**：Host 接管升级代际（`gen -> gen + 1`）时直接复用已有预分配槽位文件，不删不重建，彻底避免企业 NAS 回收站与快照元空间膨胀。

### 2. `spool` 模式（WebDAV / 云盘 / 对象存储挂载兜底）

保留完整的双单向原子批次文件队列（同目录唯一 `.tmp` 写入 → `flush` & 关闭句柄 → 原子 `rename` 为 `c_*.bin` / `d_*.bin` → `read_dir` 严格按序号消费后删除），规避 Windows SMB 5 秒 `FileNotFoundCache` 负缓存与不支持原地覆写的挂载文件系统（如 WebDAV、对象存储 FUSE 挂载），并支持 Windows `ReadDirectoryChangesW` 目录事件唤醒。

### 共同保障：跨机时钟偏移免疫（Clock-Skew-Immune）

两种模式均绝不跨机比对墙钟时间戳，而是基于 `hb_seq` 单调递增 + 本机单调时钟 `Instant`（`HeartbeatTracker`）确认对端实时活性，避免隔离网主机存在数秒至数分钟系统时钟偏差时误判离线或误附着已崩溃残留会话。

---

## 核心特性

- **单 Host 托管多区 + 零配置 Peer**：Host 仅维护 1 份 `disk_proxy.toml` 即可托管多个独立 Zone；Peer 启动只需指定 `--root` 与区名（默认 `--mode slot`），`ctrl_slots` 与 `data_slots` 自动从 `session.bin` 继承，反向映射与 `peer_proxies` 由 Host 经 `MsgType::ConfigSync` 控制帧自动下发并热生效。
- **双通道优先级与严格背压**：
  - 控制帧（`Connect` / `Connected` / `Close` / `ConfigSync`）走独立 CTRL 通道，立即刷盘且绕过 DATA 滑动窗口，即使满载仍保证建连、断连与配置同步低延迟；
  - 数据帧（`Data` / `Fin`）按 `batch_window_ms` / `max_batch_bytes` 合并批写，并受 `data_slots` / `max_inflight_batches`（及 `spool` 模式下的 `max_inflight_bytes`）背压保护。
- **端到端 CRC32 完整性校验**：每个批次携带 36 字节定长头与 IEEE 802.3 CRC32（覆盖前 32 字节头与全部载荷），`ack.bin` 与固定元数据文件（`DSKMETA1`）同样具备完整魔数与 CRC32 校验。
- **多协议无鉴权代理网关 & 静态端口映射**：统一支持 `mixed://`（单端口自动识别 HTTP/HTTPS `CONNECT`、明文 HTTP、SOCKS4/4a、SOCKS5）、`http://`、`socks5://`、`socks4://` 及正/反向静态 TCP 端口映射（`host_to_peer` / `peer_to_host`），支持配置文件保存后约 1 秒免重启热重载。
- **双模式共享盘性能探测工具（`disk_proxy probe`）**：默认 `--mode both` 同时实测目标 NAS/SMB 目录的 `slot`（原地 WriteThrough 写 + 共享预读）与 `spool`（原子写/列目录/读/删 + 目录通知）延迟分布，并排输出加速比与推荐的 `[transport]` 配置。

---

## 目录布局与线协议概览

### 共享目录结构

#### 默认 `slot` 模式布局

```text
<root_dir>/
└── <namespace>/                  # 默认 "default"（[a-z0-9_-]，<= 32 字符）
    └── <zone>/                   # 默认 "default"（[a-z0-9_-]，<= 64 字符）
        ├── session.bin           # Host 独占写（DSKMETA1 帧）：magic, version, session_gen, status, host_epoch, mode, ctrl_slots, data_slots
        ├── hb_host.bin           # Host 独占写（DSKMETA1 帧）：session_gen, host_epoch, hb_seq
        ├── hb_peer.bin           # Peer 独占写（DSKMETA1 帧）：session_gen, peer_epoch, status, hb_seq
        └── slots/                # Host 首次初始化预分配，跨代际直接复用（零运行时创建/改名/删除）
            ├── h2p/              # Host 写槽位 -> Peer 读槽位并写 ack.bin
            │   ├── c_slot_00.bin ... c_slot_{ctrl_slots-1}.bin
            │   ├── d_slot_00.bin ... d_slot_{data_slots-1}.bin
            │   └── ack.bin       # 40B 定长 ACK（Peer 运行期独占写）
            └── p2h/              # Peer 写槽位 -> Host 读槽位并写 ack.bin
                ├── c_slot_00.bin ... c_slot_{ctrl_slots-1}.bin
                ├── d_slot_00.bin ... d_slot_{data_slots-1}.bin
                └── ack.bin       # 40B 定长 ACK（Host 运行期独占写）
```

#### 兼容 `spool` 模式布局

```text
<root_dir>/
└── <namespace>/
    └── <zone>/
        ├── session.json          # Host 独占原子写
        ├── hb_host.json          # Host 独占原子写
        ├── hb_peer.json          # Peer 独占原子写
        └── g<session_gen>/       # 按代际物理隔离，Host 接管时自动清理旧 g<old> 与残余 .tmp
            ├── h2p/              # c_{seq:016}.bin / d_{seq:016}.bin（1-based 严格递增，读后即删）
            └── p2h/              # c_{seq:016}.bin / d_{seq:016}.bin
```

### 线协议二进制格式（小端序）

#### 1. 批次数据格式（`slot` 与 `spool` 共用）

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

#### 2. `slot` 模式定长 `ack.bin`（40 字节）与固定元数据帧（`session.bin` / `hb_*.bin`）

```text
ack.bin (40 bytes):
  [0..8]   magic          : "DSKACK01" (8B)
  [8..12]  version        : u32 LE (= 1)
  [12..20] session_gen    : u64 LE
  [20..28] acked_ctrl_seq : u64 LE (已消费的最大连续 CTRL 批次序号)
  [28..36] acked_data_seq : u64 LE (已消费的最大连续 DATA 批次序号)
  [36..40] crc32          : u32 LE (IEEE 802.3 CRC32 over [0..36])

DSKMETA1 framed metadata (session.bin / hb_host.bin / hb_peer.bin):
  [0..8]   magic          : "DSKMETA1" (8B)
  [8..12]  payload_len    : u32 LE
  [12..16] crc32          : u32 LE (IEEE 802.3 CRC32 over [0..12]+payload)
  [16..]   payload        : JSON bytes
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

先在目标 SMB 共享目录上运行 `probe`，默认 `--mode both` 同时实测 `slot` 与 `spool` 延迟分布并打印并排推荐结果：

```powershell
# 默认同时探测 slot 与 spool 并给出推荐模式和参数
.\disk_proxy.exe probe --root \\bgnas.csc.com.cn\share\disk_proxy --iterations 20 --payload-bytes 65536

# 仅探测 slot 模式（预创建 probe_slot.bin 与 probe_ack.bin，测速循环零创建/改名/删除）
.\disk_proxy.exe probe --root \\bgnas.csc.com.cn\share\disk_proxy --mode slot

# 仅探测 spool 模式（write_atomic / read_dir / read_file_retry / remove_file + ReadDirectoryChangesW）
.\disk_proxy.exe probe --root \\bgnas.csc.com.cn\share\disk_proxy --mode spool
```

`probe` 会在 `--root` 下创建独立临时子目录，输出 min / avg / p95 / max 延迟与建议配置，结束后自动删除临时目录。

### 3. 准备配置文件（仅 Host 侧需要）

复制仓库内的 [disk_proxy.toml.example](disk_proxy.toml.example) 为 `disk_proxy.toml`（默认位于可执行文件同目录），按需修改 `root_dir` 与各区配置：

```toml
# 共享磁盘/SMB 根目录（Host 与 Peer 均需可见；TOML 单引号字面量无需双写反斜杠）
root_dir = '\\bgnas.csc.com.cn\share\disk_proxy'
namespace = "default"

# 传输与心跳调优（均可选，以下为默认值）
[transport]
mode = "slot"
ctrl_slots = 8
data_slots = 16
corrupt_grace_ms = 3000
batch_window_ms = 5
max_batch_bytes = 524288
max_inflight_batches = 16
max_inflight_bytes = 16777216
poll_interval_ms = 10
idle_poll_interval_ms = 40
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

**Peer 端（零配置文件，按区名接入，自动从 `session.bin` 继承槽位数）：**

```powershell
# 接入 [zones.work]（默认 --mode slot）
.\disk_proxy.exe peer work --root \\bgnas.csc.com.cn\share\disk_proxy

# 单区配置为 [zones.default] 时可省略区名，并可按需覆盖传输模式/轮询/合批/心跳参数：
.\disk_proxy.exe peer --root \\bgnas.csc.com.cn\share\disk_proxy ^
  --namespace default ^
  --mode slot ^
  --poll-ms 10 ^
  --batch-window-ms 5 ^
  --heartbeat-timeout-ms 6000 ^
  --log-level info

# 若 Host 使用 mode = "spool"（WebDAV/云盘兜底），Peer 请传入 --mode spool（必要时可加 --no-change-notify）：
.\disk_proxy.exe peer work --root \\bgnas.csc.com.cn\share\disk_proxy --mode spool
```

日志文件自动写入可执行文件同目录下的 `log/` 子目录（`disk_proxy_host[_<ns>].log` 与 `disk_proxy_peer[_<ns>]_<zone>.log`），按天轮转并保留最近 3 天。

---

## CLI 与配置参数参考

### 命令行子命令

| 子命令 | 参数 | 说明 |
| --- | --- | --- |
| `host` | `[-c <config>] [--log-level <level>]` | 启动 Host 多区托管进程并每 1 秒检测配置热重载（修改 `root_dir`/`namespace`/`transport.mode`/`ctrl_slots`/`data_slots` 需重启） |
| `peer` | `[ZONE] --root <DIR> [--namespace <NS>] [--mode <slot\|spool>] [--poll-ms <N>] [--batch-window-ms <N>] [--heartbeat-timeout-ms <N>] [--no-change-notify] [--log-level <level>]` | 启动零配置 Peer 进程（默认 `--mode slot`，自动从 `session.bin` 继承 `ctrl_slots`/`data_slots` 并应用 `ConfigSync`） |
| `probe` | `--root <DIR> [--mode <slot\|spool\|both>] [--iterations <N>] [--payload-bytes <N>]` | 探测目标共享目录的 `slot` 与/或 `spool` 读写延迟（默认 `both`）并输出推荐 `[transport]` 配置 |

### `[transport]` 调优参数

| 字段 | 默认值 | 作用与调优建议 |
| --- | --- | --- |
| `mode` | `"slot"` | 传输模式：`"slot"`（默认，SMB NAS 首选，~60ms RTT，零创建/改名/删除）或 `"spool"`（WebDAV/对象存储挂载兜底）。修改需重启 Host，且 Peer 需使用匹配的 `--mode` |
| `ctrl_slots` | `8` | `slot` 模式单方向控制环预分配槽位数（范围 `2..=256`）。修改需重启 Host，Peer 自动从 `session.bin` 继承 |
| `data_slots` | `16` | `slot` 模式单方向数据环预分配槽位数（范围 `2..=256`）。大带宽高并发场景可调至 `24~32`；修改需重启 Host，Peer 自动从 `session.bin` 继承 |
| `corrupt_grace_ms` | `3000` | `slot` 模式读端遇到并发写中撕裂/CRC 校验失败时的宽限重试时长（ms，`> 0`），超时后才判定损坏并触发会话复位 |
| `batch_window_ms` | `5` | DATA 帧合批等待窗口（ms），CTRL 帧不等待此窗口。高延迟 NAS（特别是 `spool` 模式）可适当增至 `15~30` |
| `max_batch_bytes` | `524288` (512 KiB) | 单个 DATA 批次的软字节上限（范围 `9B ~ 64 MiB`）；大流量吞吐可调至 `1~2 MiB` |
| `max_inflight_batches` | `16` | 单方向未消费 DATA 批次上限（`slot` 模式实际窗口取 `min(data_slots, max_inflight_batches)`），超过后写端触发背压 |
| `max_inflight_bytes` | `16777216` (16 MiB) | `spool` 模式单方向未消费 DATA 字节上限，限制突发流量占用的共享盘空间 |
| `poll_interval_ms` | `10` | 流量活跃期轮询间隔（ms） |
| `idle_poll_interval_ms` | `40` | 空闲期退避轮询间隔（ms，`>= poll_interval_ms`），降低空闲态 NAS 轮询开销 |
| `enable_change_notify` | `true` | 仅在 `mode = "spool"` 下的 Windows 启用 `ReadDirectoryChangesW`；`slot` 模式无需目录扫描，自动跳过监听线程 |
| `heartbeat_interval_ms` | `1000` | 双端心跳刷新间隔（ms，`>= 50`） |
| `heartbeat_timeout_ms` | `6000` | 单调心跳超时判定阈值（ms，须 `>= 2 * heartbeat_interval_ms`），需大于 NAS 故障切换抖动 |
| `takeover_quiesce_ms` | `150` | Host 接管发布 `STATUS_RESETTING` 后的静止等待窗口（ms，`<= 30000`），确保旧代际对端退出后再重置槽位/清理目录 |

---

## 企业 NAS / SMB 运维注意事项

- **优先使用默认 `slot` 模式**：在 Windows SMB / 企业双节点 NAS 上，`slot` 模式运行期不执行任何文件创建、改名、删除或目录枚举，不仅将 RTT 从 ~2027ms 压降至 ~60ms，也天然避免了回收站堆积与高频快照元数据膨胀。
- **使用 `spool` 模式时请关闭回收站与短周期快照**：若因底层存储（如 WebDAV / 对象存储挂载）切换至 `mode = "spool"`，高吞吐期间会高频创建并删除 `c_*.bin` / `d_*.bin` 批次文件，请将 `root_dir` 放置在**关闭 SMB 回收站（Recycle Bin）、排除防病毒实时扫描、且未开启高频定时快照/审计归档**的专用临时交换子目录。
- **双节点 SMB 集群一致性与自动恢复**：若双节点集群发生主备切换或短暂网络抖动导致心跳超时，Host 与 Peer 会自动递增 `session_gen`、`slot` 模式原地重置 `ack.bin` 并直接复用已有预分配槽位文件（`spool` 模式自动清理旧 `g<old>` 目录），无需人工介入。
- **单 Host 约束**：同一 `<root_dir>/<namespace>/<zone>` 在任意时刻只应运行一个 Host 进程；请勿在不同主机上对同一 Zone 同时启动多个 `disk_proxy host`。
- **合规与安全边界**：`disk_proxy` 仅用于在合规授权的内部隔离环境间建立受控代理通道；动态代理网关默认绑定本地回环地址（`127.0.0.1`）且不启用鉴权，请勿将其直接暴露至不可信网段，并遵循所在组织的数据传输与安全审计策略。

---

## 开发与验证

```bash
# 运行全部单元测试与端到端集成测试（覆盖 slot 与 spool 双模式）
cargo test

# 严格 Clippy 门禁（本机 + Windows 交叉检查）
cargo clippy --all-targets -- -D warnings
cargo clippy --target x86_64-pc-windows-gnu --all-targets -- -D warnings

# 文档链接检查
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

# 共享盘双模式探测自测
cargo run -- probe --root /tmp/dp_probe --mode both --iterations 5
```
