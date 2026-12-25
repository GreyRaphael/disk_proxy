# disk_proxy

基于 Rust 与 Tokio 构建的 **TCP-over-Disk / Windows SMB 共享盘点对点代理套件**，专为网络隔离、仅共享企业 NAS / SMB 网络驱动器（如双节点 SMB 集群）的跨机环境设计。

**核心形态：一侧 Host 进程 + 唯一 `disk_proxy.toml` 配置文件，对端 Peer 进程零配置接入（`disk_proxy peer --root <DIR>`）；全链路采用单方向 16 槽位统一环（Fixed-Slot Unified Ring）与纯定长二进制 CRC32 元数据，空闲态 SMB IOPS 减半，在企业双节点 SMB NAS 上实测往返延迟（RTT）约 `~60ms`，运行期零文件创建/改名/删除、零 `read_dir` 扫描、无回收站与快照膨胀，全仓零 `unsafe`（纯 Rust 标准库构建 Windows 原生可执行文件）。**

---

## v2.0.0 单环固定槽位架构

在 **Windows 10 SMB 客户端 + 企业双节点 NAS 集群** 环境中，任何运行期目录元数据变更（新建文件、改名、删除或遍历目录）都会触发双节点跨机目录锁同步，并导致开启了回收站或短周期快照的 NAS 空间膨胀。`disk_proxy` 采用极简 **16 槽位统一环（Single 16-Slot Ring）+ 纯定长二进制元数据** 架构彻底消除热路径目录操作并最小化 SMB RPC 次数：

1. **单方向 16 槽位统一环，空闲 SMB IOPS 减半**：初始化时由 Host 在扁平 `<root_dir>/` 下一次性预分配 `h2p/slot_00..15.bin` + `h2p/ack.bin`、`p2h/slot_00..15.bin` + `p2h/ack.bin` 及固定二进制元数据/心跳文件（`session.bin` / `hb_host.bin` / `hb_peer.bin`）。每轮仅探测 1 个期望槽位（不再拆分双环），运行期全程 **零文件创建、零 `rename`、零 `unlink`、零 `read_dir`**。
2. **CTRL 优先零延迟 + 零丢包严格有序**：
   - 控制帧（`Connect` / `Connected` / `Close` / `ConfigSync`）触发立即刷盘（不等待合批窗口），并在任意含 `DATA` 批次封包前强制拉空控制队列并前置写入同一或更早批次——严格保证 `Connect`/`Connected` 永先于匹配 `DATA`，同时 `DATA` -> `Fin` 保持严格 FIFO；
   - 写端严格执行 `next_seq - cached_acked <= slots` 背压，仅在本地窗口耗尽时读取 `ack.bin`，窗口满时在内存完整保留待发批次（绝不覆盖未读槽位、绝不丢帧）；
   - 读端每批先全量处理 `CTRL` 再路由 `DATA`/`Fin`，下游积压满载时暂停推进槽位读取将背压自然传导至对端 TCP，并在半环阈值与每轮末尾刷写 `ack.bin`。
3. **纯标准库 WriteThrough + 共享读 + 精简心跳（零 `unsafe`）**：
   - Windows 构建仅依赖 Rust 标准库 `std::os::windows::fs::OpenOptionsExt`（`share_mode(7)` + `FILE_FLAG_WRITE_THROUGH`），**全项目零 `unsafe` 代码、零 Win32 FFI 外部依赖**；
   - 写端不截断原地覆写后立即关闭句柄直达 SMB 服务端；读端新开共享句柄 16 KiB 预读覆盖绝大多数小包；运行期每个文件严格单一写者，彻底避免 SMB Oplock/Lease 冲突；
   - 精简 SMB 心跳开销：Host 心跳仅 1 次写操作（`hb_host.bin`），Peer 心跳校验 `session.bin` 后 1 次写 `hb_peer.bin`（无冗余自读），数据面常规会话校验节流至 1 秒。
4. **跨代际原地复用 + 跨机时钟偏移免疫（Clock-Skew-Immune）**：
   - Host 接管升级代际（`gen -> gen + 1`）时直接原地复用已有预分配槽位与元数据文件，不删不重建，彻底消除企业 NAS 回收站与快照空间膨胀；
   - 绝不跨机比对墙钟时间戳，而是基于 `hb_seq` 单调递增 + 本机 `Instant`（`HeartbeatTracker`）确认活性；即使共享目录被清空重建后代际回到 `gen = 1`，Peer 也能凭全新 `host_epoch` 自动重连恢复。

---

## 核心特性

- **零配置 Peer + `ConfigSync` 实时下发**：仅 Host 维护 1 份扁平 `disk_proxy.toml`；Peer 启动只需 `--root <DIR>`，反向映射与 `peer_proxies` 由 Host 经 `MsgType::ConfigSync` 控制帧自动下发并在保存配置约 1 秒后免重启热生效。
- **端到端纯二进制 CRC32 校验**：批次（36B 定长头）、`ack.bin`（32B）、`session.bin`（40B）、`hb_host.bin`（36B）与 `hb_peer.bin`（40B）均采用定长小端二进制魔数 + IEEE 802.3 CRC32 校验，并发写中读到撕裂数据在内部 3 秒宽限期内自动静默重试。
- **多协议无鉴权代理网关 & 正/反向静态端口映射**：统一支持 `mixed://`（单端口自动识别 HTTP/HTTPS `CONNECT`、明文 HTTP、SOCKS4/4a、SOCKS5）、`http://`、`socks5://`、`socks4://` 及 `host_to_peer` / `peer_to_host` 静态 TCP 端口映射。
- **固定槽位性能探测工具（`disk_proxy probe`）**：在目标 NAS/SMB 共享目录下预分配临时槽位与 32B ACK 文件，实测 `WriteThrough` 写与共享句柄读的 min / avg / p95 / max 延迟并输出推荐 `[transport]` 参数，退出时自动清理临时目录。

---

## 扁平目录布局与线协议概览

### 共享目录结构

```text
<root_dir>/
├── session.bin           # 40B 定长二进制（Host 独占写）：DSKSES02, version=2, status, session_gen, host_epoch, slots, crc32
├── hb_host.bin           # 36B 定长二进制（Host 独占写）：DSKHBH02, session_gen, host_epoch, hb_seq, crc32
├── hb_peer.bin           # 40B 定长二进制（Peer 独占写）：DSKHBP02, session_gen, peer_epoch, hb_seq, status, crc32
├── h2p/                  # Host 写槽位 -> Peer 读槽位并写 ack.bin（跨代际原地复用）
│   ├── slot_00.bin ... slot_15.bin
│   └── ack.bin           # 32B 定长二进制 ACK（Peer 运行期独占写）
└── p2h/                  # Peer 写槽位 -> Host 读槽位并写 ack.bin（跨代际原地复用）
    ├── slot_00.bin ... slot_15.bin
    └── ack.bin           # 32B 定长二进制 ACK（Host 运行期独占写）
```

### 线协议二进制格式（小端序，`PROTOCOL_VERSION = 2`）

#### 1. 槽位批次格式（`h2p/slot_*.bin` / `p2h/slot_*.bin`）

```text
+-------------------------------------------------------------------+
| Batch Header (36 bytes)                                           |
| [0..8]   magic       : "DSKPROXY" (8B)                            |
| [8..12]  version     : u32 LE (= 2)                               |
| [12..20] session_gen : u64 LE (非零代际号)                         |
| [20..28] batch_seq   : u64 LE (1-based 单调批次序号)               |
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

#### 2. 定长二进制元数据与 `ack.bin`

```text
session.bin (40 bytes):
  [0..8]   magic       : "DSKSES02" (8B)
  [8..12]  version     : u32 LE (= 2)
  [12..16] status      : u32 LE (1=READY, 2=RESETTING)
  [16..24] session_gen : u64 LE
  [24..32] host_epoch  : u64 LE
  [32..36] slots       : u32 LE (默认 16)
  [36..40] crc32       : u32 LE (over [0..36])

hb_host.bin (36 bytes):
  [0..8]   magic       : "DSKHBH02" (8B)
  [8..16]  session_gen : u64 LE
  [16..24] host_epoch  : u64 LE
  [24..32] hb_seq      : u64 LE
  [32..36] crc32       : u32 LE (over [0..32])

hb_peer.bin (40 bytes):
  [0..8]   magic       : "DSKHBP02" (8B)
  [8..16]  session_gen : u64 LE
  [16..24] peer_epoch  : u64 LE
  [24..32] hb_seq      : u64 LE
  [32..36] status      : u32 LE (1=ONLINE, 2=STOPPING, 3=RECONNECT_REQ)
  [36..40] crc32       : u32 LE (over [0..36])

ack.bin (32 bytes):
  [0..8]   magic       : "DSKACK02" (8B)
  [8..12]  version     : u32 LE (= 2)
  [12..20] session_gen : u64 LE
  [20..28] acked_seq   : u64 LE (已消费的最大连续批次序号)
  [28..32] crc32       : u32 LE (over [0..28])
```

---

## 快速开始

### 1. 编译构建

需要 Rust `1.100+`（Edition `2024`），Windows 目标无需任何 Win32 FFI 外部 crate：

```bash
# 本机发布构建
cargo build --release

# 在 Linux 上交叉编译 Windows 64 位可执行文件（需安装 x86_64-pc-windows-gnu 目标与 mingw-w64）
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```

> Host 与 Peer 两侧请保持同版本构建（协议版本 `PROTOCOL_VERSION = 2`）。

### 2. 部署前探测共享盘延迟（推荐）

先在目标 SMB 共享目录上运行 `probe`，实测固定槽位 `WriteThrough` 写与共享句柄读延迟分布并输出推荐 `[transport]` 参数：

```powershell
.\disk_proxy.exe probe --root \\bgnas.csc.com.cn\share\disk_proxy --iterations 20 --payload-bytes 65536
```

`probe` 会在 `--root` 下创建独立临时子目录，预分配 `probe_slot.bin` 与 32B `probe_ack.bin` 后执行零元数据变更读写测速，结束后自动删除临时目录。

### 3. 准备配置文件（仅 Host 侧需要）

复制仓库内的 [disk_proxy.toml.example](disk_proxy.toml.example) 为 `disk_proxy.toml`（默认位于可执行文件同目录），按需修改 `root_dir` 与端口：

```toml
# 共享磁盘/SMB 根目录（Host 与 Peer 均需可见；TOML 单引号字面量无需双写反斜杠）
root_dir = '\\bgnas.csc.com.cn\share\disk_proxy'

# Host 侧动态代理网关（支持 mixed://, http://, socks5://, socks4://，均无鉴权）
host_proxies = ["mixed://127.0.0.1:10801"]

# 下发给 Peer 侧自动开启的动态代理网关（经 ConfigSync 零配置生效）
peer_proxies = ["mixed://127.0.0.1:10891"]

# 传输与心跳调优（仅 4 个旋钮，均可选，以下为默认值）
[transport]
batch_window_ms = 5
max_batch_bytes = 524288
poll_interval_ms = 10
heartbeat_timeout_ms = 6000

# 静态 TCP 端口映射（默认 direction = "host_to_peer"，反向设为 "peer_to_host"）
[[mappings]]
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

**Peer 端（零配置文件，自动应用 Host 下发的 `ConfigSync`）：**

```powershell
# 极简启动
.\disk_proxy.exe peer --root \\bgnas.csc.com.cn\share\disk_proxy

# 按需覆盖轮询/合批/心跳超时参数
.\disk_proxy.exe peer --root \\bgnas.csc.com.cn\share\disk_proxy ^
  --poll-ms 10 ^
  --batch-window-ms 5 ^
  --heartbeat-timeout-ms 6000 ^
  --log-level info
```

日志文件自动写入可执行文件同目录下的 `log/` 子目录（`disk_proxy_host.log` 与 `disk_proxy_peer.log`），按天轮转并保留最近 3 天。

---

## CLI 与配置参数参考

### 命令行子命令

| 子命令 | 参数 | 说明 |
| --- | --- | --- |
| `host` | `[-c <config>] [--log-level <level>]` | 启动 Host 进程并每 1 秒检测配置热重载（修改 `root_dir` 或 `[transport]` 需重启） |
| `peer` | `--root <DIR> [--poll-ms <N>] [--batch-window-ms <N>] [--heartbeat-timeout-ms <N>] [--log-level <level>]` | 启动零配置 Peer 进程（自动接入并应用 Host 经 `ConfigSync` 下发的 `peer_proxies` 与反向映射） |
| `probe` | `--root <DIR> [--iterations <N>] [--payload-bytes <N>]` | 探测目标共享目录的固定槽位 `WriteThrough` 写与共享句柄读延迟，输出推荐 `[transport]` 参数 |

### `[transport]` 调优参数（4 旋钮）

| 字段 | 默认值 | 作用与调优建议 |
| --- | --- | --- |
| `batch_window_ms` | `5` | 出站 DATA 帧合批等待窗口（ms），CTRL 帧不等待此窗口。高延迟 NAS 可适当增至 `10~25` |
| `max_batch_bytes` | `524288` (512 KiB) | 单个批次的软字节上限（范围 `9B ~ 64 MiB`）；大流量吞吐可调至 `1~2 MiB` |
| `poll_interval_ms` | `10` | 流量活跃期槽位轮询间隔（ms）；空闲期自动按 4 倍退避（范围 `40~200ms`），降低空闲态 NAS 轮询开销 |
| `heartbeat_timeout_ms` | `6000` | 单调心跳超时判定阈值（ms，须 `>= 600`）；心跳发布周期自动推导为超时的 1/4（范围 `200~1000ms`），跨机房抖动较大时可调至 `10000~15000` |

> 说明：单方向统一环固定预分配 `16` 个槽位；写中撕裂读宽限期（`3s`）与接管静止窗口（`150ms`）由内核内置管理，无需手动调参。如需在同一 NAS 上运行多套独立代理，只需分别指向不同的 `root_dir` 子目录即可。

---

## 企业 NAS / SMB 运维注意事项

- **零回收站与快照膨胀**：运行期全程仅原地覆写预分配槽位与固定元数据/心跳/ACK 文件，不创建、改名或删除文件，天然避免企业 NAS 回收站堆积与短周期快照空间膨胀；建议将 `root_dir` 排除出终端防病毒实时扫描以降低单次 I/O 抖动。
- **双节点 SMB 集群一致性与自动恢复**：若双节点集群发生主备切换、短暂网络抖动导致心跳超时，或共享目录被清空重建，Host 与 Peer 会自动递增 `session_gen`（或通过全新 `host_epoch` 识别重建会话）、原地重置 `ack.bin` 并直接复用已有预分配槽位文件，无需人工介入。
- **单 Host 约束**：同一 `<root_dir>` 在任意时刻只应运行一个 Host 进程与一个 Peer 进程；请勿在不同主机上对同一目录同时启动多个 `disk_proxy host`。
- **合规与安全边界**：`disk_proxy` 仅用于在合规授权的内部隔离环境间建立受控代理通道；动态代理网关默认绑定本地回环地址（`127.0.0.1`）且不启用鉴权，请勿将其直接暴露至不可信网段，并遵循所在组织的数据传输与安全审计策略。

---

## 开发与验证

```bash
# 运行全部单元测试与端到端集成测试
cargo test --locked

# 严格 Clippy 门禁（本机 + Windows 交叉检查）
cargo clippy --locked --all-targets -- -D warnings
cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets -- -D warnings

# 文档链接检查与发布构建检查
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo check --locked --release

# 固定槽位共享盘探测自测
cargo run -- probe --root /tmp/dp_probe --iterations 5
```
