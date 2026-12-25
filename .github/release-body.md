## disk_proxy v2.0.0

`disk_proxy v2.0.0` 是一次面向真实企业 SMB / 双节点 NAS 延迟特性的 **全面架构精简与传输重构版本**。在保持全仓 **零 `unsafe`** 与纯 Rust 标准库实现的前提下，将每方向双环合并为统一 **16 槽位单环**、全面切换为 **纯定长二进制 CRC32 元数据**、移除多区与命名空间冗余，并将配置收敛至 **4 个核心 SMB 参数**——在空闲 SMB 读 IOPS 减半、累计净精简 **1,974 行代码** 的同时，严格保证 **零丢数据** 与 `ConfigSync` 热重载体验。

> ⚠️ **破坏性变更与升级说明（v1.0.0 → v2.0.0）**
> - **磁盘布局与线协议不兼容（`PROTOCOL_VERSION`: `1 → 2`）**：`v2.0.0` 将槽位与元数据扁平化至 `<root_dir>/` 并启用新版定长二进制格式（`DSKSES02` / `DSKHBH02` / `DSKHBP02` / `DSKACK02`）。升级时请**停止两端旧进程、清空共享根目录内的旧 `v1` 文件**，Host 与 Peer 同步替换至 `v2.0.0`。
> - **配置与 CLI 简化**：`disk_proxy.toml` 移除 `namespace` 与 `[zones.*]`，改为扁平顶层 `root_dir` / `host_proxies` / `peer_proxies` / `mappings`，`[transport]` 收敛至 4 个核心参数；Peer 启动命令简化为 `disk_proxy.exe peer --root <DIR>`（去掉 `<zone>` 与 `--namespace`）。

---

## 核心变更

### 一、每方向单通道 16 槽与零丢数据引擎
- **单环统一与空闲 SMB IOPS 减半**：在 [disk_io.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/disk_io.rs) 与 [disk_transport.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/disk_transport.rs) 中将原有的 `c_slot` / `d_slot` 双环合并为每方向单一 16 槽位环形文件（`<root_dir>/h2p/slot_00..15.bin` + 32 字节 `h2p/ack.bin`，`p2h/` 对称），热路径依旧保持 **零文件创建、零改名、零删除、零目录枚举**，空闲轮询每次仅探测 1 个目标槽位，空闲 SMB 读 IOPS 直接减半。
- **数学级零丢数据与保序保证**：在 [protocol.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/protocol.rs)（`PROTOCOL_VERSION = 2`）与 [tunnel_async.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/tunnel_async.rs) 中大幅简化异步引擎：
  - **写端**：`CTRL` 帧零延迟直刷不等待 `batch_window`；在封包前总是排空 `rx_ctrl` 并将全部 `CTRL` 置于 `DATA` 之前，确保 `CONNECT` / `CONNECTED` 严格先于对应 `DATA`、`DATA → FIN` 严格 FIFO；当滑动窗口满（`WindowFull`）时绝不覆盖未读槽位，并完整滞留 `sealed_batch` 于内存直至对端推进 `ack.bin`。
  - **读端**：单次阻塞步连续消费最多 4 个有序批次，每批先分类处理全部 `CTRL` 再路由 `DATA`/`FIN`；当 `backlog` 触达 `DISPATCH_BACKLOG_CAP` 时暂停读取新槽位，通过停止推进 `ack.bin` 将背压平滑反传至远端 TCP 连接，全程不丢任何有效帧；内置 3 秒撕裂读（torn-read）静默重试宽限，并在半环与步尾及时刷新 `ack.bin`。

### 二、移除多区与 `namespace`，完整保留 `ConfigSync` 与热重载
- **聚焦 A ↔ B 点对点共享盘架构**：在 [host_runtime.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/host_runtime.rs)、[peer_runtime.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/peer_runtime.rs) 与 [main.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/main.rs) 中彻底移除多区托管与状态面板冗余，采用扁平目录结构与单对 Host/Peer 监管循环。
- **零配置 Peer、热重载与自愈全保留**：完整保留 Host 端 `disk_proxy.toml` 约 1 秒免重启热重载与 `MsgType::ConfigSync` 实时下发（`peer_proxies` 与 `peer_to_host` 反向映射自动在 Peer 生效）；完整保留基于单调 `hb_seq` 的跨机抗时钟偏移 `HeartbeatTracker`、快速重连（`PEER_RECONNECT_REQ`）以及共享目录清空后同 `session_gen` 重建时的 `host_epoch` 自动检测恢复。

### 三、面向 SMB 实测的纯二进制元数据与配置收敛
- **纯定长二进制 CRC32 元数据**：在 [disk_session.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/disk_session.rs) 与 [disk_transport.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/disk_transport.rs) 中彻底去除 `DSKMETA1` + JSON 封装，全部改为栈上零分配的定长二进制 CRC32 记录：
  - `session.bin`：40B，Magic `DSKSES02`
  - `hb_host.bin`：36B，Magic `DSKHBH02`
  - `hb_peer.bin`：40B，Magic `DSKHBP02`
  - `ack.bin`：32B，Magic `DSKACK02`
- **更低 SMB 心跳与校验开销**：Host 心跳 `touch_host_heartbeat` 精简为 **1 次 SMB 写**；Peer 心跳 `touch_peer_heartbeat` 去掉冗余自读，仅做 `session.bin` 有效性校验 + 1 次 `hb_peer.bin` 写（1 读 1 写）；读写循环的常规 `session.bin` 巡检节流至 `1000ms`。
- **4 旋钮极简 `[transport]` 配置**：在 [config.rs](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/src/config.rs) 中将原先 11 个参数收敛为 4 个核心 SMB 调优参数：`batch_window_ms`（默认 `5`）、`max_batch_bytes`（默认 `524288`）、`poll_interval_ms`（默认 `10`）、`heartbeat_timeout_ms`（默认 `6000`），空闲轮询间隔与心跳周期自动推导。
- **代码精简与双平台稳定性**：本次重构累计净精简 **1,974 行代码**、保持全仓零 `unsafe`；同步包含 Windows 本地回环 `WSAECONNREFUSED`（~2.1s SYN 重传）测试超时修复，Linux 与 Windows 双平台 CI 全绿。

---

## 验证矩阵

| 检查 | 结果 |
| --- | --- |
| `cargo fmt --check` | ✅ 通过 |
| `cargo clippy --locked --all-targets -- -D warnings` | ✅ 0 warning |
| `cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets -- -D warnings` | ✅ 0 warning |
| `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps` | ✅ 0 warning |
| `cargo test --locked` | ✅ 103 passed / 0 failed（lib 92 + bin 5 + integration 6） |
| `cargo check --locked --release` | ✅ 通过 |

---

## 快速上手

1. **下载预编译产物**：从本 Release 页面下载对应平台的预编译产物（Windows 64 位 `disk_proxy-windows-amd64.exe` / Linux 64 位 `disk_proxy-linux-amd64`）。
2. **部署前探测共享盘延迟（推荐）**：
   ```powershell
   .\disk_proxy.exe probe --root \\nas-server\share\disk_proxy --iterations 20 --payload-bytes 65536
   ```
3. **在 Host 侧准备配置并启动**：参考 [disk_proxy.toml.example](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/disk_proxy.toml.example) 创建同目录 `disk_proxy.toml`，配置 `root_dir`、`host_proxies` / `peer_proxies` 与 `[[mappings]]` 后启动：
   ```powershell
   .\disk_proxy.exe host -c .\disk_proxy.toml --log-level info
   ```
4. **在 Peer 侧零配置接入**：仅需指定相同共享根目录即可自动接收 Host 经 `ConfigSync` 下发的反向代理与端口映射：
   ```powershell
   .\disk_proxy.exe peer --root \\nas-server\share\disk_proxy --log-level info
   ```

更多架构细节、线协议格式与 `[transport]` 调优说明请参见 [README.md](https://github.com/GreyRaphael/disk_proxy/blob/v2.0.0/README.md)。

**完整变更**：[v1.0.0...v2.0.0](https://github.com/GreyRaphael/disk_proxy/compare/v1.0.0...v2.0.0)
