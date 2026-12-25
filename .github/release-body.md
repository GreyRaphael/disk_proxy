## disk_proxy v1.0.0

`disk_proxy` 首个正式版本发布。这是一个基于 Rust 与 Tokio 构建的 **Windows SMB 共享盘 / 双节点企业 NAS 跨机 TCP 隧道代理套件**，专为网络隔离、仅共享 SMB 网络驱动器或企业 NAS 目录的环境设计。

本版本采用 **预分配固定槽位环形文件（Fixed-Slot Ring）+ `FILE_FLAG_WRITE_THROUGH` 原地写** 架构，在企业双节点 SMB NAS 上实测往返延迟（RTT）约 `60ms`（较传统目录建删方案提速约 **30x**），热路径全程 **零文件创建、零改名、零删除、零目录枚举**，从根源消除企业 NAS 回收站堆积与短周期快照空间膨胀。

> 📌 **运行形态与版本要求**：
> - **一侧 Host 唯一配置，对端 Peer 零配置接入**：Host 端仅需一份 `disk_proxy.toml` 即可同时托管多个隔离 Zone；Peer 端仅需指定共享根目录与区名，自动从 `session.bin` 继承槽位布局并接收 Host 实时下发的配置。
> - **双端同版本部署**：Host 与 Peer 请统一使用 `v1.0.0`（线协议版本 `PROTOCOL_VERSION = 1`）。

---

## 核心特性

### 一、安全零 `unsafe` 传输层
- **纯标准库 SMB 原地直写**：在 [disk_io.rs](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/src/disk_io.rs) 中直接基于 Rust 标准库 `std::os::windows::fs::OpenOptionsExt` 实现 Windows `FILE_FLAG_WRITE_THROUGH`（`0x8000_0000`）与共享访问模式（`share_mode(7)`），**全仓零 `unsafe` 代码、零直接 `windows-sys` 依赖**，写端绕过客户端缓存直达 SMB 服务端，读端按预期槽位新开共享句柄读取。
- **严格单写者与 `ack.bin` 滑动窗口背压**：每个预分配槽位与进度文件在运行期均有唯一写者（`h2p/*` 槽位仅 Host 写、`h2p/ack.bin` 仅 Peer 写；`p2h/*` 相反），规避双端并发写触发的 SMB Oplock/Lease 冲突；在 [disk_transport.rs](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/src/disk_transport.rs) 中基于定长 40 字节 `ack.bin`（含 CRC32）维护 CTRL / DATA 双通道滑动窗口背压，绝不覆盖对端尚未消费的槽位。
- **端到端校验与撕裂读严格保序**：在 [protocol.rs](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/src/protocol.rs) 与 [tunnel_async.rs](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/src/tunnel_async.rs) 中为每个槽位批次封装 36 字节 `BatchHeader`（含 `session_gen`、`batch_seq` 与 IEEE 802.3 CRC32），读端遇并发半写（torn-read）时在 `corrupt_grace_ms` 宽限期内静默重试，并通过 `is_ctrl_torn` 在 CTRL 槽位处于半写重试期间暂缓交付 DATA 批次，保证控制面与数据面严格保序。

### 二、跨机抗时钟偏移会话与自愈
- **跨机时钟偏差完全免疫**：在 [disk_session.rs](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/src/disk_session.rs) 中实现 `HeartbeatTracker`，绝不跨机比对墙钟时间戳，仅依据单调递增的 `hb_seq` 与本机单调时钟（`Instant`）判定对端活性，在跨主机存在系统时钟偏差的隔离网环境下依然稳定可靠。
- **全场景故障自愈与原地槽位复用**：支持滞留 Peer 防护（`host_epoch` / `peer_epoch` 校验与 `STATUS_RESETTING` 静止窗口）、Peer 主动快速重连（`PEER_RECONNECT_REQ`），以及共享目录被清空后在同 `session_gen` 下重建时的自动检测与恢复；Host 接管升级代际时原地复用既有槽位文件，不删不重建。

### 三、全套双向代理、热重载与内置探针
- **多协议无鉴权代理网关 & 正反向静态映射**：支持 `mixed://`（单端口自动识别 HTTP / HTTPS `CONNECT` / SOCKS5 / SOCKS4/4a）、`http://`、`socks5://`、`socks4://` 动态代理网关，以及 `host_to_peer` / `peer_to_host` 静态 TCP 端口映射，并覆盖 TCP 半关闭 `Fin` 保序与对端 RST 回收。
- **多区托管、免重启热重载与 `ConfigSync` 自动下发**：在 [host_runtime.rs](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/src/host_runtime.rs) 与 [peer_runtime.rs](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/src/peer_runtime.rs) 中支持单 Host 托管多区、保存 `disk_proxy.toml` 后约 1 秒免重启热重载；Peer 零配置启动，自动从 `session.bin` 继承 `ctrl_slots` / `data_slots`，并实时生效 Host 通过 `MsgType::ConfigSync` 下发的 `peer_proxies` 与反向映射。
- **固定槽位延迟探测子命令（`disk_proxy probe`）**：在 [main.rs](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/src/main.rs) 中内置 `probe` 子命令，自动在目标共享目录预分配临时槽位实测 `WriteThrough` 写与共享句柄读的 min / avg / p95 / max 延迟分布，给出推荐 `[transport]` 参数并在退出时彻底清理临时目录。

---

## 验证

| 检查 | 结果 |
| --- | --- |
| `cargo fmt --check` | ✅ 通过 |
| `cargo clippy --locked --all-targets -- -D warnings` | ✅ 0 warning |
| `cargo clippy --locked --target x86_64-pc-windows-gnu --all-targets -- -D warnings` | ✅ 0 warning |
| `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps` | ✅ 0 warning |
| `cargo test --locked` | ✅ 106 passed / 0 failed（lib 95 + bin 5 + integration 6） |
| `cargo check --locked --release` | ✅ 通过 |

---

## 快速上手

1. **下载预编译产物**：从本 Release 页面下载对应平台的压缩产物（Windows 64 位 `disk_proxy-windows-amd64.exe` / Linux 64 位 `disk_proxy-linux-amd64`），解压获取可执行文件。
2. **部署前探测共享盘延迟（推荐）**：
   ```powershell
   .\disk_proxy.exe probe --root \\nas-server\share\disk_proxy --iterations 20 --payload-bytes 65536
   ```
3. **在 Host 侧准备配置并启动**：参考 [disk_proxy.toml.example](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/disk_proxy.toml.example) 创建同目录 `disk_proxy.toml`，配置 `root_dir` 与 `[zones.<name>]` 后启动：
   ```powershell
   .\disk_proxy.exe host -c .\disk_proxy.toml --log-level info
   ```
4. **在 Peer 侧零配置接入**：指定相同共享根目录与对应区名即可自动继承槽位布局并接收配置：
   ```powershell
   .\disk_proxy.exe peer work --root \\nas-server\share\disk_proxy --log-level info
   ```

更多架构细节、线协议格式与 `[transport]` 调优参数请参见 [README.md](https://github.com/GreyRaphael/disk_proxy/blob/v1.0.0/README.md)。
