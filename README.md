# AnyTLS-RS

[![Version](https://img.shields.io/github/v/release/zhu/anytls-rs)](https://github.com/zhu/anytls-rs/releases)
[![Rust](https://img.shields.io/badge/rust-1.91+-orange.svg)](https://www.rust-lang.org)
[![Edition](https://img.shields.io/badge/edition-2024-blue.svg)](https://doc.rust-lang.org/edition-guide/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

AnyTLS 协议的异步 Rust 实现，包含客户端和服务端。这个 fork 的 custom 版本重点维护服务端与 dae、AnyTLS 参考实现的互通，支持 TLS 证书热重载与日志控制。

[English Version](README.en.md)

---

> **`custom-v0.5.7.4`** 的二进制版本为 `0.5.7-custom.4`。Linux 新增可选的 systemd 托管模式，支持平滑重启、升级和回滚。现有单实例部署可继续使用。详见[发布说明](docs/RELEASE_NOTES_custom-v0.5.7.4.md)和[版本下载](https://github.com/zhu/anytls-rs/releases/tag/custom-v0.5.7.4)。

## 上游同步

此仓库的 `main` 维护定制版，`upstream/main` 跟踪原版。同步一个上游版本时，从 `main` 创建临时 `sync/upstream-vX.Y.Z` 分支，并合并对应的上游提交。运行 Rust 测试、依赖审计以及 dae 和 anytls-go 互通测试后，将 `main` 快进到已验证的合并提交，以保留双方历史。定制发布使用 `custom-vX.Y.Z.N` 标签。

## ✨ 核心特性

- **多协议代理**：内置 SOCKS5 代理，新增 HTTP CONNECT/明文代理 (`anytls-client -H/--http-listen`)
- **会话复用**：session pool 支持自定义空闲检查/超时/预热（`-I/-T/-M` 与环境变量映射）
- **UDP-over-TCP**：服务端支持 UoT v1 与 v2、connect 与逐包寻址模式、IPv4 / IPv6，覆盖真实客户端回环互通测试
- **TLS 证书热重载** ⭐：
  - 文件监听自动重载（`--watch-cert`）
  - SIGHUP 信号手动触发（Unix/Linux/macOS）
  - 零停机原子更新，不中断现有连接
  - 证书到期监控和告警（`--expiry-warning-days`）
  - 详细证书信息展示（`--show-cert-info`）
- **灵活日志控制** ⭐：
  - 运行时可配置日志级别（`-L/--log-level`）
  - 按日志级别查看连接事件与协议细节
  - Debug/Trace 级别提供详细排查信息
- **TLS 管理**：可加载 PEM 证书，也可自动生成 `anytls.local` 自签证书（脚本自动完成）
- **脚本与自动化**：`scripts/dev-up.sh` 与 `scripts/dev-verify.sh` 提供最短启动与校验
- **文档完备**：快速画像、开发者上手、MVP 方案、FAQ、ADR 全量覆盖
- **观测增强**：结构化日志（`tracing`）、session id/stream id/span 埋点规划

---

## 🚀 快速上手

### 1. 环境要求

- Rust 1.91+ / Cargo（推荐使用 rustup）
- 可选：`openssl`（如需导入现有证书）
- macOS/Linux 需允许脚本执行权限：`chmod +x scripts/*.sh`

### 2. 最短体验脚本

```bash
# 启动服务端 + 客户端（SOCKS5 监听 127.0.0.1:1080）
./scripts/dev-up.sh

# 校验 HTTP 与 SOCKS5 代理是否可用，完成后自动清理
./scripts/dev-verify.sh
```

脚本默认使用 `examples/singbox/certs/anytls.local.{crt,key}`。如果端口冲突，可通过 `SERVER_ADDR`、`CLIENT_ADDR`、`HTTP_ADDR` 环境变量覆盖。

### 3. 手动运行（两个终端）

```bash
# 终端 A：anytls-server（生产配置示例）
cargo run --release --bin anytls-server -- \
  -l 0.0.0.0:8443 \
  -p your_password \
  --cert ./examples/singbox/certs/anytls.local.crt \
  --key  ./examples/singbox/certs/anytls.local.key \
  --watch-cert \
  --expiry-warning-days 7 \
  -L info \
  -I 30 -T 120 -M 1

# 终端 B：anytls-client（SOCKS5 + HTTP 代理）
cargo run --release --bin anytls-client -- \
  -l 127.0.0.1:1080 \
  -s 127.0.0.1:8443 \
  -p your_password \
  -L info \
  -I 30 -T 120 -M 1 \
  -H 127.0.0.1:8080

# 第三终端：验证代理功能
curl --socks5-hostname 127.0.0.1:1080 http://httpbin.org/get
curl -x http://127.0.0.1:8080 http://httpbin.org/get

# 热重载证书（更新证书文件后）
killall -HUP anytls-server  # 或发送 SIGHUP 信号
```

---

## 🧩 sing-box 集成

- 示例配置：`examples/singbox/outbound-anytls.jsonc`
- 快速指引：`examples/singbox/README.md`
- 验证配置：`sing-box check -c examples/singbox/outbound-anytls.jsonc`
- 关键字段映射：

| sing-box 字段 | anytls-rs CLI/脚本 | 说明 |
| --- | --- | --- |
| `password` | `anytls-{server,client} -p` | 必须一致 |
| `idle_session_check_interval` | `-I / IDLE_SESSION_CHECK_INTERVAL` | 秒 |
| `idle_session_timeout` | `-T / IDLE_SESSION_TIMEOUT` | 秒 |
| `min_idle_session` | `-M / MIN_IDLE_SESSION` | 预热会话数 |
| `tls.certificate_path` | `--cert` / `CERT_PATH` | 支持自签证书 |

---

## 🗺️ 项目结构

```
anytls-rs/
├── docs/                       # 文档（画像/上手/FAQ/ADR 等）
├── examples/singbox/           # sing-box outbound 示例
├── scripts/                    # 本地启动与验证脚本
├── src/
│   ├── bin/                    # CLI 入口（anytls-server/client）
│   ├── client/                 # 客户端核心（SOCKS5/HTTP/Session Pool/UDP-over-TCP）
│   ├── server/                 # 服务端核心（TCP/UDP 处理器）
│   ├── protocol/               # 帧协议定义与编解码
│   ├── session/                # 会话与流复用实现
│   └── util/                   # TLS、认证、错误等基础设施
├── tests/                      # 集成测试（含 UDP 回环）
└── benches/                    # 性能基准
```

详细画像请查看 `docs/00-project-radar.md`。

---

## ⚙️ CLI 快速参考

### anytls-server

| 选项 | 说明 |
| --- | --- |
| `-l, --listen <ADDR>` | 监听地址（默认 `0.0.0.0:8443`） |
| `-p, --password <PASSWORD>` / `--password-file <FILE>` | 选择一种方式提供非空共享密码 |
| `--drain-timeout <SECS>` | 停止接入后等待现有流的期限，默认 30 秒，0 表示立即退出 |
| `--udp-init-timeout <SECS>` | 等待 UoT v2 请求头首字节的秒数，默认 0 表示不限制 |
| `--metrics-socket <PATH>` | Unix 本地只读查询，手动启动时默认关闭。详见[查询命令与权限](docs/LOGGING_GUIDE.md#本地指标) |
| `--observe-uot-pressure` | 启用流额度压力下的 UoT 复用采样，默认关闭，详见[观测字段](docs/SERVER_COMPATIBILITY.md#uot-压力观测) |
| `--max-streams-per-session <COUNT>` / `--max-streams <COUNT>` | 每个 TLS 会话及整个服务的并发代理流上限，默认分别为 16 和 256 |
| `--cert <FILE>` / `--key <FILE>` | PEM 证书与私钥（可选，未指定则自动生成） |
| `--watch-cert` | 启用证书文件监听，自动热重载 |
| `--show-cert-info` | 启动时显示证书详细信息 |
| `--expiry-warning-days <DAYS>` | 证书到期告警阈值（默认 30 天） |
| `-L, --log-level <LEVEL>` | 日志级别：error/warn/info/debug/trace（默认 info） |
| `-I, --idle-session-check-interval <SECS>` | 推荐给客户端的检查间隔 |
| `-T, --idle-session-timeout <SECS>` | 推荐空闲超时 |
| `-M, --min-idle-session <COUNT>` | 推荐保持的空闲会话数 |
| `-V, --version` | 显示版本信息 |
| `-h, --help` | 显示帮助信息 |

部分客户端会在首个 UDP 数据报到达时才发送请求头。等待期间会占用一个流名额。若希望限制等待时间，可以设置 `--udp-init-timeout`，超时后客户端需要重新建流。收到首字节后，服务端会给剩余请求头 15 秒，分片不会延长期限。该选项不限制已初始化的关联或 UoT v1。

**信号处理**（Unix/Linux/macOS）：

- `SIGTERM` / `SIGINT` 停止接入，立即关闭空闲会话。活跃会话排空后关闭，最迟等待到停机期限。
- `SIGHUP`: 手动触发证书重载（`kill -HUP <pid>` 或 `killall -HUP anytls-server`）

Linux 发布包提供 [anytls-server-systemd 便携安装与平滑重启](docs/SYSTEMD.md)。托管模式下，新实例接管新 TCP 连接，旧实例默认最多排空 1 小时。单实例部署仍可使用 `examples/systemd/` 和 `scripts/update-server.py`，参见[部署、证书重载和升级](docs/TLS_CERT_RELOAD_GUIDE.md)与[日志指南](docs/LOGGING_GUIDE.md)。

### anytls-client

| 选项 | 说明 |
| --- | --- |
| `-l, --listen <ADDR>` | SOCKS5 监听地址（默认 `127.0.0.1:1080`） |
| `-s, --server <ADDR>` | 服务端地址（默认 `127.0.0.1:8443`） |
| `-p, --password <PASSWORD>` | 共享密码（必填） |
| `-H, --http-listen <ADDR>` | HTTP 代理监听地址（可选） |
| `-L, --log-level <LEVEL>` | 日志级别：error/warn/info/debug/trace（默认 info） |
| `-I, --idle-session-check-interval <SECS>` | 会话检查间隔（默认 30） |
| `-T, --idle-session-timeout <SECS>` | 会话空闲超时（默认 60） |
| `-M, --min-idle-session <COUNT>` | 预热空闲会话数（默认 1） |
| `-V, --version` | 显示版本信息 |
| `-h, --help` | 显示帮助信息 |

**日志级别说明**：
- `error`: 仅错误
- `warn`: 错误 + 警告
- `info`: 连接级别事件（生产推荐）
- `debug`: 详细操作日志（排查问题）
- `trace`: 最详细的协议级日志

环境变量版本可在 `docs/01-dev-quickstart.md` 与 `scripts/dev-up.sh` 中查阅。

---

## ✅ 测试与基准

- 单测：帧编解码、padding、错误映射等
- 集成测试：`tests/basic_proxy.rs`（内建 echo server 验证 SOCKS5 通路）、`tests/udp_roundtrip.rs`（UDP-over-TCP 回环）
- 基准：`cargo bench`，包含会话并发、吞吐、UDP-over-TCP 延迟
- 自动化：`./scripts/dev-verify.sh` 会执行最短验证流程，便于回归

观测与测试最小集请参考 `docs/03-test-and-observability.md`。

---

## 📚 推荐阅读

- `docs/00-project-radar.md` —— 项目快速画像与风险盘点
- `docs/01-dev-quickstart.md` —— 开发者快速上手（命令集合 + 踩坑）
- `docs/02-feature-mvp-plan.md` —— sing-box MVP 增量方案
- `docs/adr/0001-singbox-anytls-e2e.md` —— 端到端架构决策记录
- `docs/FAQ.md` —— 常见问题与参数对照
- `docs/TROUBLESHOOTING.md` —— 故障排除手册

---

## 🛠️ 开发与贡献

```bash
# 检查
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings

# 运行测试
cargo test

# 运行基准
cargo bench
```

欢迎通过 Issues / PR 提交建议，提交前请确保通过格式化、Clippy、测试，并更新相关文档。

---

## 🔐 安全与隐私

- TLS：基于 `rustls`，默认启用 TLS1.2/1.3，可自签或使用外部证书
- 认证：SHA256 + padding 策略，支持自定义 padding 文件
- 会话：支持最小空闲连接保留，降低重建成本
- 观测：`RUST_LOG=info,anytls=debug` 可获得丰富 tracing 日志，可根据文档扩展 span

---

## 📦 许可

本项目使用 MIT License，详情见 [LICENSE](LICENSE)。

---

## 🙏 致谢

- [anytls-go](https://github.com/anytls/anytls-go) —— 协议参考实现
- [sing-box](https://github.com/SagerNet/sing-box) —— outbound 配置与互通参考
- 所有贡献者与社区伙伴

---

**如果这个项目对你有帮助，欢迎 Star ⭐ 支持！**
