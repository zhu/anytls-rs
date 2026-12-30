# Custom 服务端兼容性与验证

## 版本与范围

本次发布的 GitHub 标签为 `custom-v0.5.7.4`，Cargo 和二进制版本为 `0.5.7-custom.4`。
版本变化和升级注意事项见[发布说明](RELEASE_NOTES_custom-v0.5.7.4.md)。

本次验证针对 **Rust 服务端 + dae / AnyTLS Go 客户端传输层**。发布包仍包含 Rust 客户端，
但 Rust 客户端与 Go 服务端的完整互通、HTTP 代理行为不属于本次验证范围。

| 客户端 | 验证方式 | 覆盖与边界 |
| --- | --- | --- |
| dae v2.1.2 / 已检查的 main | 导入 dae 实际依赖的 AnyTLS transport，在回环网络连接 Rust 服务端 | TCP 完整性、EOF、FIN、TLS 会话复用、空闲心跳、拒绝连接、DNS 端口隔离、UDP v2 connect 模式；不包含 eBPF 数据路径 |
| anytls-go | 使用参考项目的 session.Client 与 sing 的 UoT 编解码器 | 分片 SOCKS 地址、TCP、会话复用、UoT v1 / v2、connect / 非 connect 模式、IPv4 / IPv6、零长度与大 UDP 包 |
| Shadowrocket（iOS） | 对照公开协议和 UoT 格式补齐服务端行为 | 没有 iOS 实机验证；不能据此承诺特定 App 版本、网络切换或后台恢复表现 |

### 固定的客户端源码

- dae stable：[v2.1.2 go.mod](https://github.com/daeuniverse/dae/blob/460cec77f4365abfd9ea6fae04b66466dd4861cb/go.mod)。
- dae main：[e35410568009a7e1b49090aaba265c9992fc6b46 go.mod](https://github.com/daeuniverse/dae/blob/e35410568009a7e1b49090aaba265c9992fc6b46/go.mod)。
- 两者实际选择的 outbound：[cc86ced2e683b91387f2cde7cfcadcb5ac2adbc3](https://github.com/olicesx/outbound/tree/cc86ced2e683b91387f2cde7cfcadcb5ac2adbc3/protocol/anytls)。
- AnyTLS 参考：[fd6167acd6d73b9fa3e607659951847fbc9e6c50](https://github.com/anytls/anytls-go/tree/fd6167acd6d73b9fa3e607659951847fbc9e6c50)，UoT codec 为 `github.com/sagernet/sing v0.5.1`。
- UoT 公开格式：[sing-box 文档](https://sing-box.sagernet.org/configuration/shared/udp-over-tcp/)。

### Shadowrocket 公开资料对照（2026-11-19）

检索到的详细一手资料主要是开发者的版本公告，没有找到完整的 AnyTLS 源码或逐字段实现文档。
来源身份通过 [App Store 的 Developer Website](https://apps.apple.com/us/app/shadowrocket/id932747118)
→ [开发者网站](https://shadowlaunch.com/) → [官方讨论群](https://t.me/ShadowrocketApp)
→ [公告频道](https://t.me/ShadowrocketNews) 核对。

| 官方公开的行为或变更 | 服务端对照与验证 | 仍未公开的细节 |
| --- | --- | --- |
| [2.2.65 正式版：修复 padding 更新](https://t.me/ShadowrocketNews/960) | Settings 中的 MD5 不一致时返回原始 scheme；新增 wire 回归使用自定义 scheme 检查完整响应及 MD5 相同时不重复下发 | Shadowrocket 的 scheme 缓存作用域、包计数及全部自定义方案行为 |
| [2.2.66 beta 2620：修复 session 读取长度](https://t.me/ShadowrocketNews/965) | 大应用写拆成不超过 65,535 字节的 PSH；最大 IPv6 UDP 回包跨帧验证通过 | 旧限制数值和客户端内部缓冲策略 |
| [2.2.73 beta 2904：修复 FIN 应答处理](https://t.me/ShadowrocketNews/1198) | 按 AnyTLS 规范处理 FIN，清理流且不回声；回归覆盖 EOF、队列尾部数据和取消 | 公告未说明旧错误的具体形式，不能据此推导另一套 FIN 语义 |
| [2.2.80 正式版：修复会话池和空闲管理](https://t.me/ShadowrocketNews/1342) | 正常结束单个流后保留 Session，支持心跳；真实客户端验证连续复用和空闲后复用 | Shadowrocket 的扫描间隔、空闲秒数、保留会话数及是否采用服务端提示 |
| [2.2.81 beta 3210：调整初始握手，移除待发数据合并](https://t.me/ShadowrocketNews/1449) | SOCKS 地址按字节流解析，允许地址跨 PSH 分片及业务数据另行发送；参考客户端 fixture 逐字节拆分地址 | 公告没有给出调整后的每次 TLS Write 布局 |
| [2.2.94 beta 3494：为复用的 v2 会话增加 SYNACK 超时保护](https://t.me/ShadowrocketNews/1670) | 每个 v2 流均处理成功或失败 SYNACK，覆盖首次建流与后续复用；FIN 不会截断进行中的共享控制帧写入 | SYNACK 定时器的具体秒数；不能代入 dae 或 anytls-go 的数值 |

上述资料与当前服务端代码的对照没有发现新的、证据充分的生产实现缺陷。
协议中的认证、Settings、帧布局和 FIN 语义仍以
[AnyTLS 规范](https://github.com/anytls/anytls-go/blob/fd6167acd6d73b9fa3e607659951847fbc9e6c50/docs/protocol.md)
为依据。Shadowrocket 的实际 UoT 版本/模式选择、移动网络切换和后台恢复仍没有实机证据。
服务端同时支持 UoT v1/v2 和 v2 的两种模式，以容纳符合公开格式的客户端选择。

SYNACK 超时保护来自 **2.2.94 beta** 公告，不应表述为已经在 2.2.93 正式版落地。
服务端的 DNS/连接总期限为 15 秒，并以 250ms 间隔启动后续地址候选；不能据此保证慢目标一定
赶在未公开的客户端定时器前完成，也不应在目标连接成功前假报成功来迎合猜测的期限。

## 修复的行为

- DNS 只缓存 IP，访问同一域名的不同端口不会串用端口；TCP 会尝试解析出的多个地址。
  UDP 对本地绑定、连接或首次发送的失败尝试后续地址；已成功发送的数据报不会因缺少响应而重发。
- 目标 EOF、连接失败与远端 FIN 都进入一致的流收尾路径；正确清理会话表、通知等待方并避免 FIN 回声。
- Session 关闭能够中断阻塞的读写；写错误不会在持有 writer 锁时再次申请同一把锁。
- 流级 FIN 不会截断已经开始写出的 SYNACK。控制帧写入最多等待 5 秒；若超时或意外取消
  可能留下不完整帧，关闭整个 Session，禁止其他流继续使用损坏的帧序列。
- 会话任务、回调任务与代理任务具有明确的生命周期，关闭连接后不再因后台任务持有引用而残留。
- 只把精确的 `sp.v2.udp-over-tcp.arpa` 和 `sp.udp-over-tcp.arpa` 当作 UoT 请求。
- UoT v2 connect 模式使用初始 SOCKS 地址；非 connect 模式和 v1 使用逐包 UoT 地址。
  两套地址类型编号分别为 `1/3/4` 和 `0/1/2`，不能混用。
- UDP 支持 IPv4、IPv6、同一非 connect association 内混合地址族和零长度数据报。
  connect 模式只接收目标来源的响应；截断包与正常流结束会被区分。
- 超过 65,535 字节的应用字节流被拆成多个合法 PSH 帧；UoT 包不需要与 PSH 帧边界对齐。
  空 PSH 不再被解释成字节流 EOF；超长控制帧会报错而不是截断长度字段。
- 服务端要求 Settings 先于 SYN，SID 非零并严格递增；合法 SID 跳号仍然允许。
- 证书状态按当前时钟计算，过期后的第一秒即可被识别；证书监控独立于文件监听开关。
  热重载拒绝已过期或尚未生效的新证书，保留当前有效配置。
- 更新锁定依赖并将旧 Trust-DNS 自定义解析器迁移到 Hickory 0.26；新增真实回环 DNS
  回归验证非53端口、A/AAAA 答案、UDP 截断后的 TCP 回退及缓存目标端口隔离。
  自定义 DNS 的地址缓存以解析器返回的有效期和 60 秒中较短者为准，TTL 为 0 时不复用。系统解析仍缓存 60 秒。

### 依赖与客户端维护记录

2026-11-19 的固定 RustSec 数据库审计由18条漏洞记录降为0条，保留3条停止维护提示，
没有忽略 advisory；范围和原始记录见 [DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md)。
CI 与 Release 对依赖审计失败执行阻断，不再使用允许失败的绿色状态。

仓库自带 Rust 客户端的16份问题正文及复现材料保存在独立的
[client-issue-drafts 分支](https://github.com/zhu/anytls-rs/tree/custom/client-issue-drafts/docs/client-issues)。
创建时仓库关闭了 Issues（GitHub API 410），因此这些是待导入的草稿。
本版本的真实客户端互通结论针对上表中的 Rust 服务端使用方式。

## 运行配置

原来的监听地址、密码、证书参数仍可使用。可按部署需要调整以下限制。

| 参数 | 默认值 | 含义 |
| --- | --- | --- |
| `--max-connections` | `1024` | 同时存在的 TLS 会话总数，包含握手中的连接 |
| `--handshake-timeout` | `15` 秒 | TLS 握手与 AnyTLS 密码认证合计的期限 |
| `--udp-init-timeout` | `0` 秒 | 内置代理等待 UoT v2 请求头首字节的期限，0 表示不限时 |

这些限制不对已认证的 TCP 业务施加空闲超时。连接规模更大时，可按服务器资源调高连接数。
超限连接会被关闭，已有会话继续运行。

anytls-go 和 dae 可以等到应用首次发送 UDP 数据报时才补齐 UoT v2 请求。此时外层 SOCKS 地址已读完，流仍占用额度。设置首字节期限后，超时的客户端需要重新建流。收到首字节后，剩余请求头须在 15 秒内读完，分片不延长期限。DNS 解析、已初始化的关联和 UoT v1 不适用这两项期限。详见[服务端生命周期设计](https://github.com/zhu/anytls-rs/blob/main/docs/adr/0002-server-lifecycle.md)。

生产环境应提供与客户端 SNI 匹配、受客户端信任的证书。互通测试使用回环网络自签证书，
仅测试程序关闭证书校验；这不是客户端生产配置建议。

服务端 `-I/-T/-M` 是发给客户端的建议值。检查到的 dae transport 会读取并丢弃
ServerSettings 的内容，因此这些参数不会改变该 dae 版本的连接池策略。
AnyTLS FIN 表示整个流关闭，不提供 TCP 半关闭语义。收到流级 FIN 后，服务端最多用 1 秒
排空已接收的 TCP 尾部数据；目标持续不读取时终止剩余转发，避免流永久残留。整个 TLS 会话
关闭会立即取消代理任务。

### 服务停止与会话排空

Linux 托管部署使用 `anytls-server-systemd restart` 平滑交接。新实例接收新 TCP 连接，旧实例保留已接收的握手和会话，原会话仍可建立新流。旧实例从退役起默认最多运行 1 小时，到期断开剩余连接。各实例独立计算资源限额和指标。详见[托管服务指南](SYSTEMD.md#切换与排空)。

以下规则适用于普通停机，包括托管服务的 `stop` 和原生 `systemctl restart` 的停机阶段。

命令行进程负责接收终止信号。监听器持有连接任务集合，由它关闭监听 socket、通知现有连接并执行一个全局期限。默认等待 30 秒，`--drain-timeout 0` 表示立即退出。已有库调用 `listen` 和 `serve` 继续提供相同的常驻服务行为。

收到停止通知时，服务端取消尚未完成的握手并关闭空闲会话。已有会话只继续转发已接纳的流。最后一条流释放额度后立即关闭会话，无需等待客户端主动断开。额度覆盖排队数据、待写出的 FIN 和收到对端 FIN 后仍在排空的处理任务。全局期限结束时终止剩余连接任务。

监听、accept 退避、握手和 SYN 注册共用持久的停止状态；已通过 SYN 接纳判断的请求可以完成。拒绝响应（v2 错误 SYNACK，v1 FIN）由会话写侧尽力发送，使用有界容量。写侧拥塞时允许省略拒绝响应，期限到达后连接关闭，同时已有流仍可接收数据。强制结束由监听器取消其连接任务；命令行关闭运行时也受限，系统 DNS 的阻塞任务不能延长进程退出。库调用方继续负责自己的运行时。

客户端仍可主动关闭连接；等不到拒绝响应的 v2 客户端可能因自身的 SYNACK 超时而提前断开。

### 服务端并发流与慢目标（设计 F2）

每个 TLS 会话最多同时接纳 16 条代理流，整个服务合计 256 条。可以通过 `--max-streams-per-session` 和 `--max-streams` 调整。服务端在有效 SYN 到达时同时申请两项额度，成功后才创建流。额度覆盖排队、转发、尾部排空和待发送的终止帧。超限的 v2 开流请求返回错误 SYNACK，v1 返回 FIN。未接纳请求与停机排空共用有界的拒绝回复队列；队列已满时对端可能等到自身的开流超时。

接收循环按顺序向各流交付 PSH，小帧按字节合并。每条流积压达到 512 KiB 后开始计时，期间 TCP 每次成功写入或 UDP 每次完成发送都会重置 5 秒期限。自定义消费者以读取数据作为进展。积压降回水位以下时停止计时；空闲连接可继续等待。计时和字节预算都包含内置代理已读出、仍在等待目标接收的数据。

当一条流持续处于高水位且 5 秒没有进展，或再接收这帧会超出单流 1 MiB、全服务 64 MiB 的待转发字节预算，服务端终止该流、释放缓存并发送 FIN。会话接收循环继续处理其他流。已经开始写入共享传输的控制帧先写完；每条流最多等待一个 FIN，FIN 之后不会再发送其 SYNACK 或数据。若 TLS 对端也停止读取，等待写出的过载 FIN 占用流额度。普通 peer FIN 继续排空已收到的尾部数据。

`Server` 负责在正常或强制关停时回收其流和额度。自定义 callback 返回后仍可持有流，关闭后的句柄无需由调用方丢弃才释放服务端资源。自行构建低层 `Session::new_server` 的调用方继续管理自己的转发与资源。

### UoT 压力观测

服务端默认在内存中统计，库调用者用 `Server::metrics()` 读取。Unix 部署见[本地查询与日志](LOGGING_GUIDE.md#本地指标)。`metric` 显示全部指标，`metric uot` 只显示 `uot_` 开头的指标。Prometheus 文本统一加 `anytls_` 前缀。多个监听器共用同一个 Server 时共享计数，每个监听器完成停机时会各写一次汇总。重启后计数清零。

| 字段 | 含义 |
| --- | --- |
| `connections_active`、`streams_active` | 当前占用的连接和流许可。连接从取得许可开始计算，包含 TLS 握手和认证。流从 SYN 准入到许可真正释放，包含排队和终止帧。对应的 `_total` 为累计准入量，`_peak` 为准入时观察到的峰值 |
| `streams_available`、`max_streams`、`max_streams_per_session` | 剩余全局流额度、全局上限和单会话上限 |
| `session_rejected_total`、`global_rejected_total`、`shutdown_rejected_total` | 会话满、全局满、停机拒绝的 SYN 累计次数。先检查停机，再申请会话和全局许可，按首个失败原因计数。此时尚不知道请求的协议。对应 `_60s` 统计当前秒和前 59 个完整秒 |
| `pressure_active`、`pressure_events_total`、`pressure_duration_seconds` | 当前是否处于全局压力、进入次数和累计持续秒数。连续两个完整秒有全局拒绝时进入，连续五个完整秒无全局拒绝时恢复 |
| `tcp_active`、`uot_active`、`uot_initializing` | 内置处理器已识别且尚未退出的 TCP 和 UoT 数。初始化中的 v2 流包含在 UoT 活跃数内。并发读取时各项可能略有偏差 |
| `uot_first_byte_timeouts_total`、`uot_header_timeouts_total` | 等待 v2 首字节超时和首字节到达后其余请求头超时，均不含 DNS 超时 |
| `tcp_upload_bytes_total`、`tcp_download_bytes_total` 及对应的 `uot_` 字段 | 内置代理上行成功写给目标、下行成功交给流的负载字节，不含协议头。UoT 包含 v1 和 v2 |
| `tcp_at_last_global_reject`、`uot_at_last_global_reject` | 最近一次全局拒绝时的两类活跃数，没有全局拒绝时为零 |

需要详细样本时加入 `--observe-uot-pressure`，或在构造 Server 时调用 `with_uot_pressure_observation(true)`。默认 `uot_observation_enabled=0`，跳过逐流跟踪和扫描。开启后每秒检查一次，增加下列字段。观测不会发送 FIN、改动额度或延长空闲流寿命。

| 字段 | 含义 |
| --- | --- |
| `uot_last_scan_candidates`、`uot_last_scan_replied_idle` | 最近一轮选择前的无回复候选数，以及上行同样少、收到过 1 至 3 个回包且双向静默至少 120 秒的对照流数 |
| `uot_pressure_ticks_total`、`uot_pressure_with_candidates_total`、`uot_peak_pressure_candidates` | 连续两个整秒窗口都有全局拒绝的扫描次数、其中存在候选的次数、压力轮中单轮候选数峰值 |
| `uot_proposed_total`、`uot_selected_total`、`uot_stale_total` | 累计建议数、复核通过的唯一样本数、复核失效数 |
| `uot_up_5s_total`、`uot_down_5s_total` 等 | 从选中起 5、30、60、300 秒内再次活动的累计样本数。只按首次活动方向统计，分别为新输入（含分片和因字节预算不足被拒的输入）和 UDP 回包。时间桶包含较短桶，不要相加 |
| `uot_quiet_300s_total`、`uot_censored_total`、`uot_pending` | 观察满 300 秒仍静默、窗口结束前流已终止、仍在观察的样本数。提前结束和仍在观察均不能算作未复用 |

候选仅限内置 v2 connect 流。已成功发出 1 至 3 个数据报、合计不超过 4096 字节、无回复、静默至少 60 秒且没有待交付输入时才可能入样。连续两个窗口均有全局拒绝后，以本窗拒绝数和 4 中的较小值减去可用许可，按最久静默优先，每轮每会话至多一条，滚动 60 秒至多建议 32 条。一次跨窗突发也可能触发。已入样的流不会重复入样。

例如，选中 8 条后，300 秒内上下行各有 2 条先恢复活动，另 4 条提前结束，只能确认至少 4 条有复用。选中量不能直接换算为能减少的拒绝数。详见[选择规则](https://github.com/zhu/anytls-rs/blob/main/docs/adr/0003-uot-pressure.md)及[实验与局限](https://github.com/zhu/anytls-rs/blob/main/docs/experiments/uot-pressure.md)。

## 重现验证

需要 Rust stable 和 Go 1.24 或更新版本。各测试只访问本机回环目标；首次构建会下载固定依赖。

```sh
cargo fmt --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo build --locked --bin anytls-server
SERVER_BINARY="$(pwd)/target/debug/anytls-server"
(cd tests/interop/dae && go run -mod=readonly -buildvcs=false . -server-binary "$SERVER_BINARY")
(cd tests/interop/reference && go run -mod=readonly -buildvcs=false . -server-binary "$SERVER_BINARY")
```

两个 Go fixture 各自启动并清理 Rust 服务端与 TCP/UDP 目标。任一断言失败都会返回非零状态。
IPv6 测试需要本机启用 IPv6 回环。大包用例要求系统能发送 60,000 字节的 UDP 数据报。
本次在 Linux 上通过了两套互通测试。在本机 macOS 上，`sysctl net.inet.udp.maxdgram` 为 9216，
直接向 IPv4 和 IPv6 回环发送 9217 字节即返回 `Message too long`，dae 的三个大包用例也因此失败。
测试细节与固定版本见各 fixture 的 README。

Release 工作流由 `v*` / `custom-v*` tag 的 push 触发，也支持手动输入完整 tag（例如 `custom-v0.5.7.4`）。
tag 触发使用已经推送的 tag；手动触发会在验证成功后创建 tag。两种方式都在所有验证和七个平台的
构建成功后发布 Release、压缩包与 SHA256 文件。版本不匹配或已有 tag 指向另一提交时会拒绝发布。
