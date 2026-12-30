# Linux 便携安装与平滑重启验证

对应 [ADR 0007](../adr/0007-server-systemd.md)。以下为 2026-12-29 至 2026-12-30 的本地验证记录，基线为 `3a0f56a`。复现托管服务的基本交接流程见[一次性虚拟机操作说明](../SYSTEMD.md#在一次性测试虚拟机中验证)。

| 要回答的问题 | 证据 | 适用范围 |
| --- | --- | --- |
| 交接、停机和回滚中断时，谁在接收连接 | [systemd 虚拟机验证](#systemd-虚拟机验证) | Debian 12 ARM64，systemd 252，本地构建 |
| 证书续期后服务还能否读取新私钥 | [Certbot 续期实测](#certbot-续期实测) | Debian trixie ARM64，Certbot 4.0.0，本地 Pebble 2.6.0 |
| 旧实例能否依靠客户端按时退出 | [客户端连接复用](#客户端连接复用) | 指定版本的源码和公开说明，未测真实客户端流量 |

## systemd 虚拟机验证

判断交接成功需要同时观察新旧连接。测试先建立已认证的 AnyTLS 流，切换后在原流上双向收发数据，再建立新连接并比较各实例的累计连接数。只有新的接入者应增加计数。

### 可重复的冒烟测试

[测试脚本](../../tests/systemd_smoke.py)会终止进程、改密码和反复启停服务，只能在独占的测试虚拟机中运行。

| 场景 | 实测结果 |
| --- | --- |
| 原实例无限期排空，再杀死新在役进程 | 旧流仍能双向传输。恢复作业重建接入者，后续连接只增加该实例的计数 |
| 将退役期限设为 12 秒 | 原流在期限内可用，到期断开。测试按实例报告的剩余秒数核对关闭时间 |
| 管理器停机、原生重启、原生停机 | 两种停机都在旧流仍可传输时拒绝新 TCP 连接。原生重启成功，最终停机无残留实例 |
| 修改密码后平滑重启 | 切换前已建立 TLS 的连接可以用旧密码完成认证。新连接接受新密码，拒绝旧密码 |

### 额外故障注入

以下场景在一次性虚拟机中单独执行，未全部纳入冒烟脚本。跨版测试使用同一份源码构建不同版本号的程序。

| 故障或操作 | 观察结果 |
| --- | --- |
| 整组停止时仍有活动流 | 修复前 TCP 能建连，TLS 握手超时。只提前执行已排队的监听停止作业后，新连接被拒绝。无条件停止监听会取消原生重启 |
| 终止退役实例与整组停止重叠 | 端口关闭时两条旧流仍能双向传输。另一次令恢复作业持锁并排入停机，systemd 拒绝了冲突的实例启动请求 |
| 跨版提交后、激活前更换证书 | 修复前反复探测同一试接入者，握手持续返回旧证书。替换该实例后新握手匹配新证书，原先两个实例上的流仍可用 |
| 修改实例模板中的一行注释 | 目标管理器拒绝交接，原实例继续接入。恢复模板后兼容检查通过 |
| 删除在役程序并损坏同版管理入口 | 上一版工具仍能识别运行中的实例。暂停原实例后终止回滚作业，恢复单元清理候选并恢复原实例。结束原实例后，仍可从上一版回滚 |
| 依次启用 A、B、C，再回滚到 B | A、C 各保留一条连接，B 负责接入。`prune --keep 1 --apply` 保留三版。关闭连接并停机后再次清理，只删除 A |

**终端断开对照。** 在 `/data/安装 $bc%instance` 中切换到新版本。在 `current` 已切换、候选尚未激活时更换证书，从上一版发起回滚。等恢复单元开始运行后，终止前台命令及其子进程。systemd 继续恢复，新的接入者返回正确证书，版本历史得到补记，原来的两条流仍能双向传输。再次发起回滚后回到上一版，停机后实例列表为空。

**systemd 行为依据。** `Sockets=` 会登记[触发关系](https://github.com/systemd/systemd/blob/v257/src/core/load-fragment.c#L2160-L2165)，[`Accept=no` 的启动判断](https://github.com/systemd/systemd/blob/v257/src/core/socket.c#L2154-L2175)会检查关联服务。旧实例仍在排空时，不能只靠来流恢复。去掉显式 `After=` 也不能消除[服务依赖](https://github.com/systemd/systemd/blob/v249/src/core/load-fragment.c#L2048-L2051)和[套接字关联](https://github.com/systemd/systemd/blob/v252/src/core/socket.c#L312)带来的停机顺序。源码链接标注各自版本，虚拟机观察均来自 systemd 252。

### 安装、接管和共享证书

| 检查项 | 观察结果 |
| --- | --- |
| 服务身份与工作目录 | 主组和补充组的读取权限与 systemd 一致。服务账号无法进入工作目录时，候选预检失败 |
| 路径解析 | `x[1]` 曾误读相邻 `x1` 的环境文件。修复后在写入前拒绝通配符。含中文、空格、`$` 和字面 `%i` 的安装目录可启动、交接和回滚 |
| 运行参数 | 启动及平滑重启后，进程的文件描述符软硬上限均为 1048576，附加参数正确，有效能力集为空。另测指定 IP 在监听启动后才分配，地址可用后启动成功 |
| 从 `nobody:nogroup` 直接启动单元接管 | 密码副本或运行凭据与磁盘不符时，在停机前拒绝。注入新单元启动失败后，旧服务恢复运行，原程序仍为 `root:nogroup 0750` |
| 外部共享目录 | 拒绝对非 root 目录执行授权。以共享组读取时，目录缺少读权限会导致监控预检失败。恢复权限后轮换证书链接，新握手使用新证书，进程未更换 |
| 私钥权限或内容有误 | 私钥改为 0600 后重载失败，恢复组读权限后成功。只换成不匹配的私钥时，两个重载入口均报错，日志出现 `KeyMismatch`，新握手仍使用此前有效的证书 |
| root 管理的 ACL | 逐项检查 ACL 掩码及原有使用者的权限。在没有默认 ACL 的目录内，用新建的 0600 私钥替换已授权文件后，服务账号失去读取权限，重新授权后恢复 |

另在 Debian trixie、systemd 257.13 上用 `systemd-analyze verify` 对比同一最小单元。`nobody:nogroup` 和 `nobody:anytls` 均触发特殊用户警告，`anytls:nogroup` 和 `anytls:anytls` 均未触发。此项只检查单元解析，不能据此判断某个共享组的授权范围。参见 [systemd UID/GID 说明](https://systemd.io/UIDS-GIDS/)。

## Certbot 续期实测

**复用密钥也可能丢失文件 ACL。** 在 Debian trixie ARM64 容器内，用 Certbot 4.0.0 向本地 Pebble 2.6.0 签发测试证书。关闭本地 CA 的域名挑战校验，实际执行 `certbot renew --force-renewal`，未申请公网证书。

服务端使用已校验归档的 `0.5.7-custom.3`，以 `anytls` 用户运行并开启 `--watch-cert`。每轮对比私钥文件、ACL、服务账号读取结果、磁盘叶证书和新 TLS 握手的证书序列号。最后两列不同，表示服务仍在使用旧证书。

| 操作 | anytls 读取私钥 | 磁盘证书序列号 | 新握手序列号 |
| --- | --- | --- | --- |
| 初始单文件用户 ACL | 成功 | 3706D1761EF8E2C2 | 3706D1761EF8E2C2 |
| 默认换钥续期 | 拒绝 | 614929E3648A307C | 3706D1761EF8E2C2 |
| 补回 ACL 并发送 SIGHUP | 成功 | 614929E3648A307C | 614929E3648A307C |
| `--reuse-key` 续期 | 拒绝 | 3F91FB12CC65F3AB | 614929E3648A307C |
| 清除文件 ACL，改用 root:anytls 0640 后换钥 | 成功 | 149867DABB817AF2 | 149867DABB817AF2 |
| 同一属组再次换钥 | 成功 | 327F769F2D2ED63E | 327F769F2D2ED63E |
| 恢复 root:root，deploy hook 补 ACL 后显式重载 | 成功 | 70B9DEFFC2456B6A | 70B9DEFFC2456B6A |
| 复用已保存的 hook 再续期，由文件监控重载 | 成功 | 0BA2E33204BB96F7 | 0BA2E33204BB96F7 |

- 默认续期后日志出现 `Permission denied`。原进程继续使用旧证书，另起实例加载同一文件时退出码为 1。
- `--reuse-key` 前后公钥摘要相同，私钥 inode 仍发生变化。新旧文件都显示 0640，但旧文件的组位反映 ACL 掩码，新文件的组位实际授予所属组读取权限。无关测试账号每轮均无法读取私钥。
- 专用组对照在注册任何钩子前完成，两轮均无命名用户 ACL。依赖 ACL 时，文件通知可能早于授权完成，需在补权后显式重载并验证新握手。参见 Certbot 的[属组和权限说明](https://eff-certbot.readthedocs.io/en/stable/using.html#where-are-my-certificates)和[续期钩子](https://eff-certbot.readthedocs.io/en/stable/using.html#renewing-certificates)。

## 客户端连接复用

[协议](https://github.com/anytls/anytls-go/blob/main/docs/protocol.md#复用)没有规定活跃会话的最长寿命，也没有要求客户端把后续新流迁到其他会话。下表描述持续空闲时的行为，不能用来推算活跃长连接的退出时间。

| 观察对象 | 依据与限制 |
| --- | --- |
| [sing-box 1.14.12](https://github.com/SagerNet/sing-box/blob/v1.14.12/docs/configuration/outbound/anytls.md) 与 [sing-anytls 0.0.11](https://github.com/anytls/sing-anytls/blob/v0.0.11/session/client.go) | 默认 30 秒检查、30 秒空闲阈值、最少保留 0，持续空闲通常约 30–60 秒关闭。配置最少保留数后部分空闲连接可能长期存在。 |
| [dae 2.1.3 的传输实现](https://github.com/olicesx/outbound/blob/cc86ced2e683b91387f2cde7cfcadcb5ac2adbc3/protocol/anytls/dialer.go) | 每个 Dialer 最多保留 1 个空闲会话，30 秒阈值、10 秒扫描，持续空闲通常约 30–40 秒关闭。复用前还会检查超时和探测条件。 |
| [Shadowrocket](https://t.me/ShadowrocketNews/1342) | 公告能确认空闲管理，具体时间与并发复用行为未核实，无真机数据。 |
| [本仓库客户端](../../src/client/session_pool.rs) | 支持并发复用活跃会话。旧实例退役后，原会话仍可承载新流 |

## 回归范围与局限

2026-12-30 的全功能 Rust 测试在 Linux 通过 212 项，在 macOS 通过 203 项。Python 在 Linux root、Linux 普通用户、macOS 各运行 135 项，分别跳过 1、1、3 项，其余通过。相关用例覆盖[安装](../../tests/test_anytls_install.py)、[交接与恢复](../../tests/test_anytls_manager.py)、[版本管理](../../tests/test_anytls_versions.py)和[单实例更新器](../../tests/test_update_server.py)。

使用[发布工作流](../../.github/workflows/release.yml)中的 Linux 打包脚本和本地调试二进制核对归档、托管解包、登记及运行文件校验。此前还运行了 Clippy 和 dae、anytls-go 互操作测试。

未执行远端发布、生产续期或现网部署。上述结果不能证明独立发行版本间的兼容性，也未覆盖生产负载、主机重启恢复或其他 systemd 版本的完整交接。
