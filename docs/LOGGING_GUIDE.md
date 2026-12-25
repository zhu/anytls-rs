# AnyTLS 日志与故障定位

`anytls-server` 和 `anytls-client` 都支持 `-L` 或 `--log-level`，默认值为 `info`。Linux 发布包的 systemd 示例保留 `warn` 及以上日志，并单独开启指标事件的 `info`。两个程序都优先使用可解析的 `RUST_LOG` 环境变量，未设置或解析失败时使用命令行配置。

## 选择记录范围

| 需要查看的信息 | 建议设置 |
| --- | --- |
| 仅错误 | `-L error` |
| 错误和告警，例如证书监控失败 | `-L warn` |
| 启动、连接、代理目标及退出汇总 | `-L info` |
| 单个模块的调试信息 | `RUST_LOG=warn,anytls_rs::session=debug` |
| 短时间追踪收发和流状态变化 | `RUST_LOG=warn,anytls_rs::session=trace` |

模块过滤器中的 `warn` 保留其他模块的告警和错误。使用 `debug` 或 `trace` 前先缩小时间范围和模块范围。高流量下，详细日志可能影响转发和磁盘使用。分享日志前请隐去客户端地址、目标域名、路径及凭据。

## 在终端运行

以下命令在解压目录执行，使用已有的密码、证书和私钥文件。Windows 下可用 `anytls-server.exe` 的 `--log-level` 参数。

```sh
RUST_LOG=warn,anytls_rs::util::cert_reloader=debug \
  ./anytls-server --listen 127.0.0.1:8443 --password-file ./password \
  --cert ./server.pem --key ./server-key.pem --watch-cert
```

过滤器在进程启动时读取。容器部署时通过运行环境传入 `RUST_LOG`，从容器的标准输出和标准错误收集日志。

## Linux systemd 服务

按[部署指南](TLS_CERT_RELOAD_GUIDE.md)安装后，先检查当前服务的日志。

```sh
journalctl -u anytls-server.service --since "15 minutes ago" --no-pager
journalctl -u anytls-server.service -f
```

指标默认只在内存中累计。连续两个完整秒都有全局流拒绝时，服务端记录一次 WARN。连续五个完整秒没有全局流拒绝时，记录一次 INFO。收到 SIGTERM 或 SIGINT 后，服务端在排空完成或强制终止剩余会话后记录一条 INFO 汇总。筛选这些事件可用下列命令。

```sh
journalctl -u anytls-server.service --since "1 hour ago" --no-pager |
  grep -E 'Stream pressure (started|recovered)|Server metrics final'
```

`*_at_shutdown` 记录排空前的连接、流、协议占用和压力状态，压力持续时间也取自这一时刻。`forced_shutdown=true` 表示排空超时。其他计数取自结算后的快照。重启会清零，强杀或崩溃可能没有退出汇总。仅设置 `--log-level warn` 会过滤恢复和退出事件。示例在 `/etc/anytls/server.env` 内单独设置 `RUST_LOG=warn,anytls_metrics=info`。如已设置其他过滤规则，把 `,anytls_metrics=info` 加在末尾。

## 本地指标

使用新版 systemd 示例时，直接用服务账号读取当前实例。查询无需服务密码。以下命令分别显示概览、UoT 数据和可供采集脚本读取的 Prometheus 文本。

```sh
sudo -u anytls /opt/anytls/anytls-server metric
sudo -u anytls /opt/anytls/anytls-server metric uot
sudo -u anytls /opt/anytls/anytls-server metric --format prometheus
```

先比较 `global_rejected_60s` 和 `session_rejected_60s`。前者持续增长时检查 `streams_active`、`max_streams` 和 `uot_initializing`。只有后者增长时优先检查单会话上限。需要估算空闲流的复用情况时，在现有 `ANYTLS_ARGS` 内追加 `--observe-uot-pressure`，重启后查看 [UoT 采样字段](SERVER_COMPATIBILITY.md#uot-压力观测)。采样不会主动关闭流。

手动运行 Unix 服务端时，在可信路径下为服务账号创建权限为 `0700` 的专用目录，在启动参数中加 `--metrics-socket /run/anytls/metrics.sock`。查询默认使用该路径，其他路径用 `metric --socket /绝对路径/metrics.sock`。套接字权限为 `0600`。路径被占用时服务拒绝启动，先确认是否已有实例运行。异常退出留下的套接字应在确认没有实例使用后再清理。未指定该参数时没有查询入口，压力事件和停机汇总仍可用。

已有 systemd 部署升级二进制后仍沿用本机配置。启用查询时在 unit 的 `[Service]` 段增加 `RuntimeDirectory=anytls` 和 `RuntimeDirectoryMode=0700`，在 `server.env` 内的 `ANYTLS_ARGS` 增加上述套接字参数。修改 unit 后执行 `sudo systemctl daemon-reload`，再择时执行 `sudo systemctl restart anytls-server.service`。单实例重启会短暂中断接入。

## 定位会话错误

- 服务端会话 I/O 错误可按 `session_id`、`peer_addr` 和 `ctx` 关联。不同会话可能使用相同的 `stream_id`，应先确定会话。
- `ctx=recv_loop_read` 表示读取客户端到服务端的共享传输时出错。定位目标连接问题时，还需查看相同时间段的代理目标和转发错误。
- 证书更新后仍看到旧证书时，先检查加载失败及文件访问告警，再用一次新的 TLS 握手验证。已建立的连接不会重新握手。
