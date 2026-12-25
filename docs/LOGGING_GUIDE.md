# AnyTLS 日志与故障定位

`anytls-server` 和 `anytls-client` 都支持 `-L` 或 `--log-level`，默认值为 `info`。Linux 发布包的 systemd 示例将服务端设为 `warn`。两个程序都优先使用可解析的 `RUST_LOG` 环境变量，未设置或解析失败时使用命令行配置。

## 选择记录范围

| 需要查看的信息 | 建议设置 |
| --- | --- |
| 仅错误 | `-L error` |
| 错误和告警，例如证书监控失败 | `-L warn` |
| 启动、连接、代理目标及已启用的 UoT 压力汇总 | `-L info` |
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

需要单独观察 UoT 时，在 `/etc/anytls/server.env` 的现有 `ANYTLS_ARGS` 内追加 `--observe-uot-pressure`，并在文件中另起一行设置过滤器。

```ini
RUST_LOG=warn,anytls_rs::session::uot_observer=info
```

执行 `sudo systemctl restart anytls-server.service` 让参数生效。单实例重启会短暂中断接入，请选择合适的时间。仅修改环境文件无需 `daemon-reload`。证书重载不会重新读取参数。排查结束后恢复原配置并重启。

```sh
journalctl -u anytls-server.service --since "30 minutes ago" --no-pager | grep uot_pressure
```

启用后约每分钟及监听器排空结束时输出汇总。按相邻汇总的计数差判断压力来源，避免跨重启比较。需要逐轮检查时，将上述模块改为 `debug`。参见[观测字段与统计口径](SERVER_COMPATIBILITY.md#uot-压力观测)。

## 定位会话错误

- 服务端会话 I/O 错误可按 `session_id`、`peer_addr` 和 `ctx` 关联。不同会话可能使用相同的 `stream_id`，应先确定会话。
- `ctx=recv_loop_read` 表示读取客户端到服务端的共享传输时出错。定位目标连接问题时，还需查看相同时间段的代理目标和转发错误。
- 证书更新后仍看到旧证书时，先检查加载失败及文件访问告警，再用一次新的 TLS 握手验证。已建立的连接不会重新握手。
