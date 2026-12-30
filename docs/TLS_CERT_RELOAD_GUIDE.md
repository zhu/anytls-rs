# TLS 证书与服务端运维

各平台发布包均包含本指南和[日志指南](LOGGING_GUIDE.md)。Linux 包还提供 systemd 模板和更新脚本。已有服务可以保留原安装路径。

## 启动与 TLS 证书

以下命令在解压目录执行，使用客户端信任的证书、匹配的私钥和权限受限的密码文件。Windows 用户请使用 `anytls-server.exe` 并替换文件路径。

```sh
./anytls-server \
  --listen 0.0.0.0:8443 \
  --password-file /etc/anytls/password \
  --cert /etc/anytls/certs/server.pem \
  --key /etc/anytls/certs/server-key.pem \
  --watch-cert \
  --expiry-warning-days 30
```

`--cert` 与 `--key` 必须成对指定。没有指定证书时，服务端会生成自签证书，适合本地试用。`--show-cert-info` 可以在启动时打印证书摘要与有效期。`--watch-cert` 开启文件监控，`--expiry-warning-days` 设置过期警告天数，默认 30。配置项和服务端限制详见[服务端兼容性说明](SERVER_COMPATIBILITY.md)。

证书和私钥须属于一对有效 PEM 文件，且服务账号可读取。更新时先准备匹配的新证书和私钥，再切换到新版本路径并验证。避免依次覆盖两个文件后立即重载，以免服务端读到中间状态。监控器会等待文件变化稳定后尝试加载。加载失败时记录错误并继续使用当前证书。修复文件后可再触发一次文件变更，Linux 和 macOS 也可向服务进程发送 SIGHUP。

在使用 systemd 的 Linux 主机上查看服务日志。

```sh
sudo journalctl -u anytls-server.service -n 100 --no-pager
sudo journalctl -u anytls-server.service -f
```

以下命令检查证书文件的序列号和有效期，并确认 `anytls` 服务账号可读取证书和私钥。

```sh
sudo -u anytls openssl x509 -in /etc/anytls/certs/server.pem -noout -serial -dates
sudo -u anytls test -r /etc/anytls/certs/server-key.pem
```

使用下方模板时，执行 `sudo systemctl reload anytls-server.service` 会发送 SIGHUP。Windows 请使用文件监控。重载后发起一次新的 TLS 握手，将示例域名和端口换成实际值。

```sh
openssl s_client -connect example.com:8443 -servername example.com \
  -verify_hostname example.com -verify_return_error </dev/null |
  openssl x509 -noout -serial -dates
```

检查握手是否报告验证错误，并将返回证书的序列号、有效期与新证书文件进行比较。已有连接不会重新握手。

## Linux 安装与 systemd

以下步骤适用于单实例。需要平滑重启或将现有服务接管到版本目录时，请使用[便携安装与平滑重启指南](SYSTEMD.md)。

从 GitHub Releases 下载与 CPU 架构及 libc 匹配的 Linux 包和对应的 `.sha256` 附件，校验后解压。将 `RELEASE_DIR` 改为解压目录。systemd 示例使用 `/opt/anytls`，从 `/etc/anytls/server.env` 读取参数，从 `/etc/anytls/password` 读取密码。

下面步骤适用于新安装。若已有 AnyTLS 服务，不要直接执行安装命令覆盖其二进制和 unit，先按现有目录与启动配置规划迁移。

以下步骤创建专用服务账号和同名系统组，然后安装二进制、更新脚本及 systemd 模板。

```sh
RELEASE_DIR=/path/to/extracted/anytls-linux-release
getent group anytls >/dev/null || sudo groupadd --system anytls
id anytls >/dev/null 2>&1 || sudo useradd --system --gid anytls --home-dir /nonexistent --shell /usr/sbin/nologin anytls
sudo install -d -o root -g root -m 0755 /opt/anytls
sudo install -o root -g root -m 0755 "$RELEASE_DIR/anytls-server" /opt/anytls/anytls-server
sudo install -o root -g root -m 0755 "$RELEASE_DIR/anytls-client" /opt/anytls/anytls-client
sudo install -d -o root -g root -m 0755 /etc/anytls
sudo install -o root -g root -m 0644 "$RELEASE_DIR/examples/systemd/server.env" /etc/anytls/server.env
sudo install -o root -g root -m 0644 "$RELEASE_DIR/examples/systemd/anytls-server.service" /etc/systemd/system/anytls-server.service
sudo install -o root -g root -m 0755 "$RELEASE_DIR/scripts/update-server.py" /opt/anytls/update-server.py
```

先在受保护的位置准备非空 UTF-8 密码文件，再将它安装到服务路径。

```sh
sudo install -o root -g root -m 0600 /path/to/password /etc/anytls/password
```

systemd 247 及更新版本通过 `LoadCredential=` 将密码提供给服务。旧版 systemd 可从 unit 移除 `LoadCredential=`，将 `ExecStart` 中原有的密码参数替换为 `--password-file /etc/anytls/password`，并把密码文件设为 `root:anytls`、权限 `0640`。服务端只移除密码文件末尾的一个 LF 或 CRLF，密码其他空白会保留。

证书和私钥须是有效且匹配的一对 PEM 文件。`anytls` 账号需要对证书和私钥文件有读取权限，对路径中的每一级目录有遍历权限。`--watch-cert` 还要监控证书目录及符号链接目标所在目录，因此这些目录也需要可读和可遍历。示例读取 `/etc/anytls/certs/server.pem` 和 `/etc/anytls/certs/server-key.pem`。请先部署证书和私钥，可将两者设为 `root:anytls`、`0640`，目录设为 `root:anytls`、`0750`。

根据主机配置调整 `/etc/anytls/server.env` 的监听地址及证书路径。密码路径在 unit 的 `LoadCredential=` 中设置。以下命令检查并启用服务。

```sh
sudo systemd-analyze verify /etc/systemd/system/anytls-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now anytls-server.service
sudo systemctl status anytls-server.service
```

示例通过 systemd 创建私有运行目录。启动后可用 `sudo -u anytls /opt/anytls/anytls-server metric` 检查占用，参见[本地指标及旧版配置迁移](LOGGING_GUIDE.md#本地指标)。

修改 `server.env` 或密码后重启服务。修改 unit 后先运行 `sudo systemctl daemon-reload` 再重启。

停机时服务先停止接入，再排空已有流。示例 unit 的 `TimeoutStopSec=40s` 高于服务端默认 30 秒的 `--drain-timeout`。如修改服务端排空时间，要一并调整 systemd 停止期限。

## Linux 自动更新

更新脚本使用 Linux 和 Python 3，执行安装时还需要 systemd 和可用的 procfs。支持 x86_64 GNU、x86_64 musl 和 aarch64 GNU。它默认查找与脚本同目录的 `anytls-server`。执行 `--check` 可比较版本，无需安装或重启。

```sh
sudo /opt/anytls/update-server.py --check
```

确认当前参数与新版本兼容后，在允许服务重启的时间执行更新。

```sh
sudo /opt/anytls/update-server.py
```

脚本从 GitHub Releases 查询最新正式版本，并从独立的 `.sha256` 附件校验压缩包。它会暂存并验证新服务端后更新二进制。服务运行时会重启 systemd unit，并检查服务进程是否恢复。直接由二进制启动的 unit 即使当前停止，也可更新并在成功后启动。unit 通过 shell 或其他启动包装器运行时，更新前要先按原配置启动服务，以便脚本确认实际的服务端进程。更新失败时会尝试恢复旧二进制及原来的服务状态。该检查证明进程恢复，不代替实际代理请求验证。

脚本会更新 `anytls-server`、`anytls-client`、许可证、README 和支持的 Markdown/JSON 文档。它不会替换更新脚本、systemd 示例、密码、证书或服务配置。若需更新脚本本身，请单独从已校验的新发布包安装。

已有安装可以保留原路径。也可以直接在解压目录运行以下命令，显式指定已安装的服务端目录。

```sh
./scripts/update-server.py --install-dir /opt/anytls --service anytls-server.service --check
```

专用目录能避免更新时覆盖其他软件的同名 README 或 LICENSE。更新器会核对 systemd 实际运行的服务端路径，不匹配时会拒绝更新。迁到 `/opt/anytls` 需要先修改并验证 unit，再用新路径运行更新器。

正常更新后脚本会删除备份目录。若恢复失败或清理失败，脚本会显示 `.anytls-update-backup-*` 目录路径。保留该目录并先由管理员检查、恢复文件和服务状态。目录未处理前，更新器会拒绝开始下一次更新。
