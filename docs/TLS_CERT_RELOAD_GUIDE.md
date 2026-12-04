# TLS 证书热重载使用指南

## 简介

AnyTLS 支持 TLS 证书的热重载功能，可以在不重启服务的情况下更新证书。这对于生产环境和 Let's Encrypt 自动续期场景特别有用。

## 功能特性

✅ **文件监控**: 自动监控证书和密钥文件的变化  
✅ **热重载**: 检测到变化后自动重新加载，无需重启  
✅ **证书分析**: 显示证书详细信息（主题、有效期、SANs等）  
✅ **过期检查**: 定期检查证书有效期并发出警告  
✅ **错误保护**: 新证书加载失败时保持使用旧证书  
✅ **零停机**: 现有连接不受影响，新连接使用新证书

## 快速开始

### 1. 基本使用

```bash
# 启用证书监控和自动重载
anytls-server \
  -p password \
  --cert /path/to/cert.pem \
  --key /path/to/key.pem \
  --watch-cert
```

### 2. 显示证书信息

```bash
# 启动时显示证书详细信息
anytls-server \
  -p password \
  --cert /path/to/cert.pem \
  --key /path/to/key.pem \
  --show-cert-info
```

输出示例：
```
=== TLS Certificate Information ===

Subject: CN=example.com, O=Example Inc, C=US
Issuer: CN=Let's Encrypt Authority X3, O=Let's Encrypt, C=US
Serial Number: 03:46:e3:7a:...
Valid From: 2025-01-01 00:00:00 UTC
Valid Until: 2025-04-01 00:00:00 UTC
Days Until Expiry: 45
Signature Algorithm: SHA256withRSA
Public Key Algorithm: RSA
Self-Signed: false
SANs: example.com, www.example.com

===================================
```

### 3. 配置过期警告

```bash
# 证书剩余 15 天时开始警告
anytls-server \
  -p password \
  --cert /path/to/cert.pem \
  --key /path/to/key.pem \
  --watch-cert \
  --expiry-warning-days 15
```

## 完整示例

### Let's Encrypt 自动续期

```bash
# 服务器配置
anytls-server \
  -p mypassword \
  -l 0.0.0.0:443 \
  --cert /etc/letsencrypt/live/example.com/fullchain.pem \
  --key /etc/letsencrypt/live/example.com/privkey.pem \
  --watch-cert \
  --expiry-warning-days 30 \
  -L info
```

当 Let's Encrypt 证书自动续期后，AnyTLS 会：
1. 检测到证书文件变化
2. 等证书和私钥的最后一次变更过去 500 毫秒，再读取两份文件
3. 重新加载新证书
4. 验证证书有效性
5. 原子性切换到新证书
6. 记录重载操作

### 手动证书更新

```bash
# 1. 启动服务器
anytls-server \
  -p password \
  --cert ./certs/server.pem \
  --key ./certs/server-key.pem \
  --watch-cert

# 2. 更新证书（在另一个终端）
cp new-cert.pem ./certs/server.pem
cp new-key.pem ./certs/server-key.pem

# 服务器会自动检测并重载
# 日志输出：
# [DEBUG] [CertReloader] Certificate files settled, reloading...
# [INFO] Reloading certificate...
# [INFO] Certificate changed: CN=old.example.com -> CN=new.example.com
# [INFO] Certificate reload completed in 125ms
```

## 日志示例

### 正常启动
```
anytls-server v0.4.1
Listening on 0.0.0.0:8443
[INFO] [CertReloader] Initial certificate loaded: CN=example.com, expires in 45 days
[INFO] [CertReloader] Starting file watcher for: "/etc/ssl/cert.pem" and "/etc/ssl/key.pem"
[Server] New connection from 192.168.1.100
```

### 证书重载
```
[DEBUG] [CertReloader] Certificate files settled, reloading...
[INFO] [CertReloader] Reloading certificate...
[INFO] [CertReloader] Certificate changed: CN=example.com (old) -> CN=example.com (new)
[INFO] [CertReloader] New certificate: CN=example.com, expires in 90 days
[INFO] [CertReloader] Certificate reload completed in 125ms
```

### 过期警告
```
[WARN] [CertReloader] WARNING: Certificate expiring in 28 days! CN=example.com
[INFO] Please renew certificate before: 2025-04-15 00:00:00 UTC
```

### 重载失败
```
[DEBUG] [CertReloader] Certificate files settled, reloading...
[ERROR] [CertReloader] Failed to reload certificate: invalid PEM format
[WARN] [CertReloader] Keeping current certificate active
```

## 配置选项

### 命令行参数

| 参数 | 说明 | 默认值 |
|------|------|--------|
| `--cert FILE` | 证书文件路径 | - |
| `--key FILE` | 私钥文件路径 | - |
| `--watch-cert` | 启用证书文件监控 | false |
| `--show-cert-info` | 显示证书信息 | false |
| `--expiry-warning-days DAYS` | 过期警告阈值（天） | 30 |

### 环境变量

```bash
# 设置日志级别以查看详细的重载信息
export RUST_LOG=anytls_rs::util::cert_reloader=debug

# 或只查看 info 及以上级别
export RUST_LOG=info

# 启动服务器
anytls-server -p password --cert cert.pem --key key.pem --watch-cert
```

## 最佳实践

### 1. 启动方式

直接用 [systemd unit](../examples/systemd/anytls-server.service) 启动服务时，把现有脚本的普通参数移到 [server.env](../examples/systemd/server.env)。示例监听 8443，读取部署方的证书，日志级别为 warn。按实际配置调整地址、端口、证书路径和 DNS 等参数。unit 将 `$ANYTLS_ARGS` 展开为多个参数，含空格的单个值须用引号，例如 `--cert "/etc/anytls/site A/cert.pem"`。此文件由 systemd 读取，不执行 shell 命令。密码单独存放。此示例要求服务端的 `--help` 列出 `--password-file` 和 `--drain-timeout`。

如果启动前需要计算参数或准备运行环境，仍可保留 `start.sh`。在 unit 中配置同样的 `LoadCredential=` 和 `TimeoutStopSec=`，脚本最后用 `exec` 启动前台服务，密码通过 `--password-file "$CREDENTIALS_DIRECTORY/password"` 传入。这样 systemd 的主进程就是服务端，SIGHUP 可以直接送达。日志交给 journal；管道或后台启动会改变主进程和退出状态的含义。

### 2. 凭据与文件权限

示例假设系统已有服务账号和组 `anytls`。密码来源文件 `/etc/anytls/password` 由 root 管理，权限设为 0600；systemd 在服务启动时提供一份该服务可读的凭据副本。文件按 UTF-8 读取，末尾一个 LF 或 CRLF 会被移除，密码两端的空格会保留。更新来源文件后重启服务以加载新密码，同时更新客户端。证书目录和私钥必须对服务账号可遍历、可读，例如私钥使用 `root:anytls` 和 0640。

升级启用 `--watch-cert` 的 Linux 服务时，检查服务账号对证书和私钥所在的目录同时拥有读取和遍历权限。使用符号链接时也需检查目标文件所在的目录。仅可遍历目录的旧配置可能仍能加载证书，但无法建立目录监控。续期工具应先准备好可读的新证书和私钥，再切换符号链接。

`LoadCredential=` 需要 systemd 247 或更新版本。旧版本可以删除 `LoadCredential=`，将密码路径改为 `--password-file /etc/anytls/password`，再以 `root:anytls`、0640 提供只读访问。若使用低于 1024 的监听端口且主机限制低端口绑定，给 unit 的 `[Service]` 增加 `AmbientCapabilities=CAP_NET_BIND_SERVICE`。参见 [systemd 凭据文档](https://systemd.io/CREDENTIALS/)。

### 3. 安装与停止

```bash
sudo install -d -m 0755 /etc/anytls
sudo install -m 0644 examples/systemd/server.env /etc/anytls/server.env
sudo install -m 0644 examples/systemd/anytls-server.service /etc/systemd/system/anytls-server.service
sudo systemd-analyze verify /etc/systemd/system/anytls-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now anytls-server.service
journalctl -u anytls-server.service -f
```

迁移正在运行的同名服务时，先安装支持新参数的二进制并核对凭据、路径和权限，再执行 `daemon-reload` 和 `systemctl restart anytls-server`。这次切换中旧进程按旧版行为停止。修改 `server.env` 后只需 `systemctl restart anytls-server`。修改 unit 后执行 `daemon-reload` 再重启。只更新证书可使用文件监控或 `systemctl reload anytls-server`。手动 reload 命令发出 SIGHUP，新的 TLS 握手可以验证最终生效的证书。

`systemctl stop` 或 `restart` 会发送 SIGTERM，服务端先释放监听端口，再给已接纳的流最多 30 秒。示例设置 `TimeoutStopSec=40s`，为进程退出留出余量；调整排空时间时一并调整此值。单实例 restart 会在旧进程退出后才启动新进程，等待期间新连接需要重试。配置了 `--watch-cert` 的常规续期无需重启进程。

### 从 GitHub Release 更新（设计 U2）

将 [update-server.py](../scripts/update-server.py) 复制到已安装的 `anytls-server` 旁边并赋予执行权限。建议使用专用目录（如下例的 `/opt/anytls`），因为发布包还包含客户端、README、LICENSE 和文档。systemd 的 `ExecStart` 或现有 `start.sh` 应启动这个目录里的服务端。参数、证书和密码保留在各自的部署路径。

```bash
sudo install -m 0755 scripts/update-server.py /opt/anytls/update-server.py
/opt/anytls/update-server.py --check
sudo /opt/anytls/update-server.py
```

也可以从仓库直接执行 `sudo scripts/update-server.py --install-dir /opt/anytls --service anytls-server.service`。脚本每次运行检查一次；服务端选项需在升级前与新版本兼容。

脚本读取安装目录中 `anytls-server --version`，检查 `zhu/anytls-rs` 的 GitHub latest release。支持正式标签 `vX.Y.Z` 和 `custom-vX.Y.Z.N`；先比较上游版本，再按数字比较 fork 修订号，普通版本视作修订 0。本机版本相同或更高时直接退出；无法辨认版本或目录中尚未安装服务端时会报错。

脚本在目标目录加锁后检查版本，把压缩包下载到临时目录，验证随包 SHA256，再运行暂存的服务端核对版本。支持 x86_64 GNU/musl、aarch64 GNU。若主机缺少新版依赖的 glibc，检查会在替换前失败。只安装发布的二进制、LICENSE、README 和随附文档。安装目录应由管理员管理。

脚本通过 Linux procfs 核对运行中的服务端，支持直接启动和启动脚本下的子进程。已停止的 unit 若直接执行目标二进制，也可以更新并启动。已停止且使用动态包装脚本的 unit 需先按原配置启动，才能确认更新目标。

文件逐个原子替换后，脚本重启服务，并在短观察期内核对 systemd 状态和实际服务端进程。该检查覆盖进程存活，部署方可另行验证代理请求。安装或重启失败时恢复旧文件和权限、移除本次新增项，并恢复服务原来的运行或停止状态。恢复失败或上次更新被强制中断时，脚本会报告保留的备份目录，供管理员恢复后再运行。

### 4. Let's Encrypt 集成

```bash
# certbot 续期钩子
# /etc/letsencrypt/renewal-hooks/deploy/anytls-reload.sh

#!/bin/bash
DOMAIN="example.com"
CERT_DIR="/etc/letsencrypt/live/$DOMAIN"
ANYTLS_CERT_DIR="/etc/anytls/certs"

# 复制新证书
cp "$CERT_DIR/fullchain.pem" "$ANYTLS_CERT_DIR/server.pem"
cp "$CERT_DIR/privkey.pem" "$ANYTLS_CERT_DIR/server-key.pem"

# 设置权限
chmod 600 "$ANYTLS_CERT_DIR/server-key.pem"
chmod 644 "$ANYTLS_CERT_DIR/server.pem"
chown anytls:anytls "$ANYTLS_CERT_DIR"/*.pem

echo "Certificate copied, AnyTLS will auto-reload"
```

设置权限：
```bash
chmod +x /etc/letsencrypt/renewal-hooks/deploy/anytls-reload.sh
```

测试续期：
```bash
sudo certbot renew --dry-run
```

## 故障排查

### 问题 1: 证书重载失败

**症状**: 日志显示 "Failed to reload certificate"

**原因**: 
- 证书文件格式错误
- 私钥与证书不匹配
- 文件权限问题
- 证书已过期

**解决方法**:
```bash
# 1. 验证证书格式
openssl x509 -in cert.pem -text -noout

# 2. 验证私钥格式
openssl rsa -in key.pem -check

# 3. 验证证书和私钥是否匹配
openssl x509 -noout -modulus -in cert.pem | openssl md5
openssl rsa -noout -modulus -in key.pem | openssl md5
# 输出的 MD5 值应该相同

# 4. 检查文件权限
ls -l cert.pem key.pem
```

### 问题 2: 文件监控不工作

**症状**: 更新证书文件后没有自动重载

**原因**:
- 没有启用 `--watch-cert` 参数
- 文件系统不支持 inotify（某些网络文件系统）
- 续期工具更新的路径与服务端读取的路径不同

**解决方法**:
```bash
# 1. 确保使用了 --watch-cert
anytls-server -p password --cert cert.pem --key key.pem --watch-cert

# 2. 检查配置路径是否指向更新后的文件，以及服务账号是否可读
sudo -u anytls openssl x509 -in cert.pem -noout -serial -enddate
sudo -u anytls test -r key.pem

# 3. 查看详细日志
RUST_LOG=debug anytls-server --watch-cert ...
```

### 问题 3: 证书过期警告

**症状**: 日志显示 "Certificate expiring in X days"

**解决方法**:
```bash
# 1. 检查证书有效期
openssl x509 -in cert.pem -noout -dates

# 2. 续期证书（Let's Encrypt）
sudo certbot renew

# 3. 手动更新证书
# 将新证书复制到相应位置，AnyTLS 会自动重载
```

## 性能影响

### 资源使用
- **内存**: < 1MB (包含文件监控)
- **CPU**: < 0.1% (空闲时)
- **重载时间**: 50-200ms

### 对服务的影响
- **现有连接**: 无影响（继续使用旧证书）
- **新连接**: 立即使用新证书
- **停机时间**: 0（零停机）

## 安全建议

1. **保护私钥文件**
   ```bash
   chmod 600 /path/to/key.pem
   chown root:root /path/to/key.pem
   ```

2. **定期检查证书**
   - 设置合理的过期警告时间
   - 建立监控和告警机制
   - 定期审查证书日志

3. **备份证书**
   ```bash
   # 定期备份证书和密钥
   tar -czf certs-backup-$(date +%Y%m%d).tar.gz /etc/anytls/certs/
   ```

4. **审计日志**
   ```bash
   # 记录所有证书变更
   journalctl -u anytls-server | grep CertReloader > cert-audit.log
   ```

## 相关资源

- [设计文档](./TLS_CERT_RELOAD_DESIGN.md) - 详细的技术设计
- [API 文档](https://docs.rs/anytls-rs) - Rust API 文档
- [Let's Encrypt 文档](https://letsencrypt.org/docs/) - 证书自动续期
- [故障排查指南](./TROUBLESHOOTING.md) - 常见问题解决

## 示例代码

### Rust API 使用

```rust
use anytls_rs::util::{CertReloader, CertReloaderConfig};
use std::sync::Arc;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 配置证书重载器
    let config = CertReloaderConfig {
        cert_path: PathBuf::from("/etc/ssl/cert.pem"),
        key_path: PathBuf::from("/etc/ssl/key.pem"),
        watch_enabled: true,
        debounce_ms: 500,
        check_expiry: true,
        expiry_warning_days: 30,
    };

    // 创建证书重载器
    let reloader = Arc::new(CertReloader::new(config)?);

    // 显示当前证书信息
    reloader.show_cert_info();

    // 启动文件监控
    reloader.clone().start_watching()?;

    // 启动过期检查（每小时检查一次）
    reloader.clone().start_expiry_checker(
        tokio::time::Duration::from_secs(3600)
    );

    // 获取 TLS acceptor 用于服务器
    let acceptor = reloader.get_acceptor();

    // 使用 acceptor 接受连接...

    Ok(())
}
```

## 总结

TLS 证书热重载功能让 AnyTLS 更适合生产环境使用：

✅ **自动化**: 无需手动干预即可更新证书  
✅ **可靠**: 新证书失败时保持旧证书  
✅ **零停机**: 不影响现有连接  
✅ **易用**: 简单的命令行参数即可启用  
✅ **安全**: 证书验证和过期检查

如有问题或建议，欢迎反馈！

