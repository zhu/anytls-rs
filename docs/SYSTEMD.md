# 用 anytls-server-systemd 管理便携安装

需要 Linux、systemd 249 或更新版本、Python 3.10+ 和管理员权限。每台主机只安装一组托管单元。本文使用 `/data/anytls`，命令行工具默认以解压目录为安装根目录。维护其他目录时把 `--install-dir /实际路径` 放在子命令前。

平滑切换使用 `sudo /data/anytls/anytls-server-systemd restart`。执行 `systemctl restart anytls-managed.service` 仍会先停后启。以前安装的 `anytls-server.service` 也不会自动获得平滑重启能力。保留单实例部署时请看[原有部署方式](TLS_CERT_RELOAD_GUIDE.md#linux-安装与-systemd)。

## 首次安装

先校验 Linux 发布包的来源和对应 SHA-256 文件。确保安装目录、所有上级目录、发布包和管理脚本仅受可信管理员控制。用 root 持有这些目录和文件，禁止组和其他用户写入。校验下载文件后，可用 `sudo install -d -m 0755 /data/anytls` 创建新目录，用 `sudo tar --no-same-owner -xzf "$ARCHIVE" -C /data/anytls` 解压。首次安装前，目录内可以放置解压后的程序和文档。已有服务请先阅读下面的接管说明，避免覆盖原程序和配置。

```sh
cd /data/anytls
sudo ./anytls-server-systemd install --listen 0.0.0.0:8443 \
    --password-file /root/anytls-initial-password \
    --cert /etc/letsencrypt/live/example.org/fullchain.pem \
    --key /etc/letsencrypt/live/example.org/privkey.pem --grant-acl
sudo ./anytls-server-systemd enable
sudo ./anytls-server-systemd start
sudo ./anytls-server-systemd status
```

输入密码文件由 root 持有，权限 0600。使用专用服务账号 `anytls`，端口由 systemd 绑定。省略证书和私钥时使用服务端生成的自签名证书。客户端若固定证书，请配置稳定的外部证书。示例显式授权读取共享证书，需要安装 ACL 工具。若已有授权组，请将 `--grant-acl` 换成 `--supplementary-group 组名`。如果服务账号本来就能读取证书和私钥，省去这两个选项。指定 `--group` 后，若还需账号原主组的权限，请用 `--supplementary-group` 显式添加，或由系统组成员配置授予。

安装路径支持空格、中文和百分号。systemd 会把环境文件路径当作通配模式，安装器会在写入前拒绝含 `*`、`?`、`[`、`]` 或反斜杠的环境文件路径。默认环境文件为安装根目录下的 `server.env`，因此安装目录也受此限制。

需要调整每个服务进程的文件描述符上限时，在 `install` 中指定 `--limit-nofile 1048576`。该值不能超过内核的 `fs.nr_open`，省略时沿用 systemd 默认值。其他服务端参数放在 `--` 后，例如在上述安装命令末尾追加 `--limit-nofile 1048576 -- --max-streams 65536 --watch-cert`。原有 `--server-arg` 仍可重复使用，排在 `--` 后的参数之前。监听地址、密码、证书和指标套接字由安装器管理。安装器不会给 worker 添加网络管理或低端口绑定能力。

若监听指定的非回环 IP，systemd 可在地址分配前先绑定端口。服务启动时等待网络就绪，随后最多等 60 秒让该地址在本机可用。超时后应检查地址配置，修复后重新执行 `start`。通配地址和回环地址跳过这一步。

安装后 `current` 指向 `releases/<版本>`。根目录中的 `anytls-server-systemd`、`anytls-server`、`anytls-client` 经由 `current` 指向该版本。配置和密码保留在版本目录外。systemd 启动实例时使用指定版本的二进制、服务账号和工作目录，通过 `LoadCredential` 读取安装根下的 `password`。不要覆盖解压到已托管的安装根或版本目录，也不要将旧更新器、旧 timer 或 cron 任务指向这些目录。

### 现有平铺部署

将新版解压到**另一个可信目录**，例如 `/data/anytls-package`。保留旧程序、密码、证书和 unit，核对 `systemctl cat anytls-server.service`、实际工作目录、监听地址、配置和外部监控。先停止旧更新任务。第一次把原服务自行绑定的端口交给 systemd 需要维护窗口。

```sh
cd /data/anytls-package
sudo ./anytls-server-systemd --install-dir /data/anytls check
sudo ./anytls-server-systemd --install-dir /data/anytls adopt --service anytls-server.service --grant-acl
```

自动接管支持仓库示例中的直接启动形式。检查和接管都能用 `--service` 指定原单元。工具从该单元读取 EnvironmentFile、工作目录和密码凭据来源，核对运行中进程的实际参数。密码源应由 root 持有且仅 root 可读。已启动的 `LoadCredential` 服务还要核对进程实际拿到的凭据快照。若启动后改过磁盘密码，先恢复旧值，或在维护窗口内让原服务加载新密码，再接管。若密码由参数直接指向普通文件，工具只能核对该文件的当前内容，请先确认启动后未修改。`adopt --password-file 文件路径` 只能指定与原密码一致的受保护副本。无法确认原密码或副本与已有目标不一致时，工具会在停机前拒绝接管。需要更换密码时请在接管后使用 `password`。默认改用专用账号 `anytls`。共享组和 ACL 的选项与首次安装相同。服务原来未运行时，接管后也不会自动启动。

旧程序、unit 和环境文件的备份位于 `adoption-backups/adopt-*/`，仅 root 能进入。工具用硬链接保留旧程序的原文件、属主、属组和权限。文件系统必须支持同一文件系统内的硬链接，维护期间不要同时修改旧部署或备份。接管保留原环境文件，服务端启动参数在接管时写入 `managed.json` 并用于生成单元。以后只修改环境文件的 `ANYTLS_ARGS` 不会生效。原服务会停用，接管失败时工具尝试恢复旧入口和启用状态。已创建的服务账号、显式授予的 ACL 和已暂存的版本可能保留。

遇到包装脚本、额外 drop-in 或无法还原的参数时，应保留原服务并核对差异。旧版尚未支持托管协议，首次接管前的程序不能通过 `rollback` 热切换。新实例指标路径为 `/run/anytls-<实例 ID>/metrics.sock`，需要同步调整依赖固定路径的采集器。

## 切换与排空

```sh
cd /data/anytls
sudo ./anytls-server-systemd restart
sudo ./anytls-server-systemd restart --timeout 4h
sudo ./anytls-server-systemd restart --timeout infinity
sudo ./anytls-server-systemd status
sudo ./anytls-server-systemd metric
sudo ./anytls-server-systemd log -f
```

每次重启只执行上述三个 restart 示例中的一个。管理工具提交独立的 systemd 作业。新实例就绪后，旧实例停止接收新 TCP 连接，候选实例试接入并通过本地 TLS 握手和指标检查，随后完成提交。命令返回时旧连接可能仍在传输。交接时待接入连接受监听队列容量和客户端超时限制。候选在试接入期间崩溃会丢失它已接收的连接。

旧实例从退役开始默认最多运行 1 小时，最后一条连接结束即可退出。持续流量和后续重启均不会延长截止时间。到期会强制断开剩余连接。`infinity` 允许无限期等待，可能积累多代进程及其各自的资源占用。检查状态后可用 `terminate <实例 ID>` 结束一个已退役的实例。

边界是 TCP 接入时刻。原有 TLS 会话仍可建立新的 AnyTLS 逻辑流，正在握手的连接也可能继续按旧密码认证。执行 `password` 以无回显方式保存下次启动使用的密码，或用 `password --stdin` 从标准输入读取。保存后单独执行 `restart`。若要求立即撤销旧授权，应先 `stop` 并确认所有实例退出，更新密码后再 `start`，这会中断现有业务。整组 `stop` 会在等待旧流排空前关闭监听。命令派发和等待其他管理操作释放安装锁期间，端口仍可能短暂接受连接。普通停机仍按服务端的 `--drain-timeout` 处理，默认 30 秒。

`enable` 和 `disable` 控制开机启动，`start` 和 `stop` 控制当前运行状态。检查故障时先看 `status` 和 `log`。如果在役实例退出，恢复作业会检查实际角色，必要时从已提交版本重建。反复崩溃会触发限流。若管理工具损坏，可用 `journalctl -u 'anytls-*.service'` 和 `systemctl status anytls-managed.service anytls-managed.socket` 排查。不要手动启动实例模板或改动运行中的 `current`。

如需移除托管单元，请依次执行 `stop`、`disable`、`uninstall`。卸载保留密码、配置、版本目录、`current`、账号和 ACL。卸载不会自动恢复旧部署。若配置损坏导致管理命令不可用，可直接执行 `sudo systemctl stop anytls-managed.service anytls-managed.socket`，再确认没有残余实例。

## 共享证书与续期

证书和私钥由其他服务维护时，使用专用共享组或由证书发布方维护 ACL。管理器按实际服务身份核对访问权限和握手所需的叶证书。已授权的路径可以由非 root 用户持有，不要对这些路径使用 `--grant-acl`。显式授权要求路径上的目录、每一跳软链接和目标文件由 root 持有，目录和普通文件不可由组或其他用户写入。授权期间请勿并发改动路径。

证书和私钥的配置路径不能含 `..`，软链接内部可以使用相对路径。轮换后，新文件可能没有旧 ACL。仅在上述 root 持有的路径上使用以下授权示例。使用 Certbot 时可将以下命令放进对应域名的 deploy hook，限定到正确的 `RENEWED_LINEAGE`，以 root 执行。需要 ACL 工具的发行版请安装 `acl` 包。

```sh
#!/bin/sh
set -eu
[ "$RENEWED_LINEAGE" = /etc/letsencrypt/live/example.org ] || exit 0
exec /data/anytls/anytls-server-systemd cert --grant-acl --reload
```

授权操作检查访问掩码。如果增加读权限或目录遍历权限会使其他账号获得原来被屏蔽的权限，工具会拒绝修改该项。请管理员先核对共享权限。若使用共享组且权限已由续期工具维护，钩子只需运行 `anytls-server-systemd reload`。在役进程须先确认本次证书和私钥已加载，工具再检查新 TLS 握手返回的叶证书是否与配置文件一致。即使叶证书未变，私钥不匹配也会报错，进程仍可使用先前的证书。检查失败时核对权限、证书有效期、私钥匹配和日志。还需按其他服务各自的方式重载，确认它们仍能读取共享证书。

若服务启用了 `--watch-cert`，监控证书和私钥需要能读取并遍历入口及实际文件所在的目录，这也允许服务账号列出目录中的其他文件名。其他上级目录只需遍历权限。轮换产生新目录时也要检查这些权限。仅在明确指定 `--grant-acl` 时工具才会补充授权。如果日志中出现监控新目录失败的警告，补齐权限后执行平滑重启以重新建立监控。手动重载成功只能确认当前证书已更新。

## 升级、回滚与清理

```sh
sudo ./anytls-server-systemd update
sudo ./anytls-server-systemd rollback --timeout 4h
sudo ./anytls-server-systemd prune
sudo ./anytls-server-systemd prune --keep 3 --apply
```

升级和回滚要求管理单元处于 active 状态，正常运行时使用同一套平滑交接。目标版本会在暂停原实例前核对全部托管单元，文件内容不匹配时拒绝交接，包括仅修改了注释的情况。回滚只切换程序版本，保留当前配置、密码和外部证书。

若前一次交接中断，`rollback` 会先让 systemd 恢复接入，完成后再核对回滚目标。此时如果终端断开，已提交的恢复作业会继续执行，回滚本身可能尚未提交。重新连接后先用 `status` 确认当前版本和接入状态。

如果当前版本无法再启动，且 `anytls-managed.service` 仍为 active，可直接回滚到上一成功版本。若管理入口本身已损坏，从已知的上一成功版本目录运行 `sudo /data/anytls/releases/版本号/anytls-server-systemd rollback`。回滚作业及其中断恢复都使用该版本的工具。工具会核对当前指向、版本记录和目标运行文件。历史不一致或服务正在停机时不会强行切换。

首次安装或升级在版本目录就位后、登记前中断时，可分别重试原 `install` 或 `update` 命令。请保留同一份已核验的安装包。工具仅当已有目录与完整发布包匹配时才补登记，不会覆盖已有密码。文档改动不影响启动，但会阻止自动删除该版本。三个程序入口随版本一起切换，任一程序被改动都会阻止启动该版本。

升级成功后自动保留最近成功启用的 3 个不同版本，回滚目标移到最前，同版重启不占名额。额外保护当前版本、上一可回滚版本、在用或仍有管理命令引用的版本，即使 `--keep 1` 也可能保留多版。清理只处理已登记、内容未变的版本目录。排空结束不会触发删除，下一次升级或手动清理再回收。单独执行 `prune` 只预览，加 `--apply` 才重新核对并删除。

## 在一次性测试虚拟机中验证

使用干净、独占的 Linux systemd 虚拟机，解压待测包到 `/data/anytls`。以 root 执行以下步骤。测试会结束在役进程、修改测试密码并反复启停服务，检查崩溃恢复、交接前后的认证、新连接归属、旧流双向传输、12 秒退役期限和停机期间的端口关闭。禁止在生产环境执行。

```sh
cd /data/anytls
(umask 077 && printf '%s\n' vm-test > /root/input)
./anytls-server-systemd install --listen 127.0.0.1:18443 --password-file /root/input -- --handshake-timeout 60
python3 /path/to/repo/tests/systemd_smoke.py --disposable-vm
```
