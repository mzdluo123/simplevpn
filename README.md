# SimpleVPN

一套省电优先的隧道 VPN：Android、iOS、macOS、Windows 客户端，Linux、macOS 和 Windows 的命令行客户端，加一个 Linux 服务器。界面用 Flutter，核心和服务器用 Rust。

它为这样的网络设计：只放行 TCP，中间盒要求 HTTP Upgrade。设备的全部流量都进隧道，用户只需要用户名和密码。

> [!WARNING]
> 分帧和认证代码没有经过安全审计。Windows、iOS 和 macOS 的系统层还没有在真实设备上跑过，见[当前状态](#当前状态)。

## 特点

- **省电**：TCP 在设备本地终结，内层 ACK 和 keepalive 不占用射频。没有数据时核心不轮询；保活由服务器统一发起，多条连接只唤醒一次。
- **加密**：`Noise_IK_25519_AESGCM_SHA256`，由 [snow](https://github.com/mcginty/snow) 实现。2 分钟内的新连接共用一次握手的密钥。
- **低延迟**：目标地址和首批数据随 Upgrade 请求发出，TCP 建立后一个往返就能收到首字节。查询域名时预建 TCP，再省一个往返。
- **真实 DNS**：不用 Fake-IP，所有查询共用一条连接。
- **设备密钥**：私钥在设备上生成，从不上传；密码只在登录时使用一次，不保存。
- **多个服务器**：客户端可以保存多个服务器，每个使用独立的账号和设备密钥，随时切换；同一时间只连接一个。
- **集中配置**：入口、Host 和各项参数由服务器下发。客户端先验证新配置，不能用就保留上一份。

## 工作原理

```mermaid
flowchart LR
    App[应用] -->|IP 包| Tun[虚拟网卡]
    Tun --> Core[Rust 核心]
    Core -->|HTTP Upgrade 后为密文| Box[中间盒]
    Box --> Server[Linux 服务器]
    Server --> Target[目标网站]
    Server --> DNS[本机 Unbound]
```

| 流量 | 处理方式 |
| --- | --- |
| TCP | 在本地完成握手，每条连接对应一条外层连接 |
| UDP | 每个本地端口对应一条外层连接，服务器使用固定的出口端口，支持打洞 |
| DNS | 发往 `198.18.0.2` 的查询共用一条外层连接，由服务器解析 |
| QUIC（UDP 443） | 默认拒绝，浏览器会退回 TCP |

## 当前状态

| 部分 | 已验证 | 未验证 |
| --- | --- | --- |
| 核心、服务器 | 单元测试和端到端测试；在 Debian 12 容器中安装和运行 | 真实的中间盒和运营商网络 |
| Android | 模拟器：登录、上网、换网、关闭界面后继续运行、升级后自动重连、吊销、退出登录 | 真机耗电、Doze 下的推送、“屏蔽未使用 VPN 的连接” |
| Windows | 编译、单元测试、界面与服务的通信、安装脚本编译 | Wintun、路由、WFP 规则、睡眠唤醒、实际安装 |
| 命令行 | Linux：端到端测试，包括路由、DNS、换网和崩溃后恢复；macOS：编译、登录 | systemd-resolved；macOS 上的 `up`（utun、路由、DNS） |
| iOS、macOS | Xcode 编译（未签名）、应用启动；在 macOS 和 iOS 模拟器上，核心与真实服务器的通信 | 签名、网络扩展、路由、在设备上运行 |

## 部署服务器

需要一台 Debian 或 Ubuntu 服务器。在开发机上构建静态程序（没有 `musl-gcc` 时使用 Docker）：

```bash
scripts/build-server.sh        # 生成 dist/tunnel-server
```

把仓库和 `dist/tunnel-server` 放到服务器上，然后：

```bash
sudo deploy/install.sh dist/tunnel-server   # 安装程序、Unbound、systemd 服务和系统参数
sudo vi /etc/tunnel/client.json             # 填入口的 IP 或域名、端口、Host，以及上一步输出的公钥
sudo tunnel-server config publish           # 检查配置并发布
sudo tunnel-server user add alice           # 创建账号
sudo tunnel-server bootstrap                # 输出引导链接和二维码，交给用户
```

再次运行 `install.sh` 即可升级，已有的配置和密钥会保留。

服务器默认监听 `9443` 端口，由中间盒把入口流量转发过来。如果服务器无法经公网地址访问自己，用
`config publish --force` 跳过连通性检查。

入口地址可以是 IP 或域名。公网 IP 会变时（例如家庭宽带）用域名配合 DDNS：客户端一直使用解析到的地址，连接失败或换网后才重新解析。旧版客户端只接受 IP，要先更新客户端，再发布域名。

### IPv6

入口和出口独立。用户可以通过 IPv4 入口访问 IPv6 网站，也可以通过 IPv6 入口访问 IPv4 网站。

- **入口**：新安装的 `server.toml` 使用 `listen = "[::]:9443"`，同时监听 IPv4 和 IPv6；内核不支持 IPv6 时回退到 IPv4。升级不会改动原来的 `0.0.0.0:9443`（仅 IPv4）。开启双栈前检查 IPv6 防火墙规则。如果入口是中间盒，域名的 AAAA 记录应指向能接收 IPv6 的中间盒。
- **域名选路**：客户端优先尝试 IPv6，不通时快速尝试 IPv4，记住先连通的地址。换网或连接失败后重新解析。`client.json` 中的 IPv6 地址直接写成 `"address": "2001:db8::1"`，端口另填。
- **出口**：确认服务器能访问 IPv6 网站后，在 `/etc/tunnel/server.toml` 中设置 `ipv6 = true`，执行 `sudo systemctl restart tunnel-server`。服务器自动更新已发布配置，不需要再运行 `config publish`。旧 `client.json` 中的 `ipv6` 不再生效。默认关闭时，隧道拒绝 IPv6 目标，AAAA 查询返回空记录。
- **优先 IPv4**：出口开启后，域名有 IPv4 地址时只返回 IPv4，AAAA 和 HTTPS 记录返回空；只有 IPv6 的域名照常返回 IPv6。应用自带加密 DNS 或直接连接 IPv6 地址时不受影响。

### 管理命令

| 命令 | 作用 |
| --- | --- |
| `user add`、`passwd`、`limit`、`remove`、`list` | 管理账号；`passwd --revoke-devices` 同时吊销全部设备 |
| `device list <用户>`、`device revoke <设备 ID>` | 查看和吊销设备，吊销后立即断开 |
| `config publish`、`config show` | 发布和查看下发给客户端的配置 |
| `bootstrap` | 输出引导链接和二维码；`--address <域名或 IP>` 替换链接里的入口地址，不影响已发布的配置 |
| `keygen` | 生成服务器私钥，不会覆盖已有文件 |
| `backup` | 把数据库的一致副本写到标准输出 |

### 配置文件

| 文件 | 内容 |
| --- | --- |
| [`/etc/tunnel/server.toml`](deploy/server.toml) | 监听地址、密钥、解析器、默认保活间隔、固定发送速率、允许访问的内网网段、SOCKS5 出口；修改后要重启服务 |
| [`/etc/tunnel/client.json`](deploy/client.json) | 下发给客户端的配置，修改后要运行 `config publish` |

`client.json` 的字段：

| 字段 | 默认值 | 含义 |
| --- | --- | --- |
| `endpoints` | 必填 | 入口列表，按顺序尝试；`address` 是 IP 或域名；`host` 只是 HTTP 头，可以与地址不同 |
| `block_quic` | `true` | 是否拒绝 QUIC |
| `keep_ports` | 5223、5228–5230 | 始终保活的目标端口，用于推送 |
| `window_kb` | 256 / 1024 | 接收窗口的初始值和上限；高延迟网络可以提高上限 |
| `min_app_version` | `1.0.0` | 低于此版本时提示更新 |
| `preconnect` | `3` | 亮屏时，每次查询域名预建一条 TCP 连接；这是未使用的连接数上限，最多 8，`0` 表示关闭 |

### 固定速率发送（tcp-brutal）

服务器默认用 BBR。线路丢包严重、又知道用户的实际带宽时，可以改用 [tcp-brutal](https://github.com/HyNetworks/tcp-brutal) 按固定速率发送。它是第三方内核模块，要求 Linux 5.10 以上，不能装在共享宿主机内核的容器里：

```bash
bash <(curl -fsSL https://tcp.hy2.sh/)      # 安装模块，并设置开机加载
sudo vi /etc/tunnel/server.toml             # 设置 brutal_mbps
sudo systemctl restart tunnel-server
journalctl -u tunnel-server | grep brutal   # 应显示 tcp-brutal 2.x
```

```toml
brutal_mbps = { wifi = 200, cellular = 50 }
```

- 单位是 Mbit/s，指每台设备的下载总速率，由它的所有连接共享。上传由客户端发送，不受影响。
- `wifi` 也用于有线等其他网络。没写的网络继续用系统的拥塞控制；蜂窝带宽变化大，可以不写。
- 所有设备使用同样的数值。应按最慢的用户填写，超过实际带宽只会增加丢包。
- 中间盒如果会终结 TCP，速率只作用于服务器到中间盒这一段。
- 只支持 v2，v1 无法让多条连接共享速率。模块没有加载或版本过低时，服务器会记录错误并继续用系统的拥塞控制；装好模块后要重启服务。
- 用 `brutalctl` 设置的锁定规则优先于这里的速率。

### 经 SOCKS5 代理出网

默认由服务器直接连接目标。要改用代理的出口，在 `/etc/tunnel/server.toml` 的**末尾**加上下面这段，然后重启服务。客户端不用改动。

```toml
[socks5]
address = "127.0.0.1:1080"   # IP 或域名，加端口
username = "name"            # 代理不需要密码时，两项都不写
password = "secret"
udp = true                   # 默认 true
dns = true                   # 默认 false
```

- TCP 都走代理。代理连不上时，连接失败，不会改为直连。
- UDP 在代理支持 `UDP ASSOCIATE` 时走代理。代理拒绝 UDP 或 `udp = false` 时**直连，目标会看到服务器的 IP**。
- `dns = true` 时经代理连接 `resolver`，要把它改成支持 TCP 的公共解析器，例如 `resolver = "1.1.1.1:53"`。`false` 时由服务器直接连接。
- `allow_networks` 里的网段始终直连。
- 用户名和密码以明文发给代理。代理不在本机时，应经可信网络连接。
- 启动时会检查代理，结果用 `journalctl -u tunnel-server | grep socks5` 查看。运行中连不上代理时，定期统计里的失败类型是 `NotConnected`。

### 更换服务器密钥

1. 把旧密钥改名，并写入 `server.toml` 的 `old_private_key_files`。
2. 运行 `tunnel-server keygen`，然后重启服务。
3. 发布同时包含新旧公钥的两个入口。
4. 等设备都更新后，删除旧入口和旧密钥。

### 备份

私钥丢失后，所有设备都要重新导入引导配置，所以要定期备份。先安装 `age` 并创建目录
`/var/backups/tunnel`，再把接收者写入 `/etc/tunnel/backup.env`：

```bash
TUNNEL_BACKUP_RECIPIENT=age1…
```

然后运行 `sudo systemctl enable --now tunnel-backup.timer`，每天会生成一份加密备份，保留 30 天。

## 构建客户端

想让用户免去扫码，就在构建前把 `bootstrap` 输出的链接写入 `app/assets/bootstrap.txt`。文件为空时，登录页会先请用户扫码、输入或粘贴链接。导入后可以给服务器起名，留空时显示入口地址。要添加、切换、改名或删除服务器，点击主页或登录页上的服务器名称。

### Android

需要 Flutter 3.32、JDK 17–23、Android SDK 36、NDK 29.0.14206865 和 Rust：

```bash
rustup target add aarch64-linux-android x86_64-linux-android
cd app
flutter build apk --release --target-platform android-arm64,android-x64
```

Gradle 会自动编译 Rust 核心。正式发布前创建 `app/android/key.properties`，否则使用调试密钥签名：

```properties
storeFile=release.jks
storePassword=…
keyAlias=…
keyPassword=…
```

`storeFile` 相对于 `app/android`。签名密钥一定要备份，丢失后无法覆盖升级。

### Windows

需要 Rust（MSVC）、Flutter 和 Visual Studio 的 C++ 工具。安装了 Inno Setup 时会同时生成安装程序：

```powershell
scripts\build-windows.ps1 [-CertificateThumbprint <指纹>]
```

结果在 `dist\windows`。仓库要放在本地磁盘上，不能是 `\\wsl$` 之类的网络路径。

### iOS 和 macOS

需要 Mac 和付费的 Apple 开发者账号。签名、分发和首次编译要检查的事项见 [app/apple/README.md](app/apple/README.md)。

### 命令行（Windows x64）

安装包中包含 `tunnel-cli.exe`。也可以只用 Rust（MSVC）和 Visual Studio C++ 工具构建独立版，不需要 Flutter、图形客户端或后台服务：

```powershell
.\scripts\build-windows.ps1 -CliOnly
```

把 `dist\windows\cli` 中的文件一起放到只有管理员可写的受信任目录（例如 `C:\Program Files\SimpleVPN-CLI`）。程序从自身目录加载 `wintun.dll`。在同一 Windows 账户下使用 PowerShell，`up` 需要以管理员身份运行：

```powershell
$cli = 'C:\Program Files\SimpleVPN-CLI\tunnel-cli.exe'
& $cli login work   # 依次输入引导链接、用户名和密码
& $cli up work      # 按 Ctrl-C 断开
& $cli logout work  # 注销设备并删除本地配置
```

- 配置保存在 `%LOCALAPPDATA%\SimpleVPN-CLI\<名称>.dat`，由 Windows DPAPI 按当前账户加密，与图形客户端的登录信息独立。多份配置的用法见[下文](#多份配置)。
- `up` 与图形客户端共用同一个虚拟网卡，连接前请先断开另一端。防火墙会阻止其他应用绕过隧道访问外网和局域网。
- 与 Tailscale 同时运行时，防火墙会自动放行 Tailscale 虚拟网卡（物理网卡仍完全拦截，Tailscale 自身外层连接随默认路由走 SimpleVPN
  隧道）；若 Tailscale 开启了全局 DNS 覆盖（NRPT 根规则 `.`），运行期间会临时收窄为 Tailscale 自己的域名，退出或下次启动时还原。
- 自动跟随网络变化。可用 `--interface 'Wi-Fi'` 指定网卡别名，或用 `--nameserver 192.168.1.1:53` 指定解析服务器入口域名的 DNS。

### 命令行（Linux 和 macOS）

只需要 Rust。macOS 上不需要 Apple 开发者账号和签名，因为 root 可以直接创建 `utun` 接口：

```bash
cargo build --release -p tunnel-cli
cd target/release
./tunnel-cli login work     # 依次输入引导链接、用户名和密码
sudo ./tunnel-cli up work   # 全部流量进隧道，按 Ctrl-C 断开
./tunnel-cli logout work    # 从账号中移除这台设备，并删除本地配置
```

- 配置保存在 `~/.config/simplevpn/<名称>.json`，用 `sudo` 运行时也使用原用户的目录。它含有未加密的设备私钥，只有所有者能读。
- 外层连接走系统的默认网络，换网时自动跟随；用 `--interface <接口>` 固定。
- 服务器入口是域名时，`up` 直接向当前网络的 DNS 服务器查询，不经过隧道。如果系统 DNS 是本机代理（`127.0.0.1` 之类），要用
  `--nameserver <IP>:53` 指定一个。
- 与图形客户端不同，局域网设备仍然可以直接访问，更具体的路由（例如其他 VPN 的）也继续有效。
- macOS 与使用 `systemd-resolved` 的 Linux 上，其他接口或 VPN（例如 Tailscale）的全局 DNS 匹配（空域或 `~.`）在运行期间会被临时去掉，
  只保留各自具名域名，其余查询都进隧道，正常退出时还原。如果进程被强行杀死，重新连接那个 VPN 即可恢复它的 DNS 设置。
- 进程退出后，接口、路由和 DNS 设置都会消失。只有不使用 `systemd-resolved` 的 Linux 例外：DNS 写在 `/etc/resolv.conf` 里并持续监听外部改写，
  进程被强行杀死后要再运行一次 `up`，或用 `/etc/resolv.conf.simplevpn` 恢复。
- Linux 上需要 `iproute2`。

#### 多份配置

每份配置有独立的账号和设备密钥，同一时间只连接一个。

| 命令 | 作用 |
| --- | --- |
| `login [名称]` | 登录并保存，省略名称时用 `default`；加 `--overwrite` 重新登录已有的配置，链接和用户名直接回车表示不变 |
| `list` | 列出全部配置，`*` 是省略名称时使用的那份 |
| `use <名称>` | 选择省略名称时使用的配置，下次 `up` 生效；第一次登录的配置会自动选中 |
| `up [名称]`、`logout [名称]` | 连接、注销；正在连接的配置不能注销或重新登录 |

- 名称可以包含小写字母、数字、`-` 和 `_`，最长 32 个字符。
- 用 `--profile <路径>` 直接指定文件时不搜索，`login` 会覆盖该文件。
- 指定名称时，先找上述目录，再找当前目录下的同名文件。
- 省略名称时，依次使用 `use` 选中的配置、当前目录下的 `profile.json`（Windows 为 `profile.dat`，旧版本的默认位置）、仅有的一份配置。
- 在脚本中，`login` 从标准输入读取三行：引导链接、用户名、密码。

## 开发

| 目录 | 内容 |
| --- | --- |
| `crates/proto` | 握手、分帧、流控、转发，客户端和服务器共用 |
| `crates/core` | 协议栈接口、DNS、连接管理、省电策略 |
| `crates/ffi` | [C 接口](crates/ffi/include/tunnel.h)和 Android JNI |
| `crates/winsvc` | Windows 系统服务 |
| `crates/server` | Linux 服务器和管理命令 |
| `crates/cli` | Linux、macOS 和 Windows 的命令行客户端，也用来测试核心 |
| `vendor/ipstack` | 带 RST 补丁的 ipstack，改动见 [PATCH.md](vendor/ipstack/PATCH.md) |
| `app` | Flutter 界面和各平台的系统层 |
| `deploy`、`installer`、`scripts` | 部署文件、Windows 安装程序、构建脚本 |

运行测试：

```bash
cargo test --workspace
cargo build --release -p tunnel-server -p tunnel-cli
tests/e2e/run.py               # 并行运行，约 1 分钟，不需要 root；加名称只运行部分测试
(cd app && flutter test)
```

推送到 `main` 和提交 PR 时，[GitHub Actions](.github/workflows/ci.yml) 会运行这些测试，并编译所有平台。构建结果在每次运行的 Artifacts 里：服务器程序可以直接使用；APK 用临时密钥签名，不能覆盖安装正式版；Windows 安装包没有签名。

`tests/stack/run.sh` 用 Linux 内核的 TCP 检验 `vendor/ipstack`，包括吞吐、连接的各种结束方式、空闲唤醒和内存，约 30 秒，也不需要 root。

[QEMU 功耗实验室](tests/power/README.md) 在无外网的 Linux 虚拟机中模拟长时间纯待机、熄屏推送、多应用后台小包、DNS、聊天、短连接、分段下载和 UDP 请求。可用同一负载对比直连和不同版本的隧道，[按论文参数回放抓包估算射频开销](tests/power/CALIBRATION.md)，不代表真机耗电。见[多条推送连接合并保活的效果与限制](tests/power/DOWNLINK.md)。

端到端测试在独立的网络命名空间里运行真实的客户端和服务器，中间是一个只放行 Upgrade 请求、会断开空闲连接的模拟中间盒。

修改 `app/pigeons` 后要重新生成接口：

```bash
cd app
dart run pigeon --input pigeons/tunnel.dart
dart run pigeon --input pigeons/android.dart
```

### 协议要点

- 登录、配置和数据共用一个端口、一个路径和同一种握手，由消息 1 里的模式区分：`ENROLL`、`CONFIG`、`TCP`、`UDP`、`DNS`、`PROBE`。
- 登录时设备公钥来自握手本身，因此同时证明设备持有私钥。用户名和密码在握手完成后才发送，未登记的公钥只能使用 `ENROLL`。
- 会话：完整握手的密钥在 2 分钟内供新连接使用，已有连接不受期限影响。每条连接是会话里的一条流，nonce 由 32 位流编号和 32 位消息序号组成，所以不会重复。
- 沿用会话的请求带有会话 ID 和流编号。服务器对每个流编号只接受一次。它不认识会话时（例如重启后）回答 404，客户端改用完整握手重试。
- 消息 1 放在 `X-Tunnel` 头里，内容包括模式、网络类型、时间戳、目标地址和最多 2048 字节首批数据。
- 完整握手时，服务器拒绝时间相差超过 10 分钟的请求和重复的请求。客户端时钟不准时，按 404 响应的 `Date` 校正后重试。
- 所有拒绝都回答同样的 404，不透露原因。完整握手连续 3 次得到 404 后，客户端提示重新登录。
- 每帧是 2 字节长度加一条 Noise 消息，类型有 DATA、PING、PONG 和 FIN。没收到 FIN 就断开时，应用会收到 RST。
- 两个方向的初始额度都是 64 KiB，接收方归还额度时可以多给，因此窗口大小不需要协商。

### 真机验收清单

- [ ] 在诊断页分别测出 Wi-Fi 和蜂窝的空闲超时
- [ ] 与不开 VPN 对比耗电：熄屏待机 8 小时、挂着聊天软件 8 小时、看视频 1 小时、断网 1 小时
- [ ] 语音通话；连续运行 24 小时
- [ ] Android：Doze 下推送能否到达；开启“始终开启的 VPN”和“屏蔽未使用 VPN 的连接”
- [ ] iOS：200 条连接并下载大文件时内存不超过 40 MiB；推送是否延迟
- [ ] macOS：系统扩展的安装、升级和卸载；合盖唤醒
- [ ] Windows：多网卡下的 DNS 泄漏；服务崩溃后路由能否清理；睡眠唤醒

## 已知限制

- 服务器私钥泄露后，过去录下的完整握手里的目标地址和首批数据可以被解开；沿用会话的连接和其他数据不受影响。
- 会话密钥留在内存中，直到会话过期且最后一条使用它的连接关闭。期间内存泄露会波及该会话的所有连接。
- 切换网络会断开所有连接，由应用自己重连。
- 切换服务器时，VPN 会先断开再连接，其间的流量不经过隧道。
- UDP 走在 TCP 上，丢包时语音和游戏会卡顿。
- 连接期间，发往局域网设备的流量也进隧道，因此无法访问它们。

## 第三方组件

- [ipstack](https://github.com/narrowlink/ipstack)（Apache-2.0）的修改版在 `vendor/ipstack`。
- [nlohmann/json](https://github.com/nlohmann/json)（MIT）在 `app/windows/runner/third_party`。
- [Wintun](https://www.wintun.net/) 的官方签名版本由 Windows 构建脚本下载，不在仓库中。
