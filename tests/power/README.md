# QEMU 移动网络功耗实验室

用真实 Linux TCP/IP、TUN、`tunnel-cli` 和 `tunnel-server` 产生流量，再离线回放包时间线。适合回答「保活是否产生了本可避免的独立网络活动」，不能测量手机电池。见[推送实验结果和原始轨迹](RESULTS.md)。

## 在 Debian 13 amd64 上运行

从仓库根目录执行。需要项目支持的 Rust 工具链。仅安装依赖需要 sudo；下载的内核只解包，不安装、不更换宿主机内核。使用可信的本机构建产物，启动脚本用 `ldd` 收集动态库。

```bash
sudo apt-get install --no-install-recommends qemu-system-x86 busybox-static cpio iproute2 python3 xz-utils
mkdir -p target/power
(
  cd target/power
  apt-get download "$(LC_ALL=C apt-cache depends linux-image-cloud-amd64 | awk '/Depends: linux-image/{print $2;exit}')"
  dpkg-deb -x linux-image-*.deb kernel
)
cargo build --locked --release -p tunnel-server -p tunnel-cli
tests/power/qemu.sh push > target/power/push.json
tests/power/qemu.sh push --direct > target/power/direct.json
tests/power/report.py target/power/{direct,push}.json
```

每次启动一个无网卡、无硬盘的 x86_64 虚拟机，使用 TCG，不需要 KVM 或手机。`qemu.sh` 将 Python 标准库、程序、网络工具、内核模块和测试代码打包为临时 initramfs。客户机通过串口输出，宿主机标准输出只有一条 JSON；断言失败、超时、丢失抓包或没有结果时返回非零。`KERNEL_DIR` 指向解包目录，`BIN_DIR` 指向含两个可执行文件的目录，`TIMEOUT` 是宿主机秒数（默认 240）。长实验要给启动、登录和 TCG 调度留余量。不同版本内核请使用不同的空目录。

## 网络和负载

复用 [E2E 的网络命名空间](../e2e/run.py)。地址仅存在于客户机内，负载不访问公网。

```text
应用 → cli/tun0 → Rust 核心 → cli/tombox ⇄ mbox → srv → inet
                                  ↑           ↑
                              双向抓包     Upgrade、空闲断开
```

`--direct` 通过同一组 veth 和 IP 转发到达目标，绕过 TUN、应用层中间盒和 VPN。握手和初次回显完成后等待 0.5 秒再采样；窗口结束后逐条验证原 TCP 连接仍能收发。每次运行重新登录，独立于上次的会话和计时器。

| 场景 | 每个周期的操作 |
|---|---|
| `idle` | 只保持推送连接，不发应用数据 |
| `push` | 目标主动下发 4 字节序号，多连接轮转，应用只读不回传 |
| `chat` | 客户端在推送连接上发序号并校验回显 |
| `browse` | 亮屏，新建普通 TCP 连接，短请求后关闭 |
| `media` | 熄屏，新建连接下载 64 KiB 分段并验证长度 |
| `udp` | 用新 UDP 端口发一条报文并校验回显 |

除 `browse` 外模拟熄屏。所有场景都保留 `--connections` 条到 5228 端口的连接（默认 1）。这是合成网络行为，不运行 Android、iOS、真实推送服务或媒体解码器。

- `--duration 39 --period 8`：客户机真实秒数，第一个事件在第 8 秒，窗口右端点不发送；TCP 定时器不加速。
- `--ping 12`：服务端保活间隔（秒），中间盒静默上限比它长 8 秒；部署模板初始值是 40 秒。
- `--rtt 40 --loss 0`：两端出口各加一半往返延迟（毫秒），各自独立随机丢包（百分数）。丢包实验需重复，不能假设两次丢包顺序相同。

## 读报告

`frames` 每项为 `[相对秒数, 有符号帧长]`，正数上行、负数下行。AF_PACKET 记录 IPv4，包括 TCP 控制包，不保存载荷。时间来自内核收包时间戳，veth 分段合并会影响帧数，不能换算成物理无线帧数。`latency_ms` 是从应用触发到接收完成的时长，推送为单向，回显为往返。P95 使用最近秩；`cpu_ms` 是客户机内 CLI 进程用户态和内核态之和，直连没有此进程。TCG 与时钟粒度会影响这些值。

```bash
tests/power/report.py --tail 10 --mw 400 --mj 100 target/power/{direct,push}.json
```

假设采样起点为空闲，每帧开启一个 `--tail` 秒的窗口，截到采样终点，重叠窗口合并。`bursts` 是独立激活次数，`tail_s` 是窗口并集长度。估算高于空闲的能量为 `(tail_s × mW + bursts × mJ) / 3600` mWh。默认 2 秒、400 mW、100 mJ 都是假设；改变它们无需再启动 QEMU。模型没有基带状态反馈、传输速率功耗、屏幕或电池曲线。优先比较帧时间线和业务交付，再看不同尾长下的结论是否一致。
