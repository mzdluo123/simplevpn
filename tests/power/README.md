# QEMU 移动网络功耗实验室

用真实 Linux TCP/IP、TUN、`tunnel-cli` 和 `tunnel-server` 产生流量，再离线回放包时间线。适合回答「保活是否产生了本可避免的独立网络活动」，不能测量手机电池。见[多连接下行保活优化](DOWNLINK.md)、[论文参数和单连接对照实验](CALIBRATION.md)及[早期合成负载结果](RESULTS.md)。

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
tests/power/qemu.sh gcm > target/power/push.json
tests/power/qemu.sh gcm --direct > target/power/direct.json
tests/power/report.py target/power/{direct,push}.json
tests/power/qemu.sh gcm --link sa-edge > target/power/sa.json
tests/power/report.py target/power/sa.json
tests/power/qemu.sh gcm --link wifi > target/power/wifi.json
tests/power/qemu.sh gcm --link wifi --rtt 10 > target/power/wifi10.json
tests/power/report.py target/power/{wifi,wifi10}.json
tests/power/report.py --radio wifi-ac-rog target/power/{wifi,wifi10}.json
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
| `standby` | 纯待机，默认 3600 秒，不建应用连接、没有推送保活，窗口后验证隧道 |
| `dns` | 不缓存的不同主机名，每次发 UDP A 查询，校验事务 ID、问题、应答和地址 |
| `background` | 多个独立普通 TCP 流，熄屏后错峰发送 8 字节的应用编号和时间偏移并校验回显 |
| `push` | 目标主动下发 4 字节序号，多连接轮转，应用只读不回传 |
| `gcm` | 单连接下行，复用 GCM 对照实验的消息长度和周期，不运行 GCM 服务 |
| `chat` | 客户端在推送连接上发序号并校验回显 |
| `browse` | 亮屏，新建普通 TCP 连接，短请求后关闭 |
| `media` | 熄屏，新建连接下载 64 KiB 分段并验证长度 |
| `udp` | 用新 UDP 端口发一条报文并校验回显 |

除 `browse` 外模拟熄屏。除以下三个场景外，所有场景都保留 `--connections` 条到 5228 端口的连接（默认 1）。这是合成网络行为，不运行 Android、iOS、真实推送服务或媒体解码器。

```bash
tests/power/qemu.sh standby --link wifi > target/power/standby.json
tests/power/qemu.sh dns --link lte-becker > target/power/dns.json
tests/power/qemu.sh background --connections 4 --link sa-edge > target/power/background.json
tests/power/report.py target/power/{standby,dns,background}.json
```

- `standby` 只在窗口起止读取 CLI CPU 时间，不在窗口中轮询。隧道连接但没有应用流，`--connections` 只能为 0，不能指定 `--period`。宿主超时默认放宽为 4200 秒；例如整夜待机可用 `TIMEOUT=30000 tests/power/qemu.sh standby --duration 28800`。没有采样前帧时 `prior_s` 为 `null`，不推算登录残留的射频尾部。零帧不等于整机零耗电。
- `dns` 默认没有推送连接，可用 `--connections` 叠加。默认 45 秒一次，窗口为两个周期加 10 秒，便于观察查询后约 30 秒的 DNS 空闲关闭及下次重建。可缩短周期测复用。隧道内使用虚拟 DNS 和服务端 TCP 解析器；`--direct` 直接查询中间盒上的 UDP 解析器，两者返回同一个实验地址。
- `background` 的 `--connections` 是应用流数量（默认 3，范围 2～32），使用端口 7 而非豁免小包等待的推送端口。每轮在 600 ms 内均匀错开发送，独立等待回显。`app_sends` 为 `[相对秒数, 从零开始的应用编号]`，与 `latency_ms` 一一对应。周期至少比保活间隔短 2 秒，窗口剩余不足 2 秒不启动新一轮。短周期可测连续流量，长周期可测熄屏批处理。

- `gcm` 默认 `--size 512 --period 60 --duration 135`。长度可选 1、512、1024 字节，周期可选 60、480、720 秒，未指定时长时取两个周期加 15 秒。长周期需设置 `TIMEOUT`，例如 `TIMEOUT=1800 tests/power/qemu.sh gcm --period 720`。
- 其他负载默认 `--duration 39 --period 8`。都是客户机真实秒数，第一个事件在一个周期后，窗口右端点不发送；TCP 定时器不加速。
- `--ping 40`：服务端保活间隔（秒），取部署模板初始值。中间盒静默上限比它长 8 秒，这是可控实验假设，不是运营商测量。
- `--link lte-becker`（默认）或 `--link sa-edge`：分别模拟非对称 LTE、低延迟 5G SA。单独传 `--rtt 40` 则使用自定义蜂窝链路，两端出口各加一半指定延迟（毫秒）。
- `--link wifi`：CLI 使用 Wi-Fi 网络类型，默认按论文中经过家庭路由器至远端服务器的约 60 ms RTT 校准。可加 `--rtt 10` 指定两端各加 5 ms，仍使用 Wi-Fi 网络类型和功耗模型。这是低延迟对照，并非 Wi-Fi 6/7 的测量值。
- `--loss 0` 为每方向独立随机丢包百分数；非零时跳过整形后的探测。随机抖动和丢包实验需重复。

## 读报告

`frames` 每项为 `[相对秒数, 有符号帧长]`，正数上行、负数下行。AF_PACKET 记录 IPv4，包括 TCP 控制包，不保存载荷。时间来自内核收包时间戳，veth 分段合并会影响帧数，不能换算成物理无线帧数。`latency_ms` 是从应用触发到接收完成的时长，推送为单向，回显为往返。P95 使用最近秩；`cpu_ms` 是客户机内 CLI 进程用户态和内核态之和，直连没有此进程。TCG 与时钟粒度会影响这些值。

```bash
tests/power/report.py --tail 10 --mw 400 --mj 100 target/power/{direct,push}.json
```

`report.py` 为 LTE、SA、Wi-Fi 分别选择 `lte-huang`、`nr-ding`、`wifi-huang`。可用 `--radio wifi-huang` 等参数对现有轨迹换模型，不会改变实际采集时的网络类型或延迟。自定义蜂窝链路和旧轨迹默认用 `synthetic`。传入 `--tail`、`--mw` 或 `--mj` 也会选择合成模型（未指定的值取 2 秒、400 mW、100 mJ）；不能和论文模型混用。

Wi-Fi 默认用熄屏 HTC 的信标、激活和尾部参数。另可用 `--radio wifi-ac-rog` 检查 802.11ac 的 200 ms 休眠超时；该研究未给出激活成本，因此输出 `tail_only_mWh`（仅尾部），不与默认模型的 `model_mWh` 混算。见[论文出处与适用边界](CALIBRATION.md)。

每帧刷新尾部，截到采样终点，重叠窗口不重复计时。`prior_s` 为开窗前最后一帧相对时间，继承剩余尾部，不重算激活；没有该字段的旧轨迹假设开窗时空闲。`bursts` 是窗口内新激活次数，`tail_s` 是尾部时间并集。合成模型的增量为 `(tail_s × mW + bursts × mJ) / 3600` mWh。所有模型均不包含数据传输本身、基带状态对时延的反馈、屏幕或电池曲线，不适合估算大流量场景的总能耗。
