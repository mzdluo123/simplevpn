# 论文参数校准：链路、推送和射频分开建模

这是用公开测量值约束的**合成实验**，不是对某台手机或同一运营商的完整复刻。`qemu.sh` 控制包的产生与链路；`report.py` 只回放时间线，不把激活延迟注入 TCP。用同一轨迹更换射频模型，可区分链路变化与功耗假设的影响。

## 证据如何筛选

Wi-Fi 的两个计算模型均采用**同行评审主会论文**。先核对正式出版记录和当年会议的评审说明，再从论文原表取值。公开 PDF 用于定位表格，不以搜索摘要、DOI 本身或厂商峰值作为评审证据。

| 证据 | 可核实的评审与测量条件 | 在本实验中的用途 |
|---|---|---|
| [Huang 等，ACM MobiSys 2012，pp. 225–238](https://doi.org/10.1145/2307636.2307658) | [当年技术议程和程序委员会公开评审说明](https://www.sigmobile.org/mobisys/2012/program.php)。一台 HTC 手机，Monsoon 5 kHz，含熄屏基线。 | **主模型**：同一设备给出 Wi-Fi 激活、尾部和信标参数，可在一致基线上算增量。年代早，不外推到 Wi-Fi 6。 |
| [Aggarwal 等，IEEE INFOCOM 2021](https://doi.org/10.1109/INFOCOM42981.2021.9488763) | [主会录用名单](https://infocom2021.ieee-infocom.org/accepted-paper-list-main-conference.html)与[双盲评审规则](https://infocom2021.ieee-infocom.org/authors/paper-submission-instructions-main-conference.html)。[原文 §II、§IV-A/B、表 II](https://dspace.networks.imdea.org/bitstream/handle/20.500.12761/937/802_11ad_in_Smartphones_INFOCOM21.pdf#page=3) 的 802.11ac 对照组：亮屏，ASUS ROG，Monsoon 0.2 ms 采样，5 次平均。 | **独立敏感性模型**：只取该机 802.11ac 已关联与高功耗空闲的差值及超时。不能当作熄屏实测；未报告单独激活能量，不借用 HTC 参数。 |
| [Saha 等，IEEE WoWMoM 2016](https://doi.org/10.1109/WoWMoM.2016.7523500) | 原文对比不同手机与 802.11g/n 的休眠策略。 | **机制交叉核对**，不用来填补其他设备的功率参数。 |

其他场景分开看待：[IEEE TMC 2024](https://doi.org/10.1109/TMC.2024.3377696) 是期刊论文；[IFIP Networking 2014](https://doi.org/10.1109/IFIPNetworking.2014.6857113) 和 [CIRED 2023](https://doi.org/10.1049/icp.2023.1056) 是会议论文；[EuroS&P Workshops 2017](https://doi.org/10.1109/EuroSPW.2017.55) 仅用于构造可复现实验负载，不作为现代真实用户频率的证据。自定的 10 ms 对照路径、48 秒空闲上限和 QEMU 结果均不是论文实测值。

## 参数从哪里来

| 参数 | 实测依据 | 实验室如何使用 |
|---|---|---|
| `--link wifi` 与 `--radio wifi-huang` | [Huang 等，MobiSys 2012，§3.1.2、§4.3、表 3](https://feng-qian.github.io/paper/lte_mobisys12.pdf#page=8)：手机已关联 WRT54GL（802.11g、2.437 GHz），经 Comcast 到服务器，上下行单向延迟均约 30 ms | 每向扣除一半虚拟机空载 RTT 中位数。功率和延迟来自同一研究；不把公网 RTT 当成手机到 AP 的时延。 |
| `--link lte-becker` | [Becker 等，IFIP Networking 2014，§IV，图 2–3](https://dl.ifip.org/db/conf/networking/networking2014/BeckerRF14.pdf#page=3)：德国商用 LTE，静止终端，未饱和 UDP，单向中位数上行约 30 ms、下行约 10 ms | 固定非对称延迟。40 ms 是两方向中位数之和，不是测得的 RTT 中位数。未把上行过载时的 110 ms 当成常态。 |
| `--link sa-edge` | [Kokkoniemi-Tarkkanen 等，CIRED 2023，图 5](https://acris.aalto.fi/ws/portalfiles/portal/134080952/Paper_10352_cired2023_5G_Edge_for_Power_System_Applications_manusscript_final.pdf#page=6)：Nemo，OnePlus 9 Pro 和 Telewell 调制解调器合并统计，SA Ping RTT 均值 12.8 ms、标准差 2.5 ms | 假设两向独立同分布，分别用正态 netem 拟合前两阶矩。不是公网通用延迟，不模拟相邻包相关性、切换或长尾。 |
| `gcm` | [Kollmann 与 Beresford，IMPS 2017，§V-D](https://www.cl.cam.ac.uk/~arb33/papers/KollmannBeresford-SmartphoneTorPushNotifications-IMPS2017.pdf#page=6)：GCM 对照实验，1/512/1024 B，间隔 1/8/12 分钟，每组两小时 | 只复用应用层大小与周期。默认 512 B、60 秒，缩短观察窗口，不压缩时间。原试验为保持唤醒的 Wi-Fi 手机，本文改为熄屏蜂窝模拟。不是自然推送分布、GCM 心跳或现代 FCM 协议；不填充至论文含协议开销的 0.8 KiB。 |
| `--radio lte-huang` | [Huang 等，MobiSys 2012，表 2、3，§5.1](https://feng-qian.github.io/paper/lte_mobisys12.pdf#page=8)：HTC、Android 2.2.1、Monsoon 5 kHz，表中功率包含熄屏基线 | 历史 LTE 参考，区分短、长 DRX。不能当作当代 LTE 手机的绝对功率。 |
| `--radio nr-ding` | [Ding 等，IEEE TMC 2024，§3.2、§3.6、表 1](https://doi.org/10.1109/TMC.2024.3377696)：中国移动与中国电信中频 5G，三款 Android 手机，HTTP 下载间隔实验 | 选普通释放至 IDLE 的路径；不把论文另行提出的 INACTIVE 策略当成默认网络行为。 |

链路和功率来自不同研究，成对使用是场景选择，不是这些论文的联合测量。[Narayanan 等，SIGCOMM 2021，表 7](https://feng-qian.github.io/paper/5g_sigcomm21.pdf#page=15) 测到的 T-Mobile 和 Verizon LTE 非活动计时器分别为 5 和 10.2 秒，也不同于 Huang 的 11.576 秒。不要把某一条曲线当作所有用户的电量预测。

## 计算和验证口径

- 在 `cli` 与 `mbox` 之间用 64 B UDP 回显，跳过首包后测 100 次。LTE 每向扣除一半空载 RTT 中位数。SA 每向均值取 `(12.8 − 空载均值)/2`，标准差取 `sqrt((2.5² − 空载方差)/2)`，单位 ms。无法满足时终止。整形后重复探测，记录 `network.baseline`、`network.observed` 及注入参数。探测不经过 VPN、不进入功耗窗口。默认不捏造丢包率；指定丢包时不做第二轮探测。
- LTE 驻网空闲均值 `11.4 + (594.3 − 11.4) × 43.2/1280.2 ≈ 31.07 mW`。激活 1210.7 mW × 260.1 ms；尾部共 11.576 秒。按 1060 mW 基底近似前 100 ms；接下来 20 ms 的首 1 ms 为 1680.2 mW；之后每 40.1 ms 的首 1 ms 为 1680.1 mW。On 段替代基底，末包重置时序。加回空闲基线后，单包完整激活加尾部为 12.7634 J，与 §5.1 的 12.76 J 一致；这是算式自检，不是新设备验证。
- NR 尾部 16 秒，增量 `292.5 − 112.5 = 180 mW`；每次 IDLE 激活按 `(400.5 − 112.5) × 1.2 = 345.6 mJ` 计。两种模型均按同等时长的驻网空闲扣基线，把激活当作每次突发的固定附加能量，不重建完整状态转移时间轴。
- `prior_s` 保留开窗前最后一帧的时间。首个业务包可能仍在已有尾部内；此时不能算作新激活。末尾按观察窗口截断。新、旧采集方法不可直接混合求平均。模型只计算激活和尾部，不拟合大流量传输、CPU、屏幕、信号强度、Doze 或基带对应用时延的反馈。

## 新采样：每分钟收到一条 512 B 消息

[六份蜂窝记录和六份 Wi-Fi 记录](calibrated/)分别用直连、基线 `853b28d`、候选 `97a95c17f3` 的程序运行。QEMU 10.0.13 TCG、Debian 13、Linux 6.12.122，单条 5228 连接，40 秒保活，48 秒中间盒超时。每组一次 135 秒窗口，第 60 和 120 秒各发送一条消息。所有组均收到 2/2 条，窗口后原连接仍可用。

| 链路及回放模型 | 组别 | IPv4 帧 | 新激活 | 尾部秒数 | 增量 mWh |
|---|---|---:|---:|---:|---:|
| LTE / Huang | 直连 | 4 | 2 | 34.317 | 10.1254 |
| LTE / Huang | 基线 | 14 | 4 | 58.203 | 17.2234 |
| LTE / Huang | 候选 | 11 | 4 | 57.687 | 17.0744 |
| SA / Ding | 直连 | 4 | 2 | 46.502 | 2.5171 |
| SA / Ding | 基线 | 14 | 4 | 79.139 | 4.3409 |
| SA / Ding | 候选 | 11 | 4 | 78.625 | 4.3153 |

**少 3 帧不等于少一次激活。** 基线约 119.5 秒的保活与 120 秒推送共用尾部。候选把约 79.5 秒的保活推到 100 秒左右，省去 119.5 秒的保活，但 120 秒的消息仍需单独激活。两组模型估算仅下降约 0.87% 和 0.59%。每组只测一次，不能据此认定存在稳定的百分比收益。

整形后，三组 LTE 的探测 RTT 中位数为 40.74–40.80 ms；三组 SA 的均值为 13.20–13.52 ms、标准差为 2.46–2.81 ms。与论文目标有偏差，空载扣减不能消除 netem 定时器与虚拟机调度开销。这些数值不是推送的单向延迟。

按[准备说明](README.md)构建候选并解包内核，再在仓库根目录运行：

```bash
mkdir -p target/power/base-src target/power/calibration
git archive 853b28d | tar -x -C target/power/base-src
cargo build --locked --release --manifest-path target/power/base-src/Cargo.toml \
  --target-dir target/power/base-bin -p tunnel-server -p tunnel-cli
out=target/power/calibration
for link in lte-becker sa-edge; do
  tests/power/qemu.sh gcm --link "$link" --direct > "$out/$link-direct.json"
  BIN_DIR=target/power/base-bin/release tests/power/qemu.sh gcm --link "$link" > "$out/$link-base.json"
  tests/power/qemu.sh gcm --link "$link" > "$out/$link-new.json"
done
tests/power/report.py "$out"/*.json
```

无需虚拟机即可重算已提交的结果：

```bash
python3 -B -m unittest discover -s tests/power
tests/power/report.py tests/power/calibrated/*.json
for radio in lte-huang nr-ding; do
  tests/power/report.py --radio "$radio" tests/power/traces/*-long*.json
done
```

## Wi-Fi：已关联 AP 的熄屏推送

Wi-Fi 不使用蜂窝 RRC。`--link wifi` 在建业务连接前向 CLI 发送 `network wifi`，走 Wi-Fi 的服务端配置；本轮保持与蜂窝相同的 40 秒保活和 48 秒中间盒期限。`--direct` 只切换链路，不启动 VPN。两组路径均用 `wifi-huang` 回放。

- **基线**：用周期平均表示空闲时监听信标，`11.4 + (77.2 − 11.4) × 7.6/308.2 = 13.023 mW`。308.2 ms 是这台设备测得的监听周期，不是通用 AP 信标间隔。无业务时报告的零增量不等于 Wi-Fi 不耗电。
- **激活与尾部**：扣除上述基线后，激活成本 `(124.4 − 13.023) × 0.0791 ≈ 8.81 mJ`，尾部增量功率 `119.3 − 13.023 ≈ 106.28 mW`，每帧重置 238.1 ms 尾部。单包完整激活和尾部合计增量约 34.11 mJ；加回基线为 38.25 mJ，与论文 §5.1 的约 0.04 J 相符。
- **范围**：由 veth 时间线近似动态省电模式，不模拟 802.11 MAC、AP 缓存、信标相位、空口重传、扫描、漫游或 Wi-Fi 6 的 TWT。[Saha 等，WoWMoM 2016](https://ece.northeastern.edu/fac-ece/dkoutsonikolas/publications/wowmom16.pdf#page=6) 在两台 802.11g 手机上测到 200 ms 超时，部分 802.11n 设备甚至不会逐包重置它。因此不能把这条曲线当作所有手机的固有行为。

**独立对照 `wifi-ac-rog`**：INFOCOM 2021 表 II 中 `IDLE` 指收发后尚未休眠的高功耗状态，`ON [Associated]` 才是已关联无业务的参照。只对 200 ms 尾部积分，功率差为 `588 − 108 = 480 mW`。报告列名为 `tail_only_mWh`，不包含激活，不能与主模型相加或拿绝对值比较。论文 §IV-B 抓包也观察到受测 802.11ac/ax 接口在最后一次收发后约 200 ms 休眠，但 **588 mW 并非 802.11ax 的功率**。

| 路径（实测 RTT 中位数范围） | 组别 | IPv4 帧 | 新激活 | Huang 激活和尾部 mWh | ROG 仅尾部 mWh |
|---|---|---:|---:|---:|---:|
| Wi-Fi 60.73–60.90 ms | 直连 | 4 | 2 | 0.0207 | 0.0614 |
| 同上 | 基线 | 14 | 5 | 0.0571 | 0.1771 |
| 同上 | 候选 | 11 | 4 | 0.0458 | 0.1421 |
| Wi-Fi 10.44–10.47 ms | 直连 | 4 | 2 | 0.0193 | 0.0547 |
| 同上 | 基线 | 14 | 5 | 0.0512 | 0.1505 |
| 同上 | 候选 | 11 | 4 | 0.0414 | 0.1225 |

基线约 119.5 秒的保活与 120 秒的推送间隔长于两种 Wi-Fi 模型的尾部，故候选少一次激活。按未四舍五入的数据计算，主模型两条路径分别下降 19.8% 和 19.1%，ROG 仅尾部下降 19.7% 和 18.6%。这是**同一批时间线的两种回放**，不是两台手机独立验证。窗口起点在初始回显后 0.5 秒，若保活与推送恰好重叠，收益可能消失。每组只有两条消息，不作长期平均或统计显著性推断。

复用前面的基线构建与 `out` 目录。`wifi10` 只改变 netem 注入时延，作为低延迟敏感性对照，不是另一代无线芯片的测量。

```bash
for path in wifi wifi10; do
  args=(gcm --link wifi)
  if [ "$path" = wifi10 ]; then args+=(--rtt 10); fi
  tests/power/qemu.sh "${args[@]}" --direct > "$out/$path-direct.json"
  BIN_DIR=target/power/base-bin/release tests/power/qemu.sh "${args[@]}" > "$out/$path-base.json"
  tests/power/qemu.sh "${args[@]}" > "$out/$path-new.json"
done
tests/power/report.py "$out"/wifi*.json
tests/power/report.py --radio wifi-ac-rog "$out"/wifi*.json
```

## 只换模型：旧 26 秒周期轨迹

对[旧实验](RESULTS.md)三轮原始记录回放，保留开窗空闲假设。以下是每个 133 秒窗口的中位数，并非新采样。跨行绝对值不可作为 4G 和 5G 的能效排名。

| 回放模型 | 基线 mWh | 候选 mWh | 下降 |
|---|---:|---:|---:|
| 原合成模型，10 秒尾长 | 7.3857 | 4.9272 | 33.3% |
| LTE Huang | 21.7216 | 14.7551 | 32.1% |
| NR Ding | 4.7127 | 3.8347 | 18.6% |

NR 下新激活从 3 次增至 5 次，但尾部时间缩短。不同激活成本与尾长会改变结论，不能将旧的 33.3% 直接推广。
