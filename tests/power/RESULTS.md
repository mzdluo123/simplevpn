# 熄屏推送：避免下行数据刚刷新连接后再保活

> 本文保留早期合成模型和冷启动假设。新实验改用论文参数并计入开窗前的活跃时间，见[校准报告](CALIBRATION.md)。两个实验的负载和统计窗口不同。

**结论**：单条推送连接每 26 秒收到一条通知、服务端按部署初始值 40 秒保活时，133 秒内客户端外层 IPv4 帧从 22 减到 10。三轮都交付了所有消息。按 10 秒尾长回放，估算射频增量能耗下降 33.3%。这不是手机耗电下降 33.3%，也不是任意后台流量的平均收益。

## 改动

原来服务端会借上行数据提前保活，但纯下行推送只更新连接的活跃时间。常规保活时刻如果距上次数据超过 1 秒，仍会触发 PING。基线第一轮在约 26、52、78、104、130 秒有通知，另有约 39.5、79.5、119.5 秒三组保活往返。

现在在组定时器到期时检查：如果全部连接都要求保活，且每条连接在上个计时起点 1 秒后都有活动，就以**最久未活动的那条连接**为准，把本组检查推到它的活跃时间加保活间隔；期限已到则照常处理。1 秒保护区避免把紧随 PING 的 PONG 当成新的延期机会。有普通连接时仍走原先的空闲关闭逻辑。不缓存或延迟业务消息，不改客户端、协议和配置。

## 实验条件

- 基线 `853b28d2454264a5cfa1a5270d0111a18587c56c`，候选为本次服务端改动。两组 `tunnel-cli` 的 SHA-256 均为 `ba2b110b55737d20fc2b649ab00a496a3e6c3bc29bb9500d8a1bdf0f46558309`。
- Debian 13 amd64，Rust 1.101.0 release，QEMU 10.0.13 TCG，Linux 6.12.122+deb13-cloud-amd64，Python 3.13.5。无外网，无真机。
- 单条 TCP 5228 连接，RTT 40 ms，零配置丢包，模拟中间盒 48 秒空闲断开。每轮独立启动，通知为 4 字节序号，应用不回传。结束后用原连接回显验证存活。
- [原始抓包时间线](traces/)中 `long`、`long2`、`long3` 为独立轮次。直连一轮作参考，VPN 各三轮取每窗口中位数。能耗用 400 mW 超额功率、100 mJ 激活成本，截断窗口末尾未结束的尾部。延迟按各组全部消息合并取中位数。

| 133 秒窗口 | 直连 | 基线 | 候选 |
|---|---:|---:|---:|
| 实际交付 / 计划消息 | 5/5 | 15/15 | 15/15 |
| 外层接口 IPv4 帧 | 10 | 22 | 10 |
| 帧字节数 | 680 | 1681 | 775 |
| 10 秒尾长的独立激活 | 5 | 7 | 5 |
| 估算尾部时间（秒） | 43.060 | 64.722 | 43.095 |
| 估算增量能耗（mWh） | 4.9234 | 7.3857 | 4.9272 |
| 消息延迟中位数（ms） | 21.23 | 23.23 | 23.46 |

TCG 调度和并行运行影响延迟，样本不足以判断亚毫秒差异；CPU 计数仅 0–20 ms，不能据此声称 CPU 省电。

## 敏感性与反例

| 同一组长窗口的假设尾长 | 基线 mWh | 候选 mWh | 下降 |
|---|---:|---:|---:|
| 2 秒 | 1.9510 | 1.2657 | 35.1% |
| 5 秒 | 4.0524 | 2.7050 | 33.3% |
| 15 秒 | 9.6819 | 7.1494 | 26.2% |

- 15 秒尾长下，删去保持射频连续活跃的包反而让激活数从 4 增至 5，但总尾部时间变短。不能只优化激活次数。
- `sparse`：改为 12 秒保活、每 19 秒推送、65 秒窗口，各一轮。帧数 24 → 17；10 秒尾长下激活数 2 → 3，估算能耗 5.7879 → 5.6014 mWh。收益随业务节奏变化。
- 39 秒短窗口（12 秒保活、每 8 秒一条）单连接帧数 20 → 8，但 10 秒尾长下两组都持续活跃，估算 3.4683 → 3.4680 mWh，几乎没有收益。三条连接轮流推送时，两组均为 39 帧；三条连接完全空闲时均为 27 帧。空闲的同组连接仍需要保活。
- `chat`（39 秒）以及 `browse`、`media`、`udp`（15 秒，每 6 秒一次）均分别通过基线和候选的交付及原连接存活检查。短场景只作回归，不据此估计日常续航。

## 复现

精确复现当时的环境请在 `97a95c17f3` 版本运行以下步骤；新版采集器会保留开窗前的尾部。先按[实验室说明](README.md)准备内核并构建候选。在仓库根目录执行，基线使用独立构建目录，不切换当前分支：

```bash
mkdir -p target/power/base-src target/power/runs
git archive 853b28d | tar -x -C target/power/base-src
cargo build --locked --release --manifest-path target/power/base-src/Cargo.toml \
  --target-dir target/power/base-bin -p tunnel-server -p tunnel-cli
out=target/power/runs
long=(push --duration 133 --period 26 --ping 40 --rtt 40)
tests/power/qemu.sh "${long[@]}" --direct > "$out/direct-long.json"
for variant in base new; do
  dir=target/release
  if [ "$variant" = base ]; then dir=target/power/base-bin/release; fi
  for n in 1 2 3; do
    BIN_DIR=$dir tests/power/qemu.sh "${long[@]}" > "$out/$variant-long$n.json"
  done
  BIN_DIR=$dir tests/power/qemu.sh push --duration 65 --period 19 --ping 12 --rtt 40 > "$out/$variant-sparse.json"
done
tests/power/report.py --tail 10 "$out"/*.json
```

无需 QEMU 即可对本次提交的原始记录换参数回放：

```bash
for tail in 2 5 10 15; do
  tests/power/report.py --tail "$tail" tests/power/traces/*.json
done
```
