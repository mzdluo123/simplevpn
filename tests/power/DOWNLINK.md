# 让接收通知和其他连接的保活共用一次网络活动

[既有实验](CALIBRATION.md)表明，少发几个包不一定能省去一次射频激活。这里固定客户端和负载，只改变服务端保活的发送时刻。对比基线是 **`7da39db8a5`**，已经包含单连接推送刷新空闲期限的优化，不是最初的 `main`。

## 触发条件

服务端在有下行应用数据的保活连接上，利用手机即将接收数据的机会，提前给**其他**空闲连接发送保活。通知不排队，不增加定时器；收到 PONG 或 TCP ACK 不会触发这条路径。连续下载期间，只有前一次活动距今至少 1 秒才考虑合并。普通连接、单连接或有其他最近活跃的连接时不改变原定时器。

设全组有 `N` 条保活连接、配置间隔为 `T`。如果这次合并，当前连接有业务数据，其余连接最多需要 `N−1` 个 PING。要求距离上次组调度、其他每条连接的最近活动都至少经过 `T − floor(T/N)` 毫秒（`T` 用毫秒表示）。这样对于稳定连接组，即使周期性触发，也不会以高于全空闲组 `N/T` 的速率提前发送保活。这个约束**不保证**每个短窗口都比原策略少发包，尤其当下一条通知也即将到来时。

例如 3 条连接、40 秒间隔，至少等 26.667 秒；5 条则等 32 秒。提前发送后从本次调度重新计时，未满足条件时仍由已有计时器处理。该策略不推迟任何连接的空闲截止时间，不依赖客户端正确猜测基带类型。

## QEMU 结果

[原始轨迹](multi/)：每组一轮 135 秒，3 条 5228 长连接，熄屏。服务端每 30 秒或 60 秒在其中一条连接上下发 4 字节，轮流选择连接；客户端校验序号，无应用层回传。40 秒保活，48 秒中间盒空闲上限。两个周期是为检验调度边界而设计的合成负载，不代表通知到达分布。QEMU TCG、无外网，能耗为高于驻网空闲的激活和尾部估算，不是整机测量。

| 模型 | 周期 | 帧数 前→后 | 激活 前→后 | 尾部秒数 前→后 | mWh 前→后 | 能耗变化 |
|---|---:|---:|---:|---:|---:|---:|
| Wi-Fi Huang | 30 s | 38→35 | 7→4 | 2.141→1.241 | 0.0803→0.0464 | −42.2% |
| LTE Huang | 30 s | 38→35 | 4→4 | 78.429→57.748 | 23.0901→17.0917 | −26.0% |
| NR Ding | 30 s | 39→37 | 4→4 | 99.256→78.693 | 5.3468→4.3187 | −19.2% |
| Wi-Fi Huang | 60 s | 32→32 | 5→5 | 1.516→1.519 | 0.0570→0.0571 | +0.15% |
| LTE Huang | 60 s | 32→32 | 4→4 | 58.397→58.399 | 17.2798→17.2803 | +0.003% |
| NR Ding | 60 s | 33→32 | 4→4 | 79.235→79.248 | 4.3457→4.3464 | +0.016% |

变化按未取整的模型输出计算。30 秒组的保活原本出现在约 39、79、119 秒，改后与 30、60、90、120 秒的通知一起发送。Wi-Fi 少了 3 次独立激活；蜂窝没有减少激活次数，但减少了约 20 秒的尾部时间。用 [INFOCOM 2021 的 ROG 仅尾部模型](CALIBRATION.md)回放同一组 Wi-Fi 轨迹，0.2499 → 0.1451 mWh。**60 秒组没有明显收益**：首条通知距上次保活只有约 21 秒，不满足提前发送门槛。

前后分别送达 18/18 条消息，所有原连接在窗口后仍能收发。30 秒组单向延迟中位数（每组仅 4 条）为 Wi-Fi 33.34→34.47 ms、LTE 13.50→13.97 ms、SA 8.82→11.41 ms。候选样本略高；SA 使用随机抖动，TCG 也有调度误差，不能据此排除延迟代价或推断长期平均收益。

```bash
tests/power/report.py tests/power/multi/*.json
tests/power/report.py --radio wifi-ac-rog tests/power/multi/wifi*.json
```

## 单连接与大组对照

另在 Wi-Fi 下用 `--duration 39 --period 9 --ping 12` 运行 `push`，分别指定 `--connections 1` 和 `--connections 5`。单连接前后均为 8 帧、4 次激活；5 条连接前后均为 56 帧、7 次激活。每组均收到 4 条消息且原连接在结束时正常。单连接没有其他连接需要搭车，5 条连接时阈值已提高至 9.6 秒。

## 复现

在仓库根目录按[实验室说明](README.md)准备 QEMU、内核和当前 release 构建。将旧版本的程序放到独立目录；使用同一份测试脚本。

```bash
mkdir -p target/power/before-src target/power/multi
git archive 7da39db8a5 | tar -x -C target/power/before-src
cargo build --locked --release --manifest-path target/power/before-src/Cargo.toml \
  --target-dir target/power/before-build -p tunnel-server -p tunnel-cli
for link in wifi lte-becker sa-edge; do
  for period in 30 60; do
    args=(push --link "$link" --connections 3 --duration 135 --period "$period")
    out=target/power/multi/$link-$period
    BIN_DIR=target/power/before-build/release tests/power/qemu.sh "${args[@]}" > "$out-before.json"
    tests/power/qemu.sh "${args[@]}" > "$out-after.json"
  done
done
tests/power/report.py target/power/multi/*.json
```
