# 部署说明（Linux 专用机）

这台机器只跑 WheelPlay，因此系统服务（AP、DHCP/DNS、蓝牙、防火墙）和本程序的
职责必须分清。结论先行：

USB OTG 管理口、root SSH、现有 AP 和蓝牙 PAN 的主机网络配置见
[`linux-baseline.md`](linux-baseline.md)。

- **系统负责**：`wlan0` + hostapd、dnsmasq、蓝牙配对/PAN/轮询、RFCOMM 设备、
  AP 客户端经蓝牙 PAN 的 IPv4 NAT。
- **本程序负责**：Web/HTTPS、AirPlay/mDNS、iAP2 会话与 AP 入站 TCP/80、443
  到本机 listener 的转发，
  DNSPod/ACME 续签。

## 1. 系统侧需要准备什么

### AP

```bash
# uap0 由系统创建（示例，按你的网卡调整）
iw dev wlan0 interface add uap0 type __ap
hostapd -B /etc/hostapd/hostapd.conf
```

`hostapd.conf` 使用本目录的样例，至少确认：

- `interface=` 与真实 AP 接口一致（程序会读它拿 0x5703/0x4301 的凭据与 BSSID）
- `vendor_elements=dd0800a0400000020021`（Apple 厂商元素；缺失时程序只告警）
- SSID/密码就是希望 iPhone 加入的那组

### dnsmasq

保留现有 AP 的 DHCP/DNS 配置。仅为 CarPlay 页面域名添加 `address=/域名/6.6.6.6`，
让车机在 AP 内访问本机页面；Tesla ConnMan、Chromium 和 Apple 检测均不伪造，
其 DNS 和网络请求按正常上游经蓝牙 NAT 出网。
升级旧配置时，删除 `/etc/dnsmasq.conf` 和 `/etc/dnsmasq.d/` 中已有的
`server=/captive.apple.com/...` 或 `address=/captive.apple.com/...` 规则，再重启
dnsmasq；只替换二进制不会移除系统遗留的 Apple DNS 定向规则。

程序在 AirPlay CarPlay 会话通过鉴权激活后，会自动通过 `/proc/net/arp` 反查
iPhone 在 AP 网口上的 MAC，并将其持久化写入
`/etc/dnsmasq.d/wheelplay-carplay-dhcp.conf`（仅对已记录的 iPhone 抑制 DHCP
Option 3 网关与 Option 6 DNS；写入前先读取比对，已存在则不写盘以减少 eMMC
磨损）。下次设备重启启动 `dnsmasq` 后生效，使 iPhone 自动把该 Wi-Fi 仅用于
CarPlay 并继续走蜂窝网络上网，车机侧的网关、DNS 与 NAT 不受影响。

```bash
dnsmasq --test && systemctl restart dnsmasq
```

### 蓝牙与 RFCOMM

- 系统负责 iPhone 配对、蓝牙 PAN（tether）与轮询出网。
- CarPlay 控制链路由程序通过 BlueZ RFCOMM socket 主动连接，不依赖 `/dev/rfcomm0`。

配对只建立 bond，**不会自动建立 RFCOMM 连接**；RFCOMM 是按需打开的一条
串口式连接，需要有人发起。若 iPhone 已经为 tether 配对/信任过，同一个 bond
可以直接复用，不需要再配对。

```bash
# 1. 确认已配对且信任（蓝牙地址换成 iPhone 的）
bluetoothctl info AA:BB:CC:DD:EE:FF | grep -E 'Paired|Trusted|Connected'

# 2. 找到 iPhone 上 iAP2 服务的 RFCOMM 通道
sdptool browse AA:BB:CC:DD:EE:FF | grep -B2 -A6 -i 'deca\|iap\|wireless'

# 3. 程序按 iAP2 服务通道主动连接；此处不需要绑定 tty
```

把通道号配置给 wheelplay-go（默认 1；如果 `sdptool` 查到不同值则显式设置）。
连接有 15 秒超时，不会因手机暂时未连接而卡死在 tty open。

若需兼容特定环境的预绑定 tty，也可把 `--bt-address` 设为 `/dev/rfcommN`；此
模式由系统提供设备节点。

### V200-AI 蓝牙串口稳定性与自愈

V200-AI 的 `ttyS1`（24 MHz 时钟、无 DMA 16550A）跑 1.5 Mbps 时，在 `bnep0`
并发流量下可能触发 HCI H4 帧失步（`Frame reassembly failed`）并永久卡死
`hci0`。[`v200ai-bt/`](v200ai-bt/) 目录保存了对应的实机配置与看门狗脚本：

- `v200ai-bt-baud.conf`：将 `hci_uart` 运行速率降为 `750000`（24 MHz/16/2 精确整数分频，零误差），保留 `v200ai_no_sleep=1`。
- `v200ai-bt-late.sh`：在蓝牙补丁就绪后动态将 `ttyS1` IRQ 绑定到 CPU 1，与 CPU 0 上的 Wi-Fi SDIO / eMMC 中断隔离。
- `v200ai-bt-watchdog.{sh,service,timer}`：每 30 秒通过 `journalctl` 游标增量检查 H4 失步、`link tx timeout`、`bnep0 NETDEV WATCHDOG` 并做 `hcitool` 主动探活；仅 `bnep0` 僵尸时软断开重连 PAN，`hci0` 卡死时重载 `hci_uart` 并执行 `sdio-reset.sh` 恢复 Wi-Fi。内置活跃 CarPlay（`:7000`）会话保护、120 秒冷却、30 分钟最多 3 次限频及 `v200ai-bt-late.service` 活跃校验。

```bash
install -m 644 v200ai-bt/v200ai-bt-baud.conf /etc/modprobe.d/
install -m 755 v200ai-bt/v200ai-bt-late.sh v200ai-bt/v200ai-bt-watchdog.sh /usr/local/bin/
install -m 644 v200ai-bt/v200ai-bt-watchdog.service v200ai-bt/v200ai-bt-watchdog.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now v200ai-bt-watchdog.timer
```

注意：V200-AI 上的 BCM4335 在软件 `reboot` 时可能跳过 SDIO 枚举，使变更生效或重启请物理断电冷启动。

### AP 客户端 NAT

AP 客户端通过现有蓝牙 PAN 上公网。沿用系统的 `bt-tether.sh`，在 `bnep0`
取得 DHCP 地址后启用 IPv4 转发，并设置 AP 子网到 `bnep0` 的 MASQUERADE：

```bash
install -m 755 apply-v200ai-network-policy.sh /usr/local/sbin/apply-v200ai-network-policy
# 修改现有 wifi-mode.sh 与 bt-tether.sh；执行前会分别生成带时间戳的备份，
# 移除 AP 隔离 hook 并恢复蓝牙 NAT
/usr/local/sbin/apply-v200ai-network-policy
```

迁移会从 `wifi-mode.sh ap` 移除旧隔离规则调用，并在 `bt-tether.sh` 恢复
IPv4 forwarding 和 `192.168.50.0/24 → bnep0` MASQUERADE。PAN 重连会重新安装
NAT 规则，不需要新增 systemd 服务。

## 2. 程序侧

### 配置

```bash
install -d /var/lib/wheelplay
cp config.example.json /var/lib/wheelplay/config.json
$EDITOR /var/lib/wheelplay/config.json
```

只有 `ownDomain` 页面域名在 AP 内固定解析到 `6.6.6.6`；仅 AP 入站的 TCP/80、443
转到本机 HTTP/HTTPS listener。所有设备检测域名使用真实 DNS 和公网请求，AP
其它流量经蓝牙 PAN NAT 出网。

关键项：

| 键 | 值 | 说明 |
|---|---|---|
| `autoConnect` | `true` | 服务启动时建立蓝牙 iAP2、下发 Wi-Fi 凭据；等待浏览器点击“启动显示”才发送 `0x4301` 并启动视频。iPhone 是否提前加入 Wi-Fi 取决于 iOS |
| `autoStartOnBoot` | `false` | 开启后服务启动即建立完整 CarPlay 视频会话；优先于 `autoConnect` |
| `browserOfflinePolicy` | `5min` | 浏览器断开后等待 5 分钟停止 CarPlay 视频，保留蓝牙控制链路和 Wi-Fi 连接 |
| `btTetherEnabled` | `false` | 启用本程序的 DNSPod/ACME 续签调度；系统已建立的 `bnep` 会被复用。此项不控制系统 tether 服务本身 |
| `ownDomain` | 按需 | `zone` + `record` 配访问域名，填 `secretId`、`secretKey` 和可选 `email` 后启用 DNSPod/ACME；A 记录设置为 `6.6.6.6` |

### systemd

WheelPlay 的 systemd journal 仅保留核心错误，历史上限由
[`journald-wheelplay.conf`](journald-wheelplay.conf) 限制为 64 MiB（运行时 16 MiB），
不设置 `MaxRetentionSec`（避免无 RTC 板子开机跳时后清理掉前几次启动日志）。
低频 CarPlay 会话生命周期事件另行 fsync 写入 `/var/lib/wheelplay/session.log`
（满 512 KiB 自动轮转至 `session.log.1`）。

```bash
install -D -m 644 journald-wheelplay.conf /etc/systemd/journald.conf.d/20-wheelplay-limits.conf
systemctl restart systemd-journald
journalctl --vacuum-size=64M
```

```bash
install -m 755 wheelplay-go /usr/local/bin/
install -m 644 wheelplay-go.service /etc/systemd/system/
install -d /etc/default
cat >/etc/default/wheelplay-go <<'EOF'
WHEELPLAY_GO_ARGS=--bt-address AA:BB:CC:DD:EE:FF --bt-channel 1 --name WheelPlay
BT_MAC=AA:BB:CC:DD:EE:FF
BT_CHANNEL=1
EOF
systemctl daemon-reload
systemctl enable --now wheelplay-go
```

- AP 由系统管理时**不要**传 `--manage-hotspot`。
- 不要传 `--power-watch`：它会在待机时 `pkill hostapd` + `rfkill`，与 systemd 冲突。
- AP 的普通 DNS 请求由 dnsmasq 上游转发，无需应用侧 DNS responder。

## 3. 验证

```bash
# Tesla 兼容规则（程序安装，退出时自动撤销）
iptables -t nat -S | grep wheelplay

# 自有 CarPlay 域名走本机，其它域名走正常 DNS
dig @192.168.50.1 tesla.fengjintong.com +short
dig @192.168.50.1 example.com +short

# AP 客户端 NAT（盒子本机）
iptables -t nat -S POSTROUTING

# HTTPS 公网访问：盒子本机与 AP 客户端均应经蓝牙 PAN 成功
curl --connect-timeout 5 --max-time 10 -I https://acme-v02.api.letsencrypt.org/directory

# 程序日志
journalctl -u wheelplay-go -f | grep -E 'iap2|DNSPod|uplink'
```

## 4. 常见问题

H6 V200-AI 的 CPU 温控模块源码、匹配内核的构建与回退方法见
[`kernel/v200ai-cpufreq/README.md`](kernel/v200ai-cpufreq/README.md)。
它保留 CPU 供电电压，将频率限制在启动频率和 888 MHz 以下，并接入现有温控阈值。

- **CarPlay 页面无法打开**：检查页面 hostname 是否解析到 `6.6.6.6`，并检查
  应用维护的 AP 入站 TCP/80、443 转发规则。
- **iPhone 不加入热点**：核对 hostapd 的 SSID/密码、`vendor_elements`、BSSID；
  程序日志会打印 0x4300 的 wireless 可用性与 0x5702 请求次数。
- **Tesla 路由未就绪**：确认 AP 接口名（程序支持 `uap*`/`ap*`/`wlan*`/`wlp*`）、
  80/443 未被占用，并确认车机流量经 AP 网关 `192.168.50.1`。
