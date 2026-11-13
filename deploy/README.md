# 部署说明（Linux 专用机）

这台机器只跑 WheelPlay，因此系统服务（AP、DHCP/DNS、蓝牙、NAT）和本程序的
职责必须分清。结论先行：

USB OTG 管理口、root SSH、现有 AP 和蓝牙 PAN 的主机网络配置见
[`linux-baseline.md`](linux-baseline.md)。

- **系统负责**：`uap0` + hostapd、dnsmasq、蓝牙配对/PAN/轮询、RFCOMM 设备、
  AP 客户端的上网 NAT、端口与 mDNS 冲突。
- **本程序负责**：Web/HTTPS、AirPlay/mDNS、iAP2 会话、Tesla 联网检测和访问
  （无蓝牙公网时探测 DNS 回答 `6.6.6.6`，AP 入站 TCP/80、443 转发到本机 listener）、
  探测域名的 HTTP 应答与 DNS 策略、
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

保留现有 AP 的 DHCP/DNS 配置，并安装 [`dnsmasq-probes.conf`](dnsmasq-probes.conf)
为 `/etc/dnsmasq.d/wheelplay-probes.conf`。8 个探测域名及配置的 Tesla HTTPS
访问域名固定由 dnsmasq 本地回答为 `6.6.6.6`，使用 `address=/域名/6.6.6.6`；只有 8 个联网探测域名转发给程序的 `127.0.0.1#15353`。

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

### NAT（必须）

车机在“有 tether”时会拿到真实 IP 并直接访问外网，所以 AP 客户端必须能经
本机转发：

```bash
sysctl -w net.ipv4.ip_forward=1
iptables -t nat -A POSTROUTING -s 192.168.50.0/24 -o bnep0 -j MASQUERADE
iptables -A FORWARD -i uap0 -o bnep0 -j ACCEPT
iptables -A FORWARD -i bnep0 -o uap0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
```

（持久化按发行版自行处理；程序不会添加这些规则。）

## 2. 程序侧

### 配置

```bash
install -d /var/lib/wheelplay
cp config.example.json /var/lib/wheelplay/config.json
$EDITOR /var/lib/wheelplay/config.json
```

程序固定使用 Tesla 模式：蓝牙公网在线时 8 个探测域名转发真实解析；离线时
统一回答 `6.6.6.6`。`ownDomain` 访问域名在 AP 内固定解析到 `6.6.6.6`；
仅 AP 入站的 TCP/80、443 分别转到本机 HTTP/HTTPS listener。
无需 Tesla 开关。dnsmasq 的 8 条探测域名转发规则和访问域名本地应答规则必须保留。
`6.6.6.6` 是 AP 入站规则匹配的访问别名，不会加到网卡。

关键项：

| 键 | 值 | 说明 |
|---|---|---|
| `btTetherEnabled` | `false` | 启用本程序的 DNSPod/ACME 续签调度；系统已建立的 `bnep` 会被复用。此项不控制系统 tether 服务本身 |
| `ownDomain` | 按需 | `zone` + `record` 配访问域名，填 `secretId`、`secretKey` 和可选 `email` 后启用 DNSPod/ACME；A 记录设置为 `6.6.6.6` |

### systemd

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
- 需要固定探测转发上游时加 `--probe-upstream 223.5.5.5,119.29.29.29`。

## 3. 验证

```bash
# Tesla 兼容规则（程序安装，退出时自动撤销）
iptables -t nat -S | grep wheelplay

# 探测 HTTP（在车机或同网机器上）
curl -sS -H 'Host: connman.vn.cloud.tesla.cn' http://6.6.6.6/online/status.html
# 期望 200 + X-ConnMan-Status: online + 46 字节

# 探测 DNS：tether 在线返回公网地址，离线时返回 6.6.6.6
dig @192.168.50.1 www.qq.com +short
dig @192.168.50.1 connman.vn.cloud.tesla.cn +short

# 程序日志
journalctl -u wheelplay-go -f | grep -E 'Wi-Fi 联网检测|iap2|DNSPod|uplink'
```

## 4. 常见问题

- **探测域名 SERVFAIL**：确认 `127.0.0.1:15353` 在监听、dnsmasq 的 8 行
  `server=` 已生效，并检查 dnsmasq 日志和回环防火墙规则。
- **tether 在线但车机说无外网**：先查 NAT/`ip_forward`，再确认程序日志里
  `uplink: available` 与 `Wi-Fi 联网检测：DNS 查询 …（上行=true）`。
- **iPhone 不加入热点**：核对 hostapd 的 SSID/密码、`vendor_elements`、BSSID；
  程序日志会打印 0x4300 的 wireless 可用性与 0x5702 请求次数。
- **Tesla 路由未就绪**：确认 AP 接口名（程序支持 `uap*`/`ap*`/`wlan*`/`wlp*`）、
  80/443 未被占用，并确认车机流量经 AP 网关 `192.168.50.1`。
