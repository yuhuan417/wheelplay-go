# V200-AI Linux 盒子基础配置

本文根据已连接盒子的运行态和持久配置整理。盒子可通过 USB OTG 管理口 SSH；AP 由现有启动脚本维护；蓝牙 PAN 守护进程在 iPhone 热点可用时自动连接，并为 AP 客户端配置 NAT。

## 当前拓扑

| 链路 | 当前配置 | 运行状态 |
|---|---|---|
| USB OTG 管理口 | 复合 USB gadget：NCM 网卡 + ACM 串口；盒子 `usb0=192.168.60.1/24` | 已连接；USB DHCP 给电脑分配地址，当前电脑租约为 `192.168.60.21`；SSH 22 端口可用 |
| Wi-Fi AP | `wlan0=192.168.50.1/24`；5 GHz、信道 149（80 MHz 中心 155）；hostapd 管理 | `v200ai-ap.service` 负责拉起，当前 `hostapd` 状态为 ENABLED |
| AP DHCP/DNS | dnsmasq 监听 `wlan0`，地址池 `192.168.50.10`–`192.168.50.200`，网关和 DNS 为 `192.168.50.1` | 已运行 |
| 蓝牙 PAN 上行 | 已配对并信任的 iPhone；接口 `bnep0` | 当前已连接，盒子地址 `172.20.10.2/28`，默认路由经 `172.20.10.1` |
| AP 出网 | `192.168.50.0/24` 经 `bnep0` MASQUERADE | `ip_forward=1`，NAT 规则已装，盒子已能 ping 通公网 IP |

`192.168.60.1` 是 USB 管理地址，AP 网关为 `192.168.50.1`。Tesla、Apple 与 Chromium 探测域名在 AP 内始终解析到 `6.6.6.6` 并由本机应答；普通 DNS 仍经 dnsmasq 上游。CarPlay 访问域名始终在 AP 内解析到 `6.6.6.6`；AP 入站 TCP/80、443 转到本机服务。USB 管理网、AP 子网和蓝牙上行是三条独立链路。

## 与期望参数的差异

你提供的 AP 参数是 SSID `v200-ai`、密码 `v200-ai1234`。实机当前广播 SSID 为 **`v200ai`**，`wifi-mode.sh` 中生成配置的默认值是 **`v200ai1234`**；SSID 和密码都与所给参数不一致。不要只改 `/etc/hostapd/hostapd.conf`：该文件由 `/usr/local/bin/wifi-mode.sh ap` 重新生成，重启或 AP 自愈时会覆盖。

实机 dnsmasq 的 DHCP 池是 `192.168.50.10`–`192.168.50.200`，与仓库样例 `deploy/dnsmasq.conf` 中的 `.50`–`.150` 不同。仓库的 `deploy/hostapd.conf` 也使用 `uap0` 和另一组 AP 凭据，不能原样覆盖实机配置。

实机 `/etc/dnsmasq.d/v200ai-ap.conf` 目前没有探测域名的 `server=` 转发规则。接入 WheelPlay-Go 时需要将 Tesla、Apple 和 Chromium 检测域名的规则合并到实机 `wlan0` dnsmasq 配置中；不要直接安装仓库样例覆盖 DHCP/AP 参数。探测 DNS 应转发至 `127.0.0.1#15353`，普通 DNS 仍由 dnsmasq 负责。

## USB OTG 与 SSH

USB gadget 已配置并启用，无需再创建第二套 configfs gadget。实机组件如下：

- `/etc/systemd/system/usbgadget.service` 开机调用 `/usr/local/bin/usbgadget.sh`。
- gadget 名为 `v200ai`，USB function 为 `ncm.usb0` + `acm.usb0`，UDC 为 `musb-hdrc.2.auto`。
- 脚本将 `usb0` 配为 `192.168.60.1/24`，并启动独立 dnsmasq DHCP 实例，地址池为 `192.168.60.10`–`192.168.60.100`。
- USB DHCP 不下发默认网关和 DNS，避免电脑把盒子当成上网网关。
- SSH 已监听 TCP 22；本次从电脑通过 USB 网口成功连接 `root@192.168.60.1`。

连接 USB OTG 线后，电脑可用 DHCP 自动获取 `192.168.60.x` 地址，然后运行：

```bash
ssh root@192.168.60.1
```

也可以给电脑 USB Ethernet 手动配置 `192.168.60.2/24`，网关和 DNS 留空。不要把 USB 管理网桥接到 AP 或外网。查询 gadget 状态：

```bash
systemctl status usbgadget.service --no-pager
/usr/local/bin/usbgadget.sh status
ip -4 addr show dev usb0
cat /run/usb0-dhcp.conf
```

## AP 与 DHCP/DNS

AP 的持久启动流程由 `v200ai-ap.service` → `v200ai-wifi-boot.sh` → `wifi-mode.sh ap` 管理，开机首选模式保存在 `/etc/v200ai-wifi-mode`。`wifi-mode.sh` 直接启动 hostapd；因此 `hostapd.service` 显示 inactive 并不代表 AP 没运行。不要另外启用 Debian 的 `hostapd.service`，以免重复启动 hostapd。

实机 AP 配置文件是 `/etc/hostapd/hostapd.conf`，运行接口为 `wlan0`。dnsmasq AP 配置在 `/etc/dnsmasq.d/v200ai-ap.conf`。检查时避免把密码打印进终端日志：

```bash
iw dev wlan0 info
hostapd_cli -p /run/hostapd -i wlan0 status
ip -4 addr show dev wlan0
systemctl status v200ai-ap.service dnsmasq.service --no-pager
cat /etc/dnsmasq.d/v200ai-ap.conf
```

如果要把实机 AP 参数改成 `v200-ai` / `v200-ai1234`，应更新 `wifi-mode.sh` 写入 hostapd 配置时使用的 `AP_SSID` / `AP_PSK` 默认值（或由启动服务显式提供这两个环境变量），再通过设备维护窗口重新运行 AP 启动流程。当前 AP 脚本会重建无线链路，修改前要确保电脑仍可通过 USB SSH 管理。

## 蓝牙 PAN 与 AP NAT

蓝牙后台由以下单元负责，不需要额外创建第二个 NAT timer：

- `v200ai-bt-late.service` 在 Wi-Fi 驱动就绪后初始化蓝牙。
- `v200ai-bt-tether.service` 运行 `/usr/local/bin/bt-tether-agent.sh`，每 20 秒检查 AP 和 iPhone PAN；断开后自动重试。
- `/usr/local/bin/bt-tether.sh` 通过 BlueZ D-Bus `Network1.Connect nap` 建立 PAN、等待 `bnep0` DHCP，并在 AP 地址为 `192.168.50.1/24` 时启用转发和 MASQUERADE。
- `/etc/v200ai-bt-tether.conf` 保存已配对 iPhone 的地址；不要把该设备地址写入公开日志或文档。

当前连接时应看到 `bnep0` 地址、经 `bnep0` 的默认路由、`net.ipv4.ip_forward=1` 和 AP 网段 MASQUERADE：

```bash
bluetoothctl devices Paired
ip -4 -br addr show bnep0
ip -4 route show default
sysctl net.ipv4.ip_forward
iptables -t nat -S POSTROUTING
journalctl -u v200ai-bt-tether.service -n 50 --no-pager
tail -50 /var/log/bt-tether.log
```

本次复核时，iPhone 已连接，`bnep0` 为 `172.20.10.2/28`，默认网关 `172.20.10.1`；MASQUERADE 规则为 `192.168.50.0/24 → bnep0`。PAN 断开时 `bnep0` 和默认路由会消失；守护进程会继续尝试连接。检查 AP 客户端出网时，先确认 iPhone 个人热点允许 PAN，再确认这些运行态和 NAT 规则。

## WheelPlay-Go 接入检查

盒子系统服务已占用 USB NCM、`wlan0` AP、两个 dnsmasq 实例和蓝牙 PAN。部署 WheelPlay-Go 时沿用现有接口与服务，不要再创建 `uap0`、替换 USB gadget、启用第二个 hostapd 或重复安装 NAT 规则。

需要单独补齐联网检测域名的 dnsmasq 定向转发。仓库样例 [`dnsmasq.conf`](dnsmasq.conf) 中的 `server=/域名/127.0.0.1#15353` 项合并进 `/etc/dnsmasq.d/v200ai-ap.conf`，同时保留其实机 `wlan0`、DHCP 地址池、网关和 DNS 配置。访问域名则使用 `address=/car.example.com/6.6.6.6` 本地应答，将 `car.example.com` 替换为 `ownDomain.zone` + `ownDomain.record` 组成的域名；不要把访问域名转发到探测 DNS。确认 WheelPlay-Go 的探测 DNS 监听 `127.0.0.1:15353`，然后只重载 dnsmasq AP 实例。

WheelPlay-Go 始终将 Tesla、Apple 和 Chromium 联网检测域名回答为 `6.6.6.6`；HTTP 分别报告 Tesla 在线、Apple 无互联网（503）和 Chromium 成功（204）。盒子自身的普通 DNS 查询及 HTTPS 出站不经过这些热点客户端的定向规则。配置的 CarPlay 访问域名在 AP 内始终回答为 `6.6.6.6`。仅从 AP 接口进入的 `6.6.6.6:80/443` 会 DNAT 到盒子的 AP 地址与 HTTP/HTTPS 监听端口；`6.6.6.6` 不会加到网卡，也不会开放到其他接口。其它目标地址由 AP 默认网关经蓝牙 PAN 的 NAT 转发到公网。

基本验证：

```bash
# USB 管理
ssh root@192.168.60.1

# AP 与 DHCP
iw dev wlan0 info
ip -4 addr show dev wlan0
cat /etc/dnsmasq.d/v200ai-ap.conf

# 蓝牙 PAN / NAT
ip -4 -br addr show bnep0
ip -4 route show default
sysctl net.ipv4.ip_forward
iptables -t nat -S POSTROUTING

# Tesla 探测 DNS（部署 WheelPlay-Go 后）
dig @192.168.50.1 connman.vn.cloud.tesla.cn +short
curl -i -H 'Host: connman.vn.cloud.tesla.cn' http://6.6.6.6/online/status.html
```
