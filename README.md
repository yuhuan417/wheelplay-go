# WheelPlay-Go

在**有 root 的 Linux 环境**下，用 Go 重制的 WheelPlay（Android APK）功能：
一台**无线 CarPlay 接收端**，把 iPhone 的 CarPlay 画面与音频转发给车机浏览器，
并提供 Tesla 兼容路由、省电待机与证书续签等系统级能力。

本工程是 [`wheelplay`](https://example.invalid)（本机 `/home/yuhuan/wheelplay`）
Android APK 的 Go 移植版，位于独立目录 `~/wheelplay-go`，协议实现逐字节对照
原 Kotlin 源码（`bplist`/TLV8/RTSP/iAP2/链路层帧格式/加密标签/超时常量均保持一致）。

## 功能对照

| APK 功能 | 本工程 | 说明 |
|---|---|---|
| 无线 CarPlay 接收（AirPlay RTSP、配对、事件通道） | `internal/airplay` | RTSP 服务、bplist、SRP6a/PairSetup/PairVerify、MFiSAP /auth-setup、ChaCha20-Poly1305 控制/事件/屏幕加密、屏幕 128 字节帧头、音频 RTP、NTP 时钟、iAP2 隧道（type 130）、HID 触摸/旋钮/媒体/电话、`/info` 能力 plist |
| mDNS 发布与手机发现 | `internal/airplay/bonjour.go` | `_airplay._tcp` 发布（miekg/dns），`_carplay-ctrl._tcp` 发现 + HTTP 探测 |
| iAP2 链路与无线控制 | `internal/iap2` | 链路层（marker/SYN/ACK/重传，协商完成后忽略重复 SYN）、CSM 0x4040 帧、识别 0x1D01、0x5703（含 AP BSSID，3 s 内未收到 0x5702 会主动补发）/0x4301、解析 0x4300 的 wired/wireless 可用性、MFi 0xAA00–0xAA06、订阅 0x5000/0x5200/0xAE00/0x4157/0x4154 |
| 车机浏览器串流（协议 v1） | `internal/web` + `internal/web/assets` | `/stream` WebSocket：WVC1 视频、WPA1 下行音频、ping/status、触摸双槽位、同源 403、busy 单控制器、WebCodecs（仅 HTTPS）、音频 ACK 背压（4 在途/128 上限/预算丢弃）、1500 ms 触摸超时、6 s 看门狗 |
| 浏览器音频输出 | `internal/web` + `internal/controller/sink.go` | 解码 PCM→WPA1（LPCM 字节序翻转；AAC 经 ffmpeg 解码）；Tesla 页面不采集或上行麦克风音频 |
| Tesla 兼容（Root 热点路由） | `internal/rootnet` | `/32` 加到 lo、priority 9000 规则、iptables DNAT 80/443→监听端口、事务 shell（EXIT trap 逆序回滚、`WHEELPLAY_*` 标记）、端口占用预检 |
| Wi-Fi 联网检测应答 | `internal/probe` + `internal/rootnet` + `internal/web` | 8 个探测名（3 个 ConnMan + baidu/qq/tesla + `connectivitycheck.gstatic.com`）：HTTP 按 Host 应答（46 字节 ConnMan 页 + `X-ConnMan-Status`/`X-Cache`，其余 `online` 页，Chromium `/generate_204` 空 204）；DNS :15353 有上行时转发真实解析（5 s 缓存），失败/无上行返回共享地址；由 dnsmasq 只把这 8 个名字转给 :15353 |
| 省电待机/通电唤醒 | `internal/radio` | 待机关闭 Wi-Fi/热点/蓝牙，关射频前记录唤醒代次（中途唤醒则中止并恢复射频）；`--power-watch`（opt-in，AP 由 systemd 管理时不要开）断电 20 s 后才待机；唤醒两段式：先 Wi-Fi+蓝牙 → 等 STA 关联（≤10 s）→ 再启动热点 |
| DNSPod + Let's Encrypt | `internal/domain` | 腾讯云 TC3-HMAC-SHA256 签名 + Describe/Create/Modify/DeleteRecord、`_acme-challenge` TXT（lego DNS-01 自定义 provider）、6 h 检查周期、30 天续签阈值、瞬时失败 60 s→120 s→300 s→600 s / 硬失败 60 s→300 s→900 s→1800 s 退避、访问地址变化重置退避 |
| 本地 HTTPS CA | `internal/web/tls.go` | RSA-2048 CA（10 年）+ 短期叶子证书（7 天），SAN 含局域网地址/共享 IP/域名，SHA-256 指纹 + `/certificate.crt` 下载 |
| 显示尺寸记忆 | `internal/config` + `internal/controller` | 会话建立时持久化实际协商尺寸；下次启动按 上次成功会话 → 1280×720；浏览器视口在空闲时立即采用、会话中延后到下次握手；320–8192/偶数/宽高比 0.5–4.0 校验 |
| 触摸合并/重连预算 | `internal/controller` | 连续同签名 move 合并、30 s FirstTCP 看门狗、45 s 交接看门狗、蓝牙回退、5 次启动重试预算 |

未移植（Android 专属）：MediaSession 系统通知、前台服务与 WakeLock、
`app_process`/Binder 电台控制（Linux 上以 rfkill/hostapd/nmcli 等价实现）。

## 接入方案（单射频板子）

目标板子**不支持 STA+AP 并存**，只能纯 AP 或纯 STA。选定方案：

```
                     ┌──────────── 开发板 wheelplay-go（root）────────────┐
   iPhone ──Wi-Fi──▶ │  Wi-Fi：纯 AP（hostapd，永不切换）                  │
   Tesla  ──Wi-Fi──▶ │   · AP 子网 192.168.50.0/24（dnsmasq DHCP/DNS）     │
            │        │   · compat：AP 入站 6.6.6.6:80/443 转发到本机       │
            │蓝牙     │  蓝牙：一鱼两吃（同一 hci）                          │
            └───────▶│   · iAP2 RFCOMM（CarPlay 控制链路）                 │
                     │   · BNEP/PAN（iPhone 热点出网 → 证书续签）           │
                     └────────────────────────────────────────────────────┘
```

- **Wi-Fi 永远是 AP**：iPhone 与 Tesla 都是客户端。0x5703/0x4301 把
  hostapd.conf 里的 SSID/密码/信道下发给 iPhone。车机经 AP 网关
  `192.168.50.1` 访问探测地址：蓝牙公网在线时探测域名解析到公网，离线时
  解析到 `6.6.6.6` 并由本机应答。carplay 访问域名固定在 AP 内解析到
  `6.6.6.6`；该地址的 TCP/80、443 只在 AP 入站时分别转到本机 listener。
- **蓝牙同时承载两条链路**：iAP2 RFCOMM 是 CarPlay 的控制通道（本来就要连）；
  BNEP（Bluetooth PAN/NAP）在需要续签时连 iPhone 热点拿默认路由。两者在同一
  hci 上共存，续签流量只有 ~100 KB，对射频共存无压力，**Wi-Fi 射频完全不动**。
- **续签调度**（`internal/topology`）：默认每 12 h（可配 `renewalWindowHours`）
  连接 BT PAN → DHCP → 确认出网 → `domain.CheckOnce()`（DNSPod A 记录 +
  ACME DNS-01）→ 断开。默认只在 CarPlay 空闲时执行（`renewOnlyIdle`）；
  ACME 的传播检查用公共递归 DNS（1.1.1.1/8.8.8.8），不依赖板子本地 resolver。

前置条件：iPhone 与板子在系统蓝牙里**先配对**，且 iPhone 的"个人热点"开启
（蓝牙 tether 属于热点能力）；板子上 `bluez` 需带 network 插件（发行版默认有）。
联调路径：`bluetoothctl pair/connect <iPhone MAC>` 后运行

```bash
sudo ./wheelplay-go --bt-tether-mac AA:BB:CC:DD:EE:FF ...
```

部署样例与职责说明见 [`deploy/README.md`](deploy/README.md)（hostapd.conf、dnsmasq.conf、systemd 单元、config.example.json）。

### 备选拓扑（按环境取舍）

| 方案 | 适用 | 代价 |
|---|---|---|
| 有线/USB/4G 上行（板子有网口时首选） | 板子常驻固定车位 | 零射频切换，续签随时可跑 |
| 定时切 STA 窗口 | 无蓝牙 tether 可用时 | 窗口期间 AP 掉线几分钟 |
| 纯 STA 加入外部路由器 | 车位有可用的既有 AP | iPhone/Tesla 都要跟着换网，probe 应答不适用 |

## 构建与运行

```bash
cd ~/wheelplay-go
go build -o wheelplay-go ./cmd/wheelplay-go

sudo ./wheelplay-go \
  --data /var/lib/wheelplay \
  --http-port 8080 --https-port 8443 \
  --airplay-port 7000 \
  --bt-address AA:BB:CC:DD:EE:FF
```

- AP 由系统（hostapd.service）管理时**不要**加 `--manage-hotspot`；只有让程序
  自己起 hostapd 时才加（此时它也会补写 `vendor_elements`）。
- `--power-watch` 监听外接电源（`/sys/class/power_supply` 的 Mains/USB），断电
  **20 秒**后才进入省电待机；它会 `pkill hostapd` + `rfkill`，所以 AP 由
  systemd 管理时不要开。
- `--probe-upstream` 可指定探测域名转发用的 DNS（默认自动发现）。

- 车机浏览器打开 `http://<设备IP>:8080/`（设置与状态），视频必须走
  `https://<设备IP>:8443/`（WebCodecs 要求安全上下文），在
  `/certificate.crt` 下载根证书并让车机信任。
- 固定使用 Tesla 模式：启动后自动安装 AP 入站规则，将 `6.6.6.6` 的
  80/443 转到 HTTP/HTTPS 监听端口，无需 Tesla 开关或地址配置。
- 联网检测始终启用：车机的 8 个探测名在蓝牙公网可用时转发真实解析，
  不可用时由本机 DNS 应答为 `6.6.6.6`；HTTP 应答按 Host 匹配，
  `/online/status.html` 作为 IP 直连兜底。dnsmasq
  必须把这 8 个名字转给 `127.0.0.1#15353`（见 `deploy/dnsmasq.conf`），
  程序只在回环地址监听探测 DNS。
- 旧配置中的 `tesla*` 字段和 `tesla_http.json` 不再读取；配置下次保存时会去掉
  `tesla*` 字段。
- `--probe-upstream 223.5.5.5,119.29.29.29` 可指定转发用上游；不填则自动读
  `/etc/resolv.conf`、`/run/systemd/resolve/resolv.conf` 和默认网关，并过滤
  回环地址（避免 dnsmasq→程序→dnsmasq 回环）。
- DNSPod：`config.json` 的 `ownDomain` 填 `zone`（主域名，如 `example.com`）、
  `record`（主机记录，`car` 或空/`@`）、`secretId`、`secretKey`（腾讯云 API
  密钥，只需 DNSPod 读写解析权限）；域名在 AP 内固定解析到 `6.6.6.6`，
  dnsmasq 需用 `address=/域名/6.6.6.6` 本地应答，不能转发到探测 DNS。填好密钥并设 `enabled: true`
  后由调度器自动更新 A 记录并续签证书。AP 外的客户端不能通过这个 A 记录访问盒子。
  旧配置里的 `subdomain`/`token`（DuckDNS）不再读取，需要重新填这四项。

### 蓝牙传输

iAP2 over RFCOMM 由程序通过 BlueZ RFCOMM socket 主动连接 iPhone，连接超时为
15 秒；MAC 用 `sdptool browse` 查到的 iAP2 服务通道（默认 1）：

```bash
sudo ./wheelplay-go --bt-address AA:BB:CC:DD:EE:FF --bt-channel 1 ...
```

`--bt-address` 可以是 MAC（原生 RFCOMM socket）、显式 `/dev/rfcommN` 路径，
或 `host:port`（TCP 模拟手机联调）。使用 `/dev/rfcommN` 时需由系统预先绑定设备。

MFi 离线认证资产（可选）放 `--data/offline-mfi/identity.pk8` 与
`certificate.p7b`（与 APK 的 MfiAssetStore 相同格式，P-256）。

### 热点

`deploy/hostapd.conf` 带 `vendor_elements=dd0800a0400000020021`（Apple 厂商
元素）；启动时若配置缺少它会自动补写（AP 已在运行时则等下次建立 AP 才进入
信标）。0x5703 会把 AP 的真实 BSSID 一并下发给 iPhone。

唤醒第二阶段按以下顺序探测热点启动方式：
`--hotspot-start` 命令 → `/etc/hostapd/hostapd.conf`（`hostapd -B`）→
nmcli 名字含 "hotspot" 的连接。STA 关联检测依次用 `iw`/`wpa_cli`/`nmcli`。

## 与系统服务的职责划分

完整的安装步骤、NAT/蓝牙/RFCOMM 前置条件和验证命令见
[`deploy/README.md`](deploy/README.md)。

| 资源 | 由 Linux 环境负责 | 由 wheelplay-go 负责 |
|---|---|---|
| AP 接口 / hostapd / SSID 密码 | 创建 `uap0`、启动与保持 hostapd、写入 `vendor_elements` | 只读 `hostapd.conf` 拿 0x5703/0x4301 凭据 |
| DHCP / 普通 DNS | dnsmasq | 不碰 |
| 探测域名 DNS | dnsmasq 转发 8 个名字到 `127.0.0.1#15353` | 有上行转发上游、无上行返回共享地址 |
| 探测域名 HTTP | — | 按 Host 返回 ConnMan/online/204 应答 |
| Tesla 联网检测与访问地址 | 不要重复加规则 | 无上行 DNS 回答 `6.6.6.6`，有上行使用公网解析；仅 AP 入站访问 `6.6.6.6` 转发到本机 |
| Tesla HTTPS 访问域名 | AP dnsmasq 用 `address=/域名/6.6.6.6` 本地应答 | 直接回答 `6.6.6.6`；DNSPod A 记录同样更新为 `6.6.6.6` |
| AP 客户端上外网 | `ip_forward` + MASQUERADE | 不做 |
| 蓝牙配对 / PAN tether / 轮询 | 环境已有（本项目另有 `btTether`，默认关） | 有外网时跑 DNSPod/ACME |
| RFCOMM iAP2 | BlueZ 配对与 iAP2 通道号 | 通过有超时的 RFCOMM socket 主动连接 |
| 电源/待机 | systemd（建议不开 `--power-watch`） | 可选，但待机会 `pkill hostapd`，与 systemd 管理冲突 |
| 端口 8080/8443/7000/5353/15353 | 保证空闲、避免 avahi 抢 mDNS | 监听 |

## 库依赖

- 协议核心（bplist/TLV8/SRP/iAP2/AirPlay 帧）为对照 Kotlin 源码的手写实现——
  Go 生态无现成库；`bplist` 保留了 Kotlin 编码器的逐字节怪癖（负数 Long→double、
  插入序、uint64 引用宽度自适应）。
- 成熟库：`golang.org/x/crypto`（ChaCha20-Poly1305/X25519）、`gorilla/websocket`、
  `github.com/miekg/dns`（mDNS + 探测 DNS 应答）、`github.com/go-acme/lego/v4`
  （ACME DNS-01；DNS provider 由本工程实现）、标准库 `crypto/*`。
- DNSPod 的 TC3-HMAC-SHA256 签名与四个记录 API 为手写实现（离线构建，无 SDK），
  签名有独立实现的测试向量。

## 测试

```bash
go test ./...      # 60+ 用例：协议往返、加密、背压、触摸槽位、
                   # 路由事务结构/回滚顺序、待机两段式时序、配置校验、
                   # 真实 WebSocket 冒烟（busy/同源/viewport 断连）
go vet ./...
```

## 真机验证记录（来自上游）

- DNSPod 签发：腾讯云账号下 TC3 签名被接受，A 记录被修改，`_acme-challenge`
  TXT 创建，Let's Encrypt 校验通过，证书成功装到 HTTPS 监听。
- 联网检测：`curl http://connman.vn.cloud.tesla.cn/online/status.html` 返回
  200 + `X-ConnMan-Status: online` + 46 字节页面，同时验证了探测 DNS 劫持、
  低位端口映射和状态页三段链路。
- 只应答 ConnMan 不够：中国市场车机还会探测 baidu/qq/tesla，全部本地应答后
  才不会判定 Wi-Fi 无外网；有上行时应转发上游，否则车机到不了真实服务。

## 目录

```
cmd/wheelplay-go/     主程序（装配、信号、优雅退出）
internal/airplay/     RTSP/配对/流/隧道/HID/Bonjour/媒体引擎
internal/iap2/        链路层/CSM/消息目录/识别/无线控制/MFi
internal/web/         HTTP(S)/WebSocket/触摸租约/音频桥/TLS/静态资源
internal/controller/  状态机/媒体 Sink/触摸队列
internal/rootnet/     路由事务/端口映射/probe DNS/上行探测
internal/radio/       STA 关联/热点发现/待机唤醒/电源监听
internal/domain/      DNSPod/ACME/证书管理器
internal/probe/       车机联网检测的域名与应答（DNS/HTTP 共用）
internal/config/      设置持久化与校验
internal/bplist, internal/tlv8   协议编解码
```

## 许可证

GPL-3.0（与上游 WheelPlay 一致）。本工程是 WheelPlay Android 项目在 Go 上的
移植实现，协议常量、消息格式与行为语义均对照上游源码；上游项目及其引用的
VPN Hotspot、Material Icons 等来源署名见原仓库 `UPSTREAM.md`。
