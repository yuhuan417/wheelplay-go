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
| iAP2 链路与无线控制 | `internal/iap2` | 链路层（marker/SYN/ACK/重传）、CSM 0x4040 帧、识别 0x1D01、0x5703/0x4301、MFi 0xAA00–0xAA06、订阅 0x5000/0x5200/0xAE00/0x4157/0x4154 |
| 车机浏览器串流（协议 v1） | `internal/web` + `internal/web/assets` | `/stream` WebSocket：WVC1/WPA1/WPM1 二进制帧、ping/status、触摸双槽位、同源 403、busy 单控制器、WebCodecs（仅 HTTPS）、音频 ACK 背压（4 在途/128 上限/预算丢弃）、1500 ms 触摸超时、6 s 看门狗 |
| 浏览器音频/麦克风 | `internal/web` + `internal/controller/sink.go` | 解码 PCM→WPA1（LPCM 字节序翻转；AAC 经 ffmpeg 解码），WPM1 麦克风上行 20 ms 帧 |
| Tesla 兼容（Root 热点路由） | `internal/rootnet` | `/32` 加到 lo、priority 9000 规则、iptables DNAT 80/443→监听端口、事务 shell（EXIT trap 逆序回滚、`WHEELPLAY_*` 标记）、端口占用预检 |
| Wi-Fi 联网检测应答 | `internal/rootnet` | DNS :15353 应答 connman 三个探测域（A 记录/AAAA 空应答/其余转发 2 s 预算），46 字节 `/online/status.html` + `X-ConnMan-Status: online` |
| 省电待机/通电唤醒 | `internal/radio` | 待机关闭 Wi-Fi/热点/蓝牙；唤醒两段式：先 Wi-Fi+蓝牙 → 等 STA 关联（≤10 s）→ 再启动热点（等不到也照常启动） |
| DuckDNS + Let's Encrypt | `internal/domain` | DuckDNS A 记录/TXT（lego DNS-01）、6 h 检查周期、30 天续签阈值、2/4/8/16/30 分钟退避 |
| 本地 HTTPS CA | `internal/web/tls.go` | RSA-2048 CA（10 年）+ 短期叶子证书（7 天），SAN 含局域网地址/共享 IP/域名，SHA-256 指纹 + `/certificate.crt` 下载 |
| 显示尺寸记忆 | `internal/config` | 浏览器视口 → 上次成功会话尺寸 → 1280×720；320–8192/偶数/宽高比 0.5–4.0 校验 |
| 触摸合并/重连预算 | `internal/controller` | 连续同签名 move 合并、30 s FirstTCP 看门狗、45 s 交接看门狗、蓝牙回退、5 次启动重试预算 |

未移植（Android 专属）：MediaSession 系统通知、前台服务与 WakeLock、
`app_process`/Binder 电台控制（Linux 上以 rfkill/hostapd/nmcli 等价实现）。

## 构建与运行

```bash
cd ~/wheelplay-go
go build -o wheelplay-go ./cmd/wheelplay-go

sudo ./wheelplay-go \
  --data /var/lib/wheelplay \
  --http-port 8080 --https-port 8443 \
  --airplay-port 7000 \
  --bt-address AA:BB:CC:DD:EE:FF \
  --hotspot-start "hostapd -B /etc/hostapd/hostapd.conf"
```

- 车机浏览器打开 `http://<设备IP>:8080/`（设置与状态），视频必须走
  `https://<设备IP>:8443/`（WebCodecs 要求安全上下文），在
  `/certificate.crt` 下载根证书并让车机信任。
- Tesla 兼容：配置 `config.json` 中 `teslaEnabled/teslaAddress` 后，root 路由
  把 `100.96.0.1` 的 80/443 映射到监听端口，DNS 53 被 DNAT 到本地 :15353。

### 蓝牙传输

iAP2 over RFCOMM 需要 BlueZ 的 `rfcomm`（或在 `bt-address` 里给 `host:port`
用 TCP 模拟手机做联调）：

```bash
sudo rfcomm connect 0 AA:BB:CC:DD:EE:FF 1   # 先建立 /dev/rfcomm0
sudo ./wheelplay-go --bt-address AA:BB:CC:DD:EE:FF ...
```

MFi 离线认证资产（可选）放 `--data/offline-mfi/identity.pk8` 与
`certificate.p7b`（与 APK 的 MfiAssetStore 相同格式，P-256）。

### 热点

唤醒第二阶段按以下顺序探测热点启动方式：
`--hotspot-start` 命令 → `/etc/hostapd/hostapd.conf`（`hostapd -B`）→
nmcli 名字含 "hotspot" 的连接。STA 关联检测依次用 `iw`/`wpa_cli`/`nmcli`。

## 库依赖

- 协议核心（bplist/TLV8/SRP/iAP2/AirPlay 帧）为对照 Kotlin 源码的手写实现——
  Go 生态无现成库；`bplist` 保留了 Kotlin 编码器的逐字节怪癖（负数 Long→double、
  插入序、uint64 引用宽度自适应）。
- 成熟库：`golang.org/x/crypto`（ChaCha20-Poly1305/X25519）、`gorilla/websocket`、
  `github.com/miekg/dns`（mDNS + 探测 DNS 应答）、`github.com/go-acme/lego/v4`
  （ACME DNS-01 + DuckDNS provider）、标准库 `crypto/*`。

## 测试

```bash
go test ./...      # 60+ 用例：协议往返、加密、背压、触摸槽位、
                   # 路由事务结构/回滚顺序、待机两段式时序、配置校验、
                   # 真实 WebSocket 冒烟（busy/同源/viewport 断连）
go vet ./...
```

## 目录

```
cmd/wheelplay-go/     主程序（装配、信号、优雅退出）
internal/airplay/     RTSP/配对/流/隧道/HID/Bonjour/媒体引擎
internal/iap2/        链路层/CSM/消息目录/识别/无线控制/MFi
internal/web/         HTTP(S)/WebSocket/触摸租约/音频桥/TLS/静态资源
internal/controller/  状态机/媒体 Sink/触摸队列
internal/rootnet/     路由事务/端口映射/DNS 探测/ConnMan 应答
internal/radio/       STA 关联/热点发现/待机唤醒
internal/domain/      DuckDNS/ACME/证书管理器
internal/config/      设置持久化与校验
internal/bplist, internal/tlv8   协议编解码
```

## 许可证

GPL-3.0（与上游 WheelPlay 一致）。本工程是 WheelPlay Android 项目在 Go 上的
移植实现，协议常量、消息格式与行为语义均对照上游源码；上游项目及其引用的
VPN Hotspot、Material Icons 等来源署名见原仓库 `UPSTREAM.md`。
