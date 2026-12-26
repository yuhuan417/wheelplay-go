#!/bin/bash
# v200ai-bt-watchdog.sh — 监控 hci0 UART H4 失步/卡死及僵尸 bnep0，按需自愈。
# 子命令:
#   check            周期检查（默认）
#   --force-recover  立即执行全量 hci0 + WiFi SDIO 恢复（跳过会话保护与限频）
set -u
export LC_ALL=C

LOG=/var/log/bt-watchdog.log
STATE=/run/v200ai-bt-watchdog.state
LOCK=/run/v200ai-bt-watchdog.lock
CONF=/etc/v200ai-bt-tether.conf
IFACE_WIFI=wlan0
IFACE_PAN=bnep0

MODE="${1:-check}"
case "$MODE" in
    check|--force-recover) ;;
    *) echo "用法: $0 [check|--force-recover]" >&2; exit 2 ;;
esac

log() {
    local msg
    msg="$(date '+%F %T') [bt-watchdog] $*"
    printf '%s\n' "$msg"
    printf '%s\n' "$msg" >> "$LOG" 2>/dev/null || true
}

mono_now() {
    cut -d. -f1 /proc/uptime
}

wifi_alive() {
    timeout 2 iw dev "$IFACE_WIFI" info 2>/dev/null | grep -qE '^[[:space:]]*channel [0-9]'
}

pin_ttys1_irq() {
    local irq
    irq=$(awk -F: '$2 ~ /[[:space:]]ttyS1([[:space:]]|$)/ {gsub(/ /,"",$1); print $1; exit}' /proc/interrupts)
    if [ -n "$irq" ] && [ -w "/proc/irq/$irq/smp_affinity_list" ]; then
        if echo 1 > "/proc/irq/$irq/smp_affinity_list" 2>/dev/null; then
            log "ttyS1 IRQ ${irq} 已绑定 CPU 1"
        fi
    fi
}

get_bt_addr() {
    [ -r "$CONF" ] || return 0
    sed -n 's/^BT_ADDR=//p' "$CONF" | tr -d ' \t\r' | head -1
}

disconnect_pan() {
    local bt_addr dev timeout_sec="${1:-5}"
    bt_addr=$(get_bt_addr)
    if [ -n "$bt_addr" ]; then
        dev="/org/bluez/hci0/dev_${bt_addr//:/_}"
        timeout "$timeout_sec" busctl call org.bluez "$dev" org.bluez.Network1 Disconnect >/dev/null 2>&1 || true
    fi
}

current_kernel_cursor() {
    journalctl -b 0 -k -n 1 --show-cursor --no-pager 2>/dev/null | sed -n 's/^-- cursor: //p' | tail -n 1
}

LAST_CURSOR=""
TOT_FRAME=0
TX_STRIKES=0
WD_STRIKES=0
PROBE_FAILS=0
PENDING_RESET=0
LAST_RECOVERY_MONO=0
RECOVERY_TIMES=""

load_state() {
    [ -r "$STATE" ] || return 0
    local k v
    while IFS='=' read -r k v; do
        case "$k" in
            LAST_CURSOR)        LAST_CURSOR="$v" ;;
            TOT_FRAME)          TOT_FRAME="${v:-0}" ;;
            TX_STRIKES)         TX_STRIKES="${v:-0}" ;;
            WD_STRIKES)         WD_STRIKES="${v:-0}" ;;
            PROBE_FAILS)        PROBE_FAILS="${v:-0}" ;;
            PENDING_RESET)      PENDING_RESET="${v:-0}" ;;
            LAST_RECOVERY_MONO) LAST_RECOVERY_MONO="${v:-0}" ;;
            RECOVERY_TIMES)     RECOVERY_TIMES="$v" ;;
        esac
    done < "$STATE"
}

save_state() {
    local tmp="${STATE}.tmp.$$"
    {
        printf 'LAST_CURSOR=%s\n' "$LAST_CURSOR"
        printf 'TOT_FRAME=%s\n' "$TOT_FRAME"
        printf 'TX_STRIKES=%s\n' "$TX_STRIKES"
        printf 'WD_STRIKES=%s\n' "$WD_STRIKES"
        printf 'PROBE_FAILS=%s\n' "$PROBE_FAILS"
        printf 'PENDING_RESET=%s\n' "$PENDING_RESET"
        printf 'LAST_RECOVERY_MONO=%s\n' "$LAST_RECOVERY_MONO"
        printf 'RECOVERY_TIMES=%s\n' "$RECOVERY_TIMES"
    } > "$tmp" && mv -f "$tmp" "$STATE"
}

prune_recovery_times() {
    local now="$1" kept="" t
    for t in $RECOVERY_TIMES; do
        case "$t" in ''|*[!0-9]*) continue ;; esac
        if [ "$t" -le "$now" ] && [ $((now - t)) -lt 1800 ]; then
            kept="${kept:+$kept }$t"
        fi
    done
    RECOVERY_TIMES="$kept"
}

count_words() {
    local n=0 x
    for x in $1; do
        n=$((n + 1))
    done
    echo "$n"
}

do_recover() {
    local reason="$1"
    local now
    now=$(mono_now)

    local was_hostapd=0 was_sta=0 was_wheelplay=0 was_bt=0
    systemctl is-active --quiet hostapd.service && was_hostapd=1
    systemctl is-active --quiet wpa_supplicant@wlan0.service && was_sta=1
    systemctl is-active --quiet wheelplay-go.service && was_wheelplay=1
    systemctl is-active --quiet bluetooth.service && was_bt=1

    log "开始全量恢复 hci0 + WiFi SDIO，原因=${reason} (hostapd=${was_hostapd} sta=${was_sta} bt=${was_bt} wp=${was_wheelplay})"

    local services_restored=0
    restart_services() {
        [ "$services_restored" = 1 ] && return 0
        services_restored=1
        if [ "$was_bt" = 1 ]; then
            systemctl start bluetooth.service 2>/dev/null || log "⚠ 启动 bluetooth.service 失败"
        fi
        if [ "$was_hostapd" = 1 ]; then
            systemctl reset-failed hostapd.service 2>/dev/null || true
            systemctl start hostapd.service 2>/dev/null || log "⚠ 启动 hostapd.service 失败"
        elif [ "$was_sta" = 1 ]; then
            systemctl start wpa_supplicant@wlan0.service 2>/dev/null || log "⚠ 启动 wpa_supplicant@wlan0.service 失败"
        fi
        if [ "$was_wheelplay" = 1 ]; then
            systemctl start wheelplay-go.service 2>/dev/null || log "⚠ 启动 wheelplay-go.service 失败"
        fi
        systemctl start --no-block v200ai-bt-pan.service >/dev/null 2>&1 || true
    }
    trap restart_services EXIT

    disconnect_pan 3
    [ "$was_wheelplay" = 1 ] && systemctl stop wheelplay-go.service 2>/dev/null || true
    [ "$was_bt" = 1 ] && systemctl stop bluetooth.service 2>/dev/null || true
    if [ "$was_hostapd" = 1 ]; then
        systemctl stop hostapd.service 2>/dev/null || true
    elif [ "$was_sta" = 1 ]; then
        systemctl stop wpa_supplicant@wlan0.service 2>/dev/null || true
    fi

    local pre_cursor
    pre_cursor=$(current_kernel_cursor)

    hciconfig hci0 down 2>/dev/null || true
    if ! modprobe -r hci_uart 2>/dev/null; then
        sleep 1
        echo serial0-0 > /sys/bus/serial/drivers/hci_uart_bcm/unbind 2>/dev/null || true
        sleep 1
        modprobe -r hci_uart 2>/dev/null || true
    fi
    sleep 1

    if lsmod | grep -q '^hci_uart '; then
        log "hci_uart 未卸载，尝试重新 bind serial0-0"
        echo serial0-0 > /sys/bus/serial/drivers/hci_uart_bcm/bind 2>/dev/null || log "⚠ bind serial0-0 失败"
    else
        modprobe hci_uart 2>/dev/null || log "⚠ modprobe hci_uart 失败"
    fi

    local i patch_ok=0 hci_ok=0
    for i in $(seq 1 60); do
        if [ -n "$pre_cursor" ]; then
            if journalctl -b 0 -k --after-cursor="$pre_cursor" --no-pager 2>/dev/null | grep -q "build 0353"; then
                patch_ok=1
                break
            fi
        elif dmesg | tail -n 30 | grep -q "build 0353"; then
            patch_ok=1
            break
        fi
        sleep 0.5
    done
    [ "$patch_ok" = 1 ] && log "蓝牙补丁已重新加载" || log "⚠ 等待蓝牙补丁(build 0353)超时"

    hciconfig hci0 up 2>/dev/null || true
    for i in $(seq 1 40); do
        if hciconfig hci0 2>/dev/null | grep -q 'UP RUNNING'; then
            hci_ok=1
            break
        fi
        sleep 0.5
    done
    [ "$hci_ok" = 1 ] && log "hci0 已 UP RUNNING" || log "⚠ hci0 未进入 UP RUNNING"

    pin_ttys1_irq

    local wifi_ok=0
    if wifi_alive; then
        wifi_ok=1
        log "BT 重载后 WiFi 控制通道仍正常"
    else
        log "BT 重载后 WiFi 控制通道失效，执行 sdio-reset.sh --no-stop"
        /usr/local/bin/sdio-reset.sh --no-stop >/dev/null 2>&1 || true
        for i in 1 2 3 4 5; do
            if wifi_alive; then
                wifi_ok=1
                break
            fi
            sleep 1
        done
        [ "$wifi_ok" = 1 ] && log "sdio-reset 后 WiFi 控制通道已恢复" || log "⚠ sdio-reset 后 WiFi 仍无响应"
    fi

    restart_services
    trap - EXIT

    LAST_CURSOR=$(current_kernel_cursor)
    TOT_FRAME=0
    TX_STRIKES=0
    WD_STRIKES=0
    PROBE_FAILS=0
    PENDING_RESET=0
    prune_recovery_times "$now"
    LAST_RECOVERY_MONO="$now"
    RECOVERY_TIMES="${RECOVERY_TIMES:+$RECOVERY_TIMES }$now"
    save_state

    log "全量恢复结束: hci0_up=${hci_ok} wifi_alive=${wifi_ok}"
    [ "$hci_ok" = 1 ] && [ "$wifi_ok" = 1 ]
}

exec 9>"$LOCK"
if [ "$MODE" = "--force-recover" ]; then
    flock -w 15 9 || { log "获取恢复锁超时"; exit 1; }
    load_state
    do_recover "force-recover"
    exit $?
fi

flock -n 9 || exit 0

NOW=$(mono_now)
if [ "$NOW" -lt 60 ]; then
    exit 0
fi

# 若 v200ai-bt-late.service 未处于 active，说明本轮启动 Wi-Fi/BT 底层未就绪，不循环触发恢复
if ! systemctl is-active --quiet v200ai-bt-late.service; then
    exit 0
fi

load_state

# 增量扫描当前 boot 内核日志（使用 cursor，免疫无 RTC 校时跳变）
if [ -z "$LAST_CURSOR" ]; then
    OUT=$(journalctl -b 0 -k --show-cursor --no-pager 2>/dev/null || true)
else
    if ! OUT=$(journalctl -b 0 -k --after-cursor="$LAST_CURSOR" --show-cursor --no-pager 2>/dev/null); then
        OUT=$(journalctl -b 0 -k -n 200 --show-cursor --no-pager 2>/dev/null || true)
    fi
fi

NEW_CURSOR=$(printf '%s\n' "$OUT" | sed -n 's/^-- cursor: //p' | tail -n 1)
if [ -n "$NEW_CURSOR" ]; then
    LAST_CURSOR="$NEW_CURSOR"
fi

d_frame=$(printf '%s\n' "$OUT" | grep -c 'Bluetooth: hci0: Frame reassembly failed' || true)
d_tx=$(printf '%s\n' "$OUT" | grep -c 'Bluetooth: hci0: link tx timeout' || true)
d_wd=$(printf '%s\n' "$OUT" | grep -c 'bnep0: NETDEV WATCHDOG:' || true)
d_frame="${d_frame:-0}"
d_tx="${d_tx:-0}"
d_wd="${d_wd:-0}"

TOT_FRAME=$((TOT_FRAME + d_frame))
if [ "$d_tx" -ge 2 ]; then
    TX_STRIKES=$((TX_STRIKES + 1))
elif [ "$d_tx" -eq 0 ]; then
    TX_STRIKES=0
fi
if [ "$d_wd" -ge 2 ]; then
    WD_STRIKES=$((WD_STRIKES + 1))
elif [ "$d_wd" -eq 0 ]; then
    WD_STRIKES=0
fi

# 主动 HCI 探活
if hciconfig hci0 2>/dev/null | grep -q 'UP RUNNING' \
    && timeout 4 hcitool -i hci0 cmd 0x04 0x0001 >/dev/null 2>&1; then
    PROBE_FAILS=0
else
    PROBE_FAILS=$((PROBE_FAILS + 1))
    log "HCI 探活失败 (${PROBE_FAILS})"
fi

need_recover=0
reason=""
if [ "$PENDING_RESET" = 1 ]; then
    need_recover=1
    reason="pending-reset"
elif [ "$d_frame" -ge 20 ] || [ "$TOT_FRAME" -ge 30 ]; then
    need_recover=1
    reason="frame-reassembly(d=${d_frame},tot=${TOT_FRAME})"
elif [ "$d_tx" -ge 3 ] || [ "$TX_STRIKES" -ge 2 ]; then
    need_recover=1
    reason="link-tx-timeout(d=${d_tx},strikes=${TX_STRIKES})"
elif [ "$PROBE_FAILS" -ge 2 ]; then
    need_recover=1
    reason="hci-probe-failed(${PROBE_FAILS})"
fi

if [ "$need_recover" = 0 ]; then
    if [ "$WD_STRIKES" -ge 2 ] && [ -e "/sys/class/net/$IFACE_PAN" ]; then
        log "检测到僵尸 ${IFACE_PAN} (WD_STRIKES=${WD_STRIKES})，执行软断开重连"
        disconnect_pan 5
        sleep 2
        if [ -e "/sys/class/net/$IFACE_PAN" ]; then
            ip link set "$IFACE_PAN" down 2>/dev/null || true
        fi
        WD_STRIKES=0
        save_state
        systemctl start --no-block v200ai-bt-pan.service >/dev/null 2>&1 || true
        exit 0
    fi
    save_state
    exit 0
fi

# 活跃 CarPlay 会话保护：避免行驶中因 SDIO 重置打断 WiFi 画面
if ss -Htn state established '( sport = :7000 )' 2>/dev/null | grep -q .; then
    PENDING_RESET=1
    log "检测到异常(${reason})，但存在活跃 CarPlay 会话(:7000)，延迟恢复"
    save_state
    exit 0
fi

# 限频与冷却（单调秒数，免疫 NTP 跳变）
prune_recovery_times "$NOW"
if [ "$LAST_RECOVERY_MONO" -gt 0 ] && [ $((NOW - LAST_RECOVERY_MONO)) -lt 120 ]; then
    log "检测到异常(${reason})，但距上次恢复不足 120s (${LAST_RECOVERY_MONO} -> ${NOW})，跳过"
    save_state
    exit 0
fi
rec_count=$(count_words "$RECOVERY_TIMES")
if [ "$rec_count" -ge 3 ]; then
    log "检测到异常(${reason})，但 1800s 内已恢复 ${rec_count} 次，达到上限，跳过"
    save_state
    exit 0
fi

do_recover "$reason"
exit $?
