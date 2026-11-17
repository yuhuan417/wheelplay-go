#!/bin/sh
set -eu

wifi_script=${WHEELPLAY_WIFI_SCRIPT:-/usr/local/bin/wifi-mode.sh}
tether_script=${WHEELPLAY_TETHER_SCRIPT:-/usr/local/bin/bt-tether.sh}
stamp=$(date +%Y%m%d%H%M%S)
tmp_wifi=$(mktemp)
tmp_tether=$(mktemp)
trap 'rm -f "$tmp_wifi" "$tmp_tether"' EXIT

[ -f "$wifi_script" ] && [ -f "$tether_script" ] || { echo "V200-AI network scripts not found" >&2; exit 1; }

# Remove the AP isolation hook previously installed by WheelPlay, and keep
# forwarding enabled whenever the existing AP startup flow starts wlan0.
perl -0pe '
s~\n\t/usr/local/sbin/wheelplay-ap-firewall \|\| \{ echo "无法安装 AP 公网隔离规则" >&2; return 1; \}~~;
s~do_ap\(\) \{\n\tneed_root\n~do_ap() {\n\tneed_root\n\tsysctl -q -w net.ipv4.ip_forward=1\n~ or die "AP start hook not found\\n"' "$wifi_script" > "$tmp_wifi"

# Restore AP-client NAT after bnep0 has its DHCP address, so tether reconnects
# automatically recover the same path without a separate service.
perl -0pe '
if (!/AP_NET=192\.168\.50\.0\/24/) {
s{\nIFACE=bnep0\n}{\nIFACE=bnep0\nAP_NET=192.168.50.0/24\n} or die "tether interface marker not found\\n";
s{\n\n/usr/local/bin/net-dns\.sh}{

# Share the Bluetooth PAN uplink with clients on the system AP.
if ip -4 addr show wlan0 2>/dev/null | grep -q "192.168.50.1/24"; then
    sysctl -q -w net.ipv4.ip_forward=1
    iptables -t nat -C POSTROUTING -s \$AP_NET -o \$IFACE -j MASQUERADE 2>/dev/null \\
        || iptables -t nat -A POSTROUTING -s \$AP_NET -o \$IFACE -j MASQUERADE
    log "AP 客户端 NAT 就绪（\$AP_NET → \$IFACE）"
fi

/usr/local/bin/net-dns.sh}s or die "tether NAT insertion point not found\\n";
}' "$tether_script" > "$tmp_tether"

bash -n "$tmp_wifi"
bash -n "$tmp_tether"
cp -p "$wifi_script" "$wifi_script.$stamp.bak"
cp -p "$tether_script" "$tether_script.$stamp.bak"
cat "$tmp_wifi" > "$wifi_script"
cat "$tmp_tether" > "$tether_script"

# Restore forwarding immediately for the currently connected PAN. The tether
# script reinstalls the masquerade rule on every later PAN connection.
sysctl -q -w net.ipv4.ip_forward=1
iptables -t nat -C POSTROUTING -s 192.168.50.0/24 -o bnep0 -j MASQUERADE 2>/dev/null \
	|| iptables -t nat -A POSTROUTING -s 192.168.50.0/24 -o bnep0 -j MASQUERADE
while iptables -w 2 -D FORWARD -i wlan0 -m comment --comment wheelplay-ap-no-internet -j REJECT 2>/dev/null; do :; done
while ip6tables -w 2 -D FORWARD -i wlan0 -m comment --comment wheelplay-ap-no-internet -j REJECT 2>/dev/null; do :; done
