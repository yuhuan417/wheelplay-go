# V200-AI CPU 温控降频

适用实机：`custom,h6-v200ai` / `allwinner,sun50i-h6`，Debian
`6.1.0-54-arm64`（`6.1.190-1`）。CPU 原运行频率为 888 MHz；设备树声明的
AXP805/806 电源控制器实测 I²C 探测超时，不能直接启用依赖调压的完整 DVFS。

本模块只通过已有 CPU 时钟驱动调整时钟，保留启动电压，不访问 PMIC。
频率表取现有设备树的 480、720、816、888 MHz，并剔除超过模块加载时频率的档位。
所以本模块不能用于提高 CPU 性能上限，不能替代正确的板级供电配置。

四核共享一个 cpufreq policy，默认沿用内核的 `schedutil` governor。
`CPUFREQ_IS_COOLING_DEV` 让内核注册 `cpufreq-cpu0`，绑定已有 CPU 温区的
cooling map：85°C 被动降温、2°C 回滞、100°C critical 保护均由原设备树定义。
模块每秒调用一次温区更新，因为当前 CPU 温区的 polling delay 为零。
温区阈值和 governor 不由本模块改写；GPU 温控不在本模块范围内。

## 构建

在 x86 主机上使用完全匹配的 arm64/common headers、Module.symvers，
以及同版本的 amd64 linux-kbuild（供主机运行构建工具）。所有编译产物放在仓库外：

```sh
mkdir -p /tmp/v200ai-cpufreq-build
cp deploy/kernel/v200ai-cpufreq/Makefile deploy/kernel/v200ai-cpufreq/*.c /tmp/v200ai-cpufreq-build/
make -C /path/to/linux-headers-6.1.0-54-arm64 \
  M=/tmp/v200ai-cpufreq-build ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu- \
  CC=aarch64-linux-gnu-gcc LD=aarch64-linux-gnu-ld modules
aarch64-linux-gnu-strip --strip-debug /tmp/v200ai-cpufreq-build/v200ai_cpufreq.ko
modinfo -F vermagic /tmp/v200ai-cpufreq-build/v200ai_cpufreq.ko
```

预期 vermagic：`6.1.0-54-arm64 SMP mod_unload modversions aarch64`。
内核升级后需要重新编译，不能强制加载旧模块。

## 安装和检查

先恢复同版本 Debian 包提供的 `sun8i_thermal.ko`，并确认 CPU 温区已有温度读数。
随后在盒子上安装已验证的模块：

```sh
install -D -m 644 /tmp/v200ai_cpufreq.ko /lib/modules/$(uname -r)/extra/v200ai_cpufreq.ko
depmod -a
modprobe v200ai_cpufreq
printf 'sun8i_thermal\nv200ai_cpufreq\n' > /etc/modules-load.d/v200ai-cpufreq.conf
```

复用现有 systemd-modules-load，不创建新服务、不修改 DTB 或启动镜像。

```sh
cat /sys/devices/system/cpu/cpufreq/policy0/scaling_driver
cat /sys/devices/system/cpu/cpufreq/policy0/scaling_available_frequencies
cat /sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq
cat /sys/class/thermal/thermal_zone0/temp
ls -l /sys/class/thermal/thermal_zone0/cdev*
cat /sys/class/thermal/cooling_device*/type
cat /sys/class/thermal/cooling_device*/cur_state
```

频率单位为 kHz，温度单位为毫摄氏度。实机验证：通过 cooling device 设置状态 3
时，实际时钟降到 480 MHz；解除限制后 performance governor 可恢复 888 MHz。
验证结束恢复 `schedutil`。之后 CPU 自然升至约 85.9°C 时，内核自动将
频率上限从 888 MHz 降到 816 MHz；温度回落至约 83°C 后，上限恢复 888 MHz。
未使用人工加热或持续满载压测。

## 回退

```sh
rm -f /etc/modules-load.d/v200ai-cpufreq.conf
modprobe -r v200ai_cpufreq
rm -f /lib/modules/$(uname -r)/extra/v200ai_cpufreq.ko
depmod -a
```

卸载后 CPU 保留当时的时钟，不主动升频；温度传感器保持工作。
重新加载时会重新取当前时钟作为上限，因此卸载后若当前频率较低，重新加载的
上限也会相应降低；重新上电后再取正常启动频率。
