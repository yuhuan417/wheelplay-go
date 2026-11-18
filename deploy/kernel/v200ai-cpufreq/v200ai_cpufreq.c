// SPDX-License-Identifier: GPL-2.0-only
/*
 * Clock-only cooling for the H6 V200-AI with unverified CPU regulators.
 * Keep the boot voltage and never exceed either the boot clock or 888 MHz.
 * These lower rates also occur in this board's CPU operating-point table.
 */
#include <linux/clk.h>
#include <linux/cpu.h>
#include <linux/cpufreq.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/thermal.h>
#include <linux/workqueue.h>

static struct clk *cpu_clk;
static unsigned long ceiling_hz;
static struct cpufreq_frequency_table rates[] = {
	{ .frequency = 480000 },
	{ .frequency = 720000 },
	{ .frequency = 816000 },
	{ .frequency = 888000 },
	{ .frequency = CPUFREQ_TABLE_END },
};

/* The deployed CPU thermal zone has zero polling delays. Keep sampling even
 * if no hardware interrupt arrives, using its existing trips and governor.
 */
static void poll_temperature(struct work_struct *work);
static DECLARE_DELAYED_WORK(thermal_poll, poll_temperature);

static void poll_temperature(struct work_struct *work)
{
	struct thermal_zone_device *zone;

	zone = thermal_zone_get_zone_by_name("cpu-thermal");
	if (!IS_ERR(zone))
		thermal_zone_device_update(zone, THERMAL_EVENT_UNSPECIFIED);
	schedule_delayed_work(&thermal_poll, msecs_to_jiffies(1000));
}

static int set_rate(struct cpufreq_policy *policy, unsigned int index)
{
	unsigned long hz = policy->freq_table[index].frequency * 1000UL;

	if (hz > ceiling_hz)
		return -EINVAL;
	return clk_set_rate(cpu_clk, hz);
}

static int init_policy(struct cpufreq_policy *policy)
{
	policy->clk = cpu_clk;
	/* All four A53 cores share the same CPU clock and thermal limit. */
	cpufreq_generic_init(policy, rates, 250000);
	return 0;
}

static struct cpufreq_driver driver = {
	.name = "v200ai-clock",
	.flags = CPUFREQ_CONST_LOOPS | CPUFREQ_IS_COOLING_DEV,
	.init = init_policy,
	.verify = cpufreq_generic_frequency_table_verify,
	.target_index = set_rate,
	.get = cpufreq_generic_get,
	.attr = cpufreq_generic_attr,
};

static int __init v200ai_init(void)
{
	struct device *cpu;
	unsigned long boot_hz;
	int i, ret;

	if (!of_machine_is_compatible("custom,h6-v200ai") ||
	    !of_machine_is_compatible("allwinner,sun50i-h6"))
		return -ENODEV;
	cpu = get_cpu_device(0);
	if (!cpu)
		return -ENODEV;
	cpu_clk = of_clk_get(cpu->of_node, 0);
	if (IS_ERR(cpu_clk))
		return PTR_ERR(cpu_clk);

	boot_hz = clk_get_rate(cpu_clk);
	ceiling_hz = min(boot_hz, 888000000UL);
	if (ceiling_hz < 480000000UL) {
		ret = -EINVAL;
		goto put_clock;
	}
	for (i = 0; rates[i].frequency != CPUFREQ_TABLE_END; i++) {
		unsigned long hz = rates[i].frequency * 1000UL;

		if (hz > ceiling_hz)
			rates[i].frequency = CPUFREQ_ENTRY_INVALID;
		else if (clk_round_rate(cpu_clk, hz) != hz) {
			ret = -EINVAL;
			goto put_clock;
		}
	}
	ret = cpufreq_register_driver(&driver);
	if (ret)
		goto put_clock;
	schedule_delayed_work(&thermal_poll, 0);
	pr_info("v200ai-cpufreq: boot=%lu kHz ceiling=%lu kHz, voltage unchanged\n",
		boot_hz / 1000, ceiling_hz / 1000);
	return 0;

put_clock:
	clk_put(cpu_clk);
	return ret;
}

static void __exit v200ai_exit(void)
{
	cancel_delayed_work_sync(&thermal_poll);
	cpufreq_unregister_driver(&driver);
	clk_put(cpu_clk);
}

module_init(v200ai_init);
module_exit(v200ai_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("H6 V200-AI clock-only CPU cooling capped at boot frequency");
MODULE_SOFTDEP("pre: sun8i_thermal");
