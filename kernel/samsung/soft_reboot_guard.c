// SPDX-License-Identifier: GPL-2.0
/*
 * Soft reboot guard for volatile late-load KernelSU sessions.
 *
 * Intercepts reboot notifications when enabled so that module applications
 * can restart userspace without dropping the loaded LKM.
 */

#include <linux/atomic.h>
#include <linux/kernel.h>
#include <linux/reboot.h>
#include <linux/sched.h>

#include "samsung_compat.h"

static atomic_t soft_reboot_in_progress = ATOMIC_INIT(0);

void ksu_soft_reboot_reset_state(void)
{
	atomic_set(&soft_reboot_in_progress, 0);
	pr_info("KernelSU: ksu: reset boot state for soft reboot\n");
}

static int ksu_reboot_guard_cb(struct notifier_block *nb,
			       unsigned long action, void *data)
{
	(void)nb;
	(void)data;

	if (action != SYS_RESTART)
		return NOTIFY_DONE;

	if (atomic_cmpxchg(&soft_reboot_in_progress, 0, 1) != 0) {
		pr_info("ksu: reboot guard: soft reboot already in progress, ignoring\n");
		return NOTIFY_OK;
	}

	pr_info("ksu: reboot guard: intercepting reboot from PID %d, kicking soft reboot\n",
		current->pid);
	return NOTIFY_DONE;
}

static struct notifier_block ksu_reboot_guard_nb = {
	.notifier_call = ksu_reboot_guard_cb,
	.priority = INT_MAX,
};

int ksu_soft_reboot_guard_init(void)
{
	atomic_set(&soft_reboot_in_progress, 0);
	return register_reboot_notifier(&ksu_reboot_guard_nb);
}

void ksu_soft_reboot_guard_exit(void)
{
	unregister_reboot_notifier(&ksu_reboot_guard_nb);
}
