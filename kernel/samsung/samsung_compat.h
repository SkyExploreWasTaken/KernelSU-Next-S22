/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KSU_SAMSUNG_COMPAT_H
#define __KSU_SAMSUNG_COMPAT_H

#include <linux/types.h>

struct cred;
struct task_struct;

/*
 * Resolved kernel symbols used on Samsung Exynos 2200 (android12-5.10)
 * kernels where direct exports are absent or gated by KDP/RKP/DEFEX.
 */
struct ksu_samsung_syms {
	unsigned long kallsyms_on_each_symbol;
	unsigned long aarch64_insn_write;
	unsigned long swapper_pg_dir;
	unsigned long selinux_state;
	unsigned long selinux_blob_sizes;

	/* Samsung KDP / RKP / DEFEX (NULL on standard kernels) */
	unsigned long kdp_assign_pgd;
	unsigned long kdp_usecount_dec_and_test;
	unsigned long task_defex_enforce;
	unsigned long is_rkp_ro_buffer;
	unsigned long rkp_ro_alloc;

	/* CFI targets */
	unsigned long cfi_slowpath;
	unsigned long cfi_slowpath_diag;
	unsigned long cfi_check_fail;
	unsigned long report_cfi_failure;
	unsigned long ubsan_cfi_check_fail_abort;

	bool initialized;
	bool kdp_available;
	bool rkp_active;
	bool defex_available;
};

extern struct ksu_samsung_syms ksu_syms;

int ksu_init_symbols(void);
unsigned long ksu_kallsyms_lookup_name(const char *name);
unsigned long ksu_lookup_name_unrestricted(const char *name);

int ksu_pte_init(void);
int ksu_make_rw_pte(unsigned long addr);
int ksu_make_exec_pte(unsigned long addr);
int ksu_write_kernel_protected(void *dst, const void *src, size_t len);

int ksu_early_cfi_bypass(void);
int ksu_patch_cfi_functions(void);

int ksu_samsung_compat_init(void);
void ksu_samsung_compat_exit(void);

#ifdef CONFIG_KSU_SOFT_REBOOT_GUARD
int ksu_soft_reboot_guard_init(void);
void ksu_soft_reboot_guard_exit(void);
void ksu_soft_reboot_reset_state(void);
#else
static inline int ksu_soft_reboot_guard_init(void) { return 0; }
static inline void ksu_soft_reboot_guard_exit(void) {}
static inline void ksu_soft_reboot_reset_state(void) {}
#endif

#endif /* __KSU_SAMSUNG_COMPAT_H */
