// SPDX-License-Identifier: GPL-2.0
/*
 * Samsung KDP / RKP / DEFEX and CFI compatibility helpers for late-load
 * KernelSU LKM on Exynos 2200 (SM-S901B / android12-5.10).
 *
 * Clean-room implementation inspired by publicly observable interfaces.
 * Verify symbol names and struct offsets against your exact
 * SM-S901B_16_Opensource kernel tree before building.
 */

#include <linux/kernel.h>
#include <linux/kallsyms.h>
#include <linux/kprobes.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/string.h>
#include <asm/cacheflush.h>
#include <asm/pgtable.h>

#include "samsung_compat.h"

struct ksu_samsung_syms ksu_syms;
EXPORT_SYMBOL(ksu_syms);

/* AArch64 RET instruction encoding */
#define KSU_AARCH64_INSN_RET 0xd65f03c0U

struct ksu_lookup_ctx {
	const char *target;
	unsigned long addr;
};

typedef int (*kallsyms_on_each_fn)(int (*fn)(void *, const char *,
					     struct module *, unsigned long),
				   void *data);
typedef int (*aarch64_insn_write_fn)(void *addr, u32 insn);

static int ksu_match_symbol_cb(void *data, const char *name,
			       struct module *mod, unsigned long addr)
{
	struct ksu_lookup_ctx *ctx = data;

	(void)mod;
	if (strcmp(name, ctx->target) == 0) {
		ctx->addr = addr;
		return 1;
	}
	return 0;
}

/*
 * Bootstrap kallsyms_on_each_symbol via a temporary kprobe so that we do not
 * depend on exported kallsyms_lookup_name on 5.10+ GKI/Samsung kernels.
 */
static unsigned long ksu_bootstrap_kallsyms_on_each(void)
{
	struct kprobe kp = {
		.symbol_name = "kallsyms_on_each_symbol",
	};
	unsigned long addr = 0;

	if (register_kprobe(&kp) == 0) {
		addr = (unsigned long)kp.addr;
		unregister_kprobe(&kp);
	}
	return addr;
}

unsigned long ksu_lookup_name_unrestricted(const char *name)
{
	kallsyms_on_each_fn on_each;
	struct ksu_lookup_ctx ctx = {
		.target = name,
		.addr = 0,
	};

	if (!ksu_syms.kallsyms_on_each_symbol)
		ksu_syms.kallsyms_on_each_symbol =
			ksu_bootstrap_kallsyms_on_each();

	if (!ksu_syms.kallsyms_on_each_symbol)
		return 0;

	on_each = (kallsyms_on_each_fn)ksu_syms.kallsyms_on_each_symbol;
	on_each(ksu_match_symbol_cb, &ctx);
	return ctx.addr;
}
EXPORT_SYMBOL(ksu_lookup_name_unrestricted);

unsigned long ksu_kallsyms_lookup_name(const char *name)
{
	return ksu_lookup_name_unrestricted(name);
}
EXPORT_SYMBOL(ksu_kallsyms_lookup_name);

int ksu_init_symbols(void)
{
	if (ksu_syms.initialized)
		return 0;

	ksu_syms.kallsyms_on_each_symbol = ksu_bootstrap_kallsyms_on_each();
	if (!ksu_syms.kallsyms_on_each_symbol) {
		pr_warn("KernelSU: ksu: kallsyms_on_each_symbol not found\n");
		return -ENOENT;
	}
	pr_info("KernelSU: ksu: kallsyms_on_each_symbol found at 0x%lx\n",
		ksu_syms.kallsyms_on_each_symbol);

	ksu_syms.aarch64_insn_write =
		ksu_lookup_name_unrestricted("aarch64_insn_write");
	ksu_syms.swapper_pg_dir =
		ksu_lookup_name_unrestricted("swapper_pg_dir");
	ksu_syms.selinux_state =
		ksu_lookup_name_unrestricted("selinux_state");
	ksu_syms.selinux_blob_sizes =
		ksu_lookup_name_unrestricted("selinux_blob_sizes");

	if (!ksu_syms.selinux_state)
		pr_err("KernelSU: selinux_state symbol unavailable\n");
	else
		pr_info("KernelSU: ksu: selinux_state: 0x%lx, selinux_blob_sizes: 0x%lx\n",
			ksu_syms.selinux_state, ksu_syms.selinux_blob_sizes);

	/* Samsung KDP / RKP / DEFEX symbols */
	ksu_syms.kdp_assign_pgd =
		ksu_lookup_name_unrestricted("kdp_assign_pgd");
	ksu_syms.kdp_usecount_dec_and_test =
		ksu_lookup_name_unrestricted("kdp_usecount_dec_and_test");
	ksu_syms.kdp_available =
		(ksu_syms.kdp_assign_pgd && ksu_syms.kdp_usecount_dec_and_test);

	ksu_syms.task_defex_enforce =
		ksu_lookup_name_unrestricted("task_defex_enforce");
	ksu_syms.defex_available = (ksu_syms.task_defex_enforce != 0);

	ksu_syms.is_rkp_ro_buffer =
		ksu_lookup_name_unrestricted("is_rkp_ro_buffer");
	ksu_syms.rkp_ro_alloc =
		ksu_lookup_name_unrestricted("rkp_ro_alloc");
	ksu_syms.rkp_active = (ksu_syms.is_rkp_ro_buffer != 0);

	/* CFI targets */
	ksu_syms.cfi_slowpath =
		ksu_lookup_name_unrestricted("__cfi_slowpath");
	ksu_syms.cfi_slowpath_diag =
		ksu_lookup_name_unrestricted("__cfi_slowpath_diag");
	ksu_syms.cfi_check_fail =
		ksu_lookup_name_unrestricted("__cfi_check_fail");
	ksu_syms.report_cfi_failure =
		ksu_lookup_name_unrestricted("report_cfi_failure");
	ksu_syms.ubsan_cfi_check_fail_abort =
		ksu_lookup_name_unrestricted("__ubsan_handle_cfi_check_fail_abort");

	if (ksu_syms.kdp_available)
		pr_info("KernelSU: Samsung KDP credential reference handling enabled\n");
	else
		pr_info("KernelSU: Samsung KDP credential functions unavailable (standard kernel)\n");

	if (ksu_syms.defex_available)
		pr_info("KernelSU: Samsung DEFEX credential synchronization enabled\n");
	else
		pr_info("KernelSU: Samsung DEFEX credential functions unavailable\n");

	if (ksu_syms.rkp_active)
		pr_info("KernelSU: Samsung RKP active; skipping direct syscall table patching\n");

	ksu_syms.initialized = true;
	return 0;
}
EXPORT_SYMBOL(ksu_init_symbols);

int ksu_pte_init(void)
{
	if (!ksu_syms.swapper_pg_dir)
		ksu_syms.swapper_pg_dir =
			ksu_lookup_name_unrestricted("swapper_pg_dir");
	if (!ksu_syms.swapper_pg_dir) {
		pr_err("KernelSU: ksu: PTE module not initialized\n");
		return -ENOENT;
	}
	pr_info("KernelSU: ksu: PTE module initialized, swapper_pg_dir: 0x%lx\n",
		ksu_syms.swapper_pg_dir);
	return 0;
}
EXPORT_SYMBOL(ksu_pte_init);

static pte_t *ksu_lookup_pte(unsigned long addr)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;

	if (!ksu_syms.swapper_pg_dir)
		return NULL;

	pgd = pgd_offset_pgd((pgd_t *)ksu_syms.swapper_pg_dir, addr);
	if (pgd_none(*pgd) || pgd_bad(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, addr);
	if (p4d_none(*p4d) || p4d_bad(*p4d))
		return NULL;
	pud = pud_offset(p4d, addr);
	if (pud_none(*pud) || pud_bad(*pud))
		return NULL;
	pmd = pmd_offset(pud, addr);
	if (pmd_none(*pmd) || pmd_bad(*pmd) || pmd_sect(*pmd))
		return NULL;
	return pte_offset_kernel(pmd, addr);
}

int ksu_make_rw_pte(unsigned long addr)
{
	pte_t *ptep = ksu_lookup_pte(addr);
	pte_t pte;

	if (!ptep)
		return -EINVAL;
	pte = READ_ONCE(*ptep);
	pte = clear_pte_bit(pte, __pgprot(PTE_RDONLY));
	pte = set_pte_bit(pte, __pgprot(PTE_WRITE));
	set_pte(ptep, pte);
	flush_tlb_kernel_range(addr & PAGE_MASK, (addr & PAGE_MASK) + PAGE_SIZE);
	return 0;
}
EXPORT_SYMBOL(ksu_make_rw_pte);

int ksu_make_exec_pte(unsigned long addr)
{
	pte_t *ptep = ksu_lookup_pte(addr);
	pte_t pte;

	if (!ptep)
		return -EINVAL;
	pte = READ_ONCE(*ptep);
	pte = clear_pte_bit(pte, __pgprot(PTE_PXN));
	pte = set_pte_bit(pte, __pgprot(PTE_RDONLY));
	set_pte(ptep, pte);
	flush_tlb_kernel_range(addr & PAGE_MASK, (addr & PAGE_MASK) + PAGE_SIZE);
	return 0;
}
EXPORT_SYMBOL(ksu_make_exec_pte);

int ksu_write_kernel_protected(void *dst, const void *src, size_t len)
{
	unsigned long addr = (unsigned long)dst;
	int ret;

	ret = ksu_make_rw_pte(addr);
	if (ret)
		return ret;
	memcpy(dst, src, len);
	ksu_make_exec_pte(addr);
	return 0;
}
EXPORT_SYMBOL(ksu_write_kernel_protected);

static int ksu_patch_ret(unsigned long addr, const char *label)
{
	aarch64_insn_write_fn write_insn;
	int ret;

	if (!addr)
		return 0;
	if (!ksu_syms.aarch64_insn_write)
		return -ENOENT;

	write_insn = (aarch64_insn_write_fn)ksu_syms.aarch64_insn_write;
	ret = write_insn((void *)addr, KSU_AARCH64_INSN_RET);
	if (ret == 0)
		pr_info("KernelSU: ksu: patched %s\n", label);
	return ret == 0 ? 1 : 0;
}

int ksu_patch_cfi_functions(void)
{
	int patched = 0;

	if (!ksu_syms.aarch64_insn_write) {
		pr_err("KernelSU: ksu: aarch64_insn_write not resolved, cannot patch CFI\n");
		return -ENOENT;
	}

	pr_info("KernelSU: ksu: patching CFI functions using resolved aarch64_insn_write at 0x%lx\n",
		ksu_syms.aarch64_insn_write);

	patched += ksu_patch_ret(ksu_syms.cfi_slowpath, "__cfi_slowpath");
	patched += ksu_patch_ret(ksu_syms.cfi_slowpath_diag, "__cfi_slowpath_diag");
	patched += ksu_patch_ret(ksu_syms.cfi_check_fail, "__cfi_check_fail");
	patched += ksu_patch_ret(ksu_syms.report_cfi_failure, "report_cfi_failure");
	patched += ksu_patch_ret(ksu_syms.ubsan_cfi_check_fail_abort,
				 "__ubsan_handle_cfi_check_fail_abort");

	if (!patched)
		pr_warn("KernelSU: ksu: no CFI functions found to patch\n");
	return patched;
}
EXPORT_SYMBOL(ksu_patch_cfi_functions);

int ksu_early_cfi_bypass(void)
{
	int patched;

	pr_info("KernelSU: ksu: performing early CFI bypass\n");
	patched = ksu_patch_cfi_functions();
	if (patched > 0)
		pr_info("KernelSU: ksu: early CFI bypass complete, patched %d functions\n",
			patched);
	return patched;
}
EXPORT_SYMBOL(ksu_early_cfi_bypass);

int ksu_samsung_compat_init(void)
{
	int ret;

	ret = ksu_init_symbols();
	if (ret)
		return ret;

	ksu_pte_init();
	ksu_early_cfi_bypass();
	return ksu_soft_reboot_guard_init();
}

void ksu_samsung_compat_exit(void)
{
	ksu_soft_reboot_guard_exit();
}
