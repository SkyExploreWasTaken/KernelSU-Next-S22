// SPDX-License-Identifier: GPL-2.0
/*
 * Self-contained helpers and dynamic kallsyms forwarders so kernelsu.ko
 * imports ZERO symbols outside the Samsung S901BXXSNGZD7 GKI export surface.
 */

#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/types.h>

#include "security.h"
#include "ss/avtab.h"
#include "ss/conditional.h"
#include "ss/context.h"
#include "ss/ebitmap.h"
#include "ss/hashtab.h"
#include "ss/mls.h"
#include "ss/policydb.h"
#include "ss/sidtab.h"
#include "ss/symtab.h"

#include "ksu_kallsyms.h"

/* ---- Pure C helpers (zero unexported imports) ---- */

char *strcpy(char *dest, const char *src)
{
	char *tmp = dest;
	while ((*dest++ = *src++) != '\0')
		;
	return tmp;
}

char *strrchr(const char *s, int c)
{
	const char *last = NULL;
	do {
		if (*s == (char)c)
			last = s;
	} while (*s++);
	return (char *)last;
}

char *strchrnul(const char *s, int c)
{
	while (*s && *s != (char)c)
		s++;
	return (char *)s;
}

char *kmemdup_nul(const char *s, size_t len, gfp_t gfp)
{
	char *buf;
	if (!s)
		return NULL;
	buf = kmalloc(len + 1, gfp);
	if (buf) {
		memcpy(buf, s, len);
		buf[len] = '\0';
	}
	return buf;
}

void vfree(const void *addr)
{
	kvfree(addr);
}

unsigned long find_next_bit(const unsigned long *addr, unsigned long size,
			    unsigned long offset)
{
	if (unlikely(offset >= size))
		return size;

	while (offset < size) {
		unsigned long word = addr[offset / BITS_PER_LONG];
		unsigned long bit = offset % BITS_PER_LONG;
		word >>= bit;
		if (word) {
			unsigned long found = offset + __builtin_ctzl(word);
			return found < size ? found : size;
		}
		offset = (offset | (BITS_PER_LONG - 1)) + 1;
	}
	return size;
}

int kstrtoull(const char *s, unsigned int base, unsigned long long *res)
{
	unsigned long long acc = 0;
	int any = 0;

	if (!s || !res)
		return -EINVAL;
	if (*s == '+')
		s++;
	if ((base == 0 || base == 16) && s[0] == '0' &&
	    (s[1] == 'x' || s[1] == 'X')) {
		s += 2;
		base = 16;
	}
	if (base == 0)
		base = (s[0] == '0') ? 8 : 10;
	if (base < 2 || base > 16)
		return -EINVAL;

	for (; *s; s++) {
		unsigned int val;
		char c = *s;
		if (c == '\n' && s[1] == '\0')
			break;
		if (c >= '0' && c <= '9')
			val = c - '0';
		else if (c >= 'a' && c <= 'f')
			val = c - 'a' + 10;
		else if (c >= 'A' && c <= 'F')
			val = c - 'A' + 10;
		else
			return -EINVAL;
		if (val >= base)
			return -EINVAL;
		if (acc > (ULLONG_MAX - val) / base)
			return -ERANGE;
		acc = acc * base + val;
		any = 1;
	}
	if (!any)
		return -EINVAL;
	*res = acc;
	return 0;
}

/* ---- Dynamic kallsyms forwarders (__nocfi) ---- */

#define KSU_DYN_RESOLVE(sym)						\
	typedef typeof(sym) *_ksu_fn_t;					\
	static _ksu_fn_t fn;						\
	if (unlikely(!fn))						\
		fn = (_ksu_fn_t)ksu_lookup_name_unrestricted(#sym)

int KSU_NO_CFI task_work_add(struct task_struct *task,
			     struct callback_head *work,
			     enum task_work_notify_mode notify)
{
	if (ksu_syms.task_work_add)
		return ksu_syms.task_work_add(task, work, (int)notify);
	{
		KSU_DYN_RESOLVE(task_work_add);
		return fn ? fn(task, work, notify) : -ENOENT;
	}
}

struct cred *KSU_NO_CFI prepare_creds(void)
{
	if (ksu_syms.prepare_creds)
		return ksu_syms.prepare_creds();
	{
		KSU_DYN_RESOLVE(prepare_creds);
		return fn ? fn() : NULL;
	}
}

int KSU_NO_CFI commit_creds(struct cred *new)
{
	if (ksu_syms.commit_creds)
		return ksu_syms.commit_creds(new);
	{
		KSU_DYN_RESOLVE(commit_creds);
		return fn ? fn(new) : -ENOENT;
	}
}

void KSU_NO_CFI abort_creds(struct cred *new)
{
	KSU_DYN_RESOLVE(abort_creds);
	if (fn)
		fn(new);
}

bool KSU_NO_CFI current_is_single_threaded(void)
{
	KSU_DYN_RESOLVE(current_is_single_threaded);
	return fn ? fn() : true;
}

int KSU_NO_CFI security_bounded_transition(struct selinux_state *state,
					   u32 old_sid, u32 new_sid)
{
	KSU_DYN_RESOLVE(security_bounded_transition);
	return fn ? fn(state, old_sid, new_sid) : 0;
}

struct avtab_node *KSU_NO_CFI avtab_search_node(struct avtab *h,
						struct avtab_key *key)
{
	if (ksu_syms.avtab_search_node)
		return ksu_syms.avtab_search_node(h, key);
	{
		KSU_DYN_RESOLVE(avtab_search_node);
		return fn ? fn(h, key) : NULL;
	}
}

struct avtab_node *KSU_NO_CFI avtab_search_node_next(struct avtab_node *node,
						     int specified)
{
	if (ksu_syms.avtab_search_node_next)
		return ksu_syms.avtab_search_node_next(node, specified);
	{
		KSU_DYN_RESOLVE(avtab_search_node_next);
		return fn ? fn(node, specified) : NULL;
	}
}

void KSU_NO_CFI cond_compute_av(struct avtab *ctab, struct avtab_key *key,
				struct av_decision *avd,
				struct extended_perms *xperms)
{
	KSU_DYN_RESOLVE(cond_compute_av);
	if (fn)
		fn(ctab, key, avd, xperms);
}

int KSU_NO_CFI ebitmap_cmp(struct ebitmap *e1, struct ebitmap *e2)
{
	KSU_DYN_RESOLVE(ebitmap_cmp);
	return fn ? fn(e1, e2) : 0;
}

int KSU_NO_CFI ebitmap_contains(struct ebitmap *e1,
				struct ebitmap *e2, u32 last_e2bit)
{
	KSU_DYN_RESOLVE(ebitmap_contains);
	return fn ? fn(e1, e2, last_e2bit) : 0;
}

void KSU_NO_CFI ebitmap_destroy(struct ebitmap *e)
{
	KSU_DYN_RESOLVE(ebitmap_destroy);
	if (fn)
		fn(e);
}

int KSU_NO_CFI ebitmap_get_bit(struct ebitmap *e, unsigned long bit)
{
	if (ksu_syms.ebitmap_get_bit)
		return ksu_syms.ebitmap_get_bit(e, bit);
	{
		KSU_DYN_RESOLVE(ebitmap_get_bit);
		return fn ? fn(e, bit) : 0;
	}
}

int KSU_NO_CFI mls_compute_context_len(struct policydb *p,
				       struct context *context)
{
	KSU_DYN_RESOLVE(mls_compute_context_len);
	return fn ? fn(p, context) : 0;
}

int KSU_NO_CFI mls_context_to_sid(struct policydb *p, char oldc, char *scontext,
				  struct context *context, struct sidtab *s,
				  u32 def_sid)
{
	KSU_DYN_RESOLVE(mls_context_to_sid);
	return fn ? fn(p, oldc, scontext, context, s, def_sid) : -ENOENT;
}

void KSU_NO_CFI mls_sid_to_context(struct policydb *p, struct context *context,
				   char **scontext)
{
	KSU_DYN_RESOLVE(mls_sid_to_context);
	if (fn)
		fn(p, context, scontext);
}

int KSU_NO_CFI policydb_context_isvalid(struct policydb *p, struct context *c)
{
	KSU_DYN_RESOLVE(policydb_context_isvalid);
	return fn ? fn(p, c) : 0;
}

int KSU_NO_CFI sidtab_context_to_sid(struct sidtab *s, struct context *context,
				     u32 *sid)
{
	KSU_DYN_RESOLVE(sidtab_context_to_sid);
	return fn ? fn(s, context, sid) : -ENOENT;
}

struct sidtab_entry *KSU_NO_CFI sidtab_search_entry(struct sidtab *s, u32 sid)
{
	KSU_DYN_RESOLVE(sidtab_search_entry);
	return fn ? fn(s, sid) : NULL;
}

int KSU_NO_CFI sidtab_sid2str_get(struct sidtab *s, struct sidtab_entry *entry,
				  char **out, u32 *out_len)
{
	KSU_DYN_RESOLVE(sidtab_sid2str_get);
	return fn ? fn(s, entry, out, out_len) : -ENOENT;
}

void KSU_NO_CFI sidtab_sid2str_put(struct sidtab *s,
				   struct sidtab_entry *entry,
				   const char *str, u32 str_len)
{
	KSU_DYN_RESOLVE(sidtab_sid2str_put);
	if (fn)
		fn(s, entry, str, str_len);
}

void *KSU_NO_CFI symtab_search(struct symtab *s, const char *name)
{
	if (ksu_syms.symtab_search)
		return ksu_syms.symtab_search(s, name);
	{
		KSU_DYN_RESOLVE(symtab_search);
		return fn ? fn(s, name) : NULL;
	}
}
