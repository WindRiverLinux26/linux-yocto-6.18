/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2026 Arm Ltd.
 */

#ifndef __ASM_CPU_ERRATA_H
#define __ASM_CPU_ERRATA_H

#include <asm/cputype.h>

extern u64 target_impl_cpu_num;
extern struct target_impl_cpu *target_impl_cpus;

struct arm64_erratum {
	u64			erratum_num;
	struct midr_range	range;
};

static inline bool ___is_midr_in_range(u32 midr, struct midr_range const *range)
{
	return midr_is_cpu_model_range(midr, range->model,
				       range->rv_min, range->rv_max);
}

static inline bool __is_midr_in_range(struct midr_range const *range,
				      u64 midr_el1)
{
	int i;

	if (!target_impl_cpu_num)
		return ___is_midr_in_range(midr_el1, range);

	for (i = 0; i < target_impl_cpu_num; i++) {
		if (___is_midr_in_range(target_impl_cpus[i].midr, range))
			return true;
	}
	return false;
}

static inline bool is_midr_in_range(struct midr_range const *range)
{
	return __is_midr_in_range(range, read_cpuid_id());
}

static inline const struct arm64_erratum *
is_midr_in_erratum_list(const struct arm64_erratum *erratum_list)
{
	const struct arm64_erratum *erratum = erratum_list;

	while (erratum->range.model) {
		if (is_midr_in_range(&erratum->range))
			return erratum;
		erratum++;
	}
	return NULL;
}

static inline const struct arm64_erratum *
is_erratum_in_erratum_list(const struct arm64_erratum *erratum_list,
			   u64 midr_el1, u64 erratum_num)
{
	const struct arm64_erratum *erratum = erratum_list;

	while (erratum->range.model) {
		if (__is_midr_in_range(&erratum->range, midr_el1) &&
		    erratum_num == erratum->erratum_num)
			return erratum;
		erratum++;
	}
	return NULL;
}

extern const struct arm64_erratum erratum_bad_tc_tlb_cpus[];

void cpu_disable_bad_tc_tlb(void);

#endif
