/* SPDX-License-Identifier: GPL-2.0 */
/* Internal interfaces shared by the hw_access driver source files.
 *
 * Copyright (C) 2021 Marvell International Ltd.
 */

#ifndef __HW_ACCESS_H__
#define __HW_ACCESS_H__

#include <linux/types.h>

struct rvu;
struct pci_dev;

struct hw_csr_mapping {
	void __iomem *reg_base;
	bool mapped;
};

struct hw_priv_data {
	struct hw_csr_mapping *map;
	u32 total_mappings;
	struct rvu *rvu;
	struct pci_dev *pdev;
};

/*
 * CSR lookup table sizing. Populated by hw_rw_access.c at module init from
 * select_csr_tbl(); referenced by hw_access_debugfs.c when sizing its own
 * per-instance mapping array. Safe to read once the module has loaded.
 */
extern unsigned int csr_tbl_len;
extern unsigned int csr_tbl_max_alpha;
extern unsigned int csr_tbl_max_beta;

/* CSR mapping helpers implemented in hw_rw_access.c. */
int setup_csr_mapping(struct hw_priv_data *priv_data, u64 addr,
		      void __iomem **reg_base, u64 *offset);
void release_csr_mapping(struct hw_priv_data *priv_data);

/* Non-secure debugfs interface implemented in hw_access_debugfs.c. */
int hw_access_debugfs_init(void);
void hw_access_debugfs_exit(void);

#endif /* __HW_ACCESS_H__ */
