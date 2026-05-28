// SPDX-License-Identifier: GPL-2.0
/* Non-secure debugfs interface for the hw_access driver.
 *
 * Copyright (C) 2021 Marvell International Ltd.
 *
 * Exposes /sys/kernel/debug/hw_access/{address,value}. The two files form a
 * small state machine driven by writes:
 *
 *   Read flow:
 *     echo  0x<phys_addr> > address
 *     cat   value                      -> CSR at <phys_addr> is read & printed
 *
 *   Write flow:
 *     echo  0x<value>     > value      -> stashed in hw_dbgfs_pending_value
 *     echo  0x<phys_addr> > address    -> commits writeq(<value>, <phys_addr>)
 *
 * Writing "address" with no pending value just stores the address for a later
 * read. Writing "value" alone is not visible to hardware until the next write
 * to "address". All accesses go through setup_csr_mapping(), so the same
 * address-validation and lazy ioremap logic the ioctls use applies here.
 */

#include <linux/debugfs.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "hw_access.h"

static DEFINE_MUTEX(hw_dbgfs_lock);
static struct hw_priv_data *hw_dbgfs_priv;
static struct dentry *hw_dbgfs_dir;
static u64 hw_dbgfs_addr;
static u64 hw_dbgfs_pending_value;
static bool hw_dbgfs_value_pending;

/*
 * Allocate the shared hw_priv_data used by the debugfs interface. Mirrors
 * the per-fd allocation in hw_access_open() but skips the PCI / RVU lookup
 * since debugfs CSR read/write only need the lazy ioremap table.
 */
static int hw_dbgfs_alloc(void)
{
	size_t map_entries;

	hw_dbgfs_priv = kzalloc(sizeof(*hw_dbgfs_priv), GFP_KERNEL);
	if (!hw_dbgfs_priv)
		return -ENOMEM;

	if (check_mul_overflow((size_t)csr_tbl_len,
			       (size_t)csr_tbl_max_alpha * csr_tbl_max_beta,
			       &map_entries)) {
		kfree(hw_dbgfs_priv);
		hw_dbgfs_priv = NULL;
		return -EOVERFLOW;
	}

	hw_dbgfs_priv->map = kvmalloc_array(map_entries,
					    sizeof(struct hw_csr_mapping),
					    GFP_KERNEL | __GFP_ZERO);
	if (!hw_dbgfs_priv->map) {
		kfree(hw_dbgfs_priv);
		hw_dbgfs_priv = NULL;
		return -ENOMEM;
	}
	return 0;
}

static void hw_dbgfs_free(void)
{
	if (!hw_dbgfs_priv)
		return;
	release_csr_mapping(hw_dbgfs_priv);
	kvfree(hw_dbgfs_priv->map);
	kfree(hw_dbgfs_priv);
	hw_dbgfs_priv = NULL;
}

static ssize_t hw_dbgfs_address_read(struct file *fp, char __user *ubuf,
				     size_t count, loff_t *pos)
{
	char buf[24];
	int len;
	u64 cur;

	mutex_lock(&hw_dbgfs_lock);
	cur = hw_dbgfs_addr;
	mutex_unlock(&hw_dbgfs_lock);

	len = scnprintf(buf, sizeof(buf), "0x%016llx\n", cur);
	return simple_read_from_buffer(ubuf, count, pos, buf, len);
}

static ssize_t hw_dbgfs_address_write(struct file *fp, const char __user *ubuf,
				      size_t count, loff_t *pos)
{
	void __iomem *reg_base;
	u64 addr, regoff;
	int rc;

	rc = kstrtou64_from_user(ubuf, count, 0, &addr);
	if (rc)
		return rc;

	mutex_lock(&hw_dbgfs_lock);

	if (!hw_dbgfs_priv) {
		mutex_unlock(&hw_dbgfs_lock);
		return -ENODEV;
	}

	if (hw_dbgfs_value_pending) {
		/* Commit the pre-loaded value to the just-supplied address */
		rc = setup_csr_mapping(hw_dbgfs_priv, addr, &reg_base, &regoff);
		if (rc) {
			mutex_unlock(&hw_dbgfs_lock);
			return rc;
		}
		writeq(hw_dbgfs_pending_value, reg_base + regoff);
		hw_dbgfs_value_pending = false;
		hw_dbgfs_pending_value = 0;
	}

	hw_dbgfs_addr = addr;
	mutex_unlock(&hw_dbgfs_lock);
	return count;
}

static ssize_t hw_dbgfs_value_read(struct file *fp, char __user *ubuf,
				   size_t count, loff_t *pos)
{
	void __iomem *reg_base;
	char buf[32];
	u64 regoff, val, addr;
	int rc, len;

	mutex_lock(&hw_dbgfs_lock);

	if (!hw_dbgfs_priv) {
		mutex_unlock(&hw_dbgfs_lock);
		return -ENODEV;
	}

	addr = hw_dbgfs_addr;
	if (!addr) {
		mutex_unlock(&hw_dbgfs_lock);
		pr_err_ratelimited("hw_access: address not set; echo a physical CSR address into 'address' first\n");
		return -EINVAL;
	}

	rc = setup_csr_mapping(hw_dbgfs_priv, addr, &reg_base, &regoff);
	if (rc) {
		mutex_unlock(&hw_dbgfs_lock);
		return rc;
	}
	val = readq(reg_base + regoff);
	mutex_unlock(&hw_dbgfs_lock);

	len = scnprintf(buf, sizeof(buf), "0x%016llx\n", val);
	return simple_read_from_buffer(ubuf, count, pos, buf, len);
}

static ssize_t hw_dbgfs_value_write(struct file *fp, const char __user *ubuf,
				    size_t count, loff_t *pos)
{
	u64 val;
	int rc;

	rc = kstrtou64_from_user(ubuf, count, 0, &val);
	if (rc)
		return rc;

	mutex_lock(&hw_dbgfs_lock);
	hw_dbgfs_pending_value = val;
	hw_dbgfs_value_pending = true;
	mutex_unlock(&hw_dbgfs_lock);
	return count;
}

static const struct file_operations hw_dbgfs_address_fops = {
	.read	= hw_dbgfs_address_read,
	.write	= hw_dbgfs_address_write,
};

static const struct file_operations hw_dbgfs_value_fops = {
	.read	= hw_dbgfs_value_read,
	.write	= hw_dbgfs_value_write,
};

/*
 * Allocate the shared CSR map and expose the address/value files under
 * /sys/kernel/debug/hw_access/. The files are only registered once the
 * backing map is in place so callers never observe a half-initialised
 * state. Failure is non-fatal: the rest of the module keeps working, the
 * debugfs interface just won't be present.
 */
int hw_access_debugfs_init(void)
{
	int rc;

	rc = hw_dbgfs_alloc();
	if (rc) {
		pr_warn("hw_access: failed to allocate debugfs CSR map; /sys/kernel/debug/hw_access not created\n");
		return rc;
	}

	hw_dbgfs_dir = debugfs_create_dir("hw_access", NULL);
	debugfs_create_file("address", 0644, hw_dbgfs_dir, NULL,
			    &hw_dbgfs_address_fops);
	debugfs_create_file("value", 0644, hw_dbgfs_dir, NULL,
			    &hw_dbgfs_value_fops);
	return 0;
}

/*
 * Tear down the debugfs tree and free the backing map.
 * debugfs_remove_recursive() synchronously waits for in-flight callers to
 * return, so it is safe to free hw_dbgfs_priv afterwards. Safe to call even
 * if hw_access_debugfs_init() failed.
 */
void hw_access_debugfs_exit(void)
{
	debugfs_remove_recursive(hw_dbgfs_dir);
	hw_dbgfs_dir = NULL;
	hw_dbgfs_free();
}
