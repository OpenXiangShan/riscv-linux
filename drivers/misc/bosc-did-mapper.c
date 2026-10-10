// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * BOSC IOMMU DID/PID address-range mapper debugfs helper.
 *
 * Programs the shared mapper MMIO window used by kmh-bosc-soc so PCIe DMA
 * identity can be overridden for bring-up and validation.
 */

#include <linux/debugfs.h>
#include <linux/io.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/slab.h>

#define BOSC_DID_MAPPER_NR_SLOTS		8

#define BOSC_DID_MAPPER_MUX			0x000
#define BOSC_DID_MAPPER_DID_BASE		0x080
#define BOSC_DID_MAPPER_PID_BASE		0x0a0
#define BOSC_DID_MAPPER_START_BASE		0x0c0
#define BOSC_DID_MAPPER_END_BASE		0x100

#define BOSC_DID_MAPPER_MUX_DID_PID_EN		BIT(1)
#define BOSC_DID_MAPPER_PID_MASK		GENMASK(19, 0)
#define BOSC_DID_MAPPER_PID_VALID		BIT(20)
#define BOSC_DID_MAPPER_PID_TRANSLATED		BIT(21)

struct bosc_did_mapper;

struct slot_attr {
	struct bosc_did_mapper *m;
	unsigned int slot;
};

struct bosc_did_mapper {
	void __iomem *base;
	struct dentry *debugfs;
	struct dentry *slot_dir[BOSC_DID_MAPPER_NR_SLOTS];
	struct slot_attr *slots[BOSC_DID_MAPPER_NR_SLOTS];
};

static u32 mapper_readl(struct bosc_did_mapper *m, u32 off)
{
	return readl(m->base + off);
}

static void mapper_writel(struct bosc_did_mapper *m, u32 off, u32 val)
{
	writel(val, m->base + off);
}

static u64 mapper_readq_split(struct bosc_did_mapper *m, u32 off)
{
	u64 lo = mapper_readl(m, off);
	u64 hi = mapper_readl(m, off + 4);

	return lo | (hi << 32);
}

static void mapper_writeq_split(struct bosc_did_mapper *m, u32 off, u64 val)
{
	mapper_writel(m, off, lower_32_bits(val));
	mapper_writel(m, off + 4, upper_32_bits(val));
}

static int enable_get(void *data, u64 *val)
{
	struct bosc_did_mapper *m = data;

	*val = !!(mapper_readl(m, BOSC_DID_MAPPER_MUX) &
		  BOSC_DID_MAPPER_MUX_DID_PID_EN);
	return 0;
}

static int enable_set(void *data, u64 val)
{
	struct bosc_did_mapper *m = data;
	u32 mux = mapper_readl(m, BOSC_DID_MAPPER_MUX);

	if (val)
		mux |= BOSC_DID_MAPPER_MUX_DID_PID_EN;
	else
		mux &= ~BOSC_DID_MAPPER_MUX_DID_PID_EN;
	mapper_writel(m, BOSC_DID_MAPPER_MUX, mux);
	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(enable_fops, enable_get, enable_set, "%llu\n");

static int slot_start_get(void *data, u64 *val)
{
	struct slot_attr *sa = data;

	*val = mapper_readq_split(sa->m, BOSC_DID_MAPPER_START_BASE +
					 sa->slot * 8);
	return 0;
}

static int slot_start_set(void *data, u64 val)
{
	struct slot_attr *sa = data;

	mapper_writeq_split(sa->m, BOSC_DID_MAPPER_START_BASE + sa->slot * 8,
			    val);
	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(slot_start_fops, slot_start_get, slot_start_set,
			 "0x%llx\n");

static int slot_end_get(void *data, u64 *val)
{
	struct slot_attr *sa = data;

	*val = mapper_readq_split(sa->m, BOSC_DID_MAPPER_END_BASE +
					 sa->slot * 8);
	return 0;
}

static int slot_end_set(void *data, u64 val)
{
	struct slot_attr *sa = data;

	mapper_writeq_split(sa->m, BOSC_DID_MAPPER_END_BASE + sa->slot * 8, val);
	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(slot_end_fops, slot_end_get, slot_end_set, "0x%llx\n");

static int slot_did_get(void *data, u64 *val)
{
	struct slot_attr *sa = data;

	*val = mapper_readl(sa->m, BOSC_DID_MAPPER_DID_BASE + sa->slot * 4) &
	       0xffffff;
	return 0;
}

static int slot_did_set(void *data, u64 val)
{
	struct slot_attr *sa = data;

	mapper_writel(sa->m, BOSC_DID_MAPPER_DID_BASE + sa->slot * 4,
		      val & 0xffffff);
	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(slot_did_fops, slot_did_get, slot_did_set, "0x%llx\n");

static int slot_pid_get(void *data, u64 *val)
{
	struct slot_attr *sa = data;
	u32 reg = mapper_readl(sa->m, BOSC_DID_MAPPER_PID_BASE + sa->slot * 4);

	*val = reg & BOSC_DID_MAPPER_PID_MASK;
	return 0;
}

static int slot_pid_set(void *data, u64 val)
{
	struct slot_attr *sa = data;
	u32 reg = mapper_readl(sa->m, BOSC_DID_MAPPER_PID_BASE + sa->slot * 4);

	reg = (reg & ~BOSC_DID_MAPPER_PID_MASK) |
	      (val & BOSC_DID_MAPPER_PID_MASK);
	mapper_writel(sa->m, BOSC_DID_MAPPER_PID_BASE + sa->slot * 4, reg);
	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(slot_pid_fops, slot_pid_get, slot_pid_set, "0x%llx\n");

static int slot_pv_get(void *data, u64 *val)
{
	struct slot_attr *sa = data;
	u32 reg = mapper_readl(sa->m, BOSC_DID_MAPPER_PID_BASE + sa->slot * 4);

	*val = !!(reg & BOSC_DID_MAPPER_PID_VALID);
	return 0;
}

static int slot_pv_set(void *data, u64 val)
{
	struct slot_attr *sa = data;
	u32 reg = mapper_readl(sa->m, BOSC_DID_MAPPER_PID_BASE + sa->slot * 4);

	if (val)
		reg |= BOSC_DID_MAPPER_PID_VALID;
	else
		reg &= ~BOSC_DID_MAPPER_PID_VALID;
	mapper_writel(sa->m, BOSC_DID_MAPPER_PID_BASE + sa->slot * 4, reg);
	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(slot_pv_fops, slot_pv_get, slot_pv_set, "%llu\n");

static int slot_translated_get(void *data, u64 *val)
{
	struct slot_attr *sa = data;
	u32 reg = mapper_readl(sa->m, BOSC_DID_MAPPER_PID_BASE + sa->slot * 4);

	*val = !!(reg & BOSC_DID_MAPPER_PID_TRANSLATED);
	return 0;
}

static int slot_translated_set(void *data, u64 val)
{
	struct slot_attr *sa = data;
	u32 reg = mapper_readl(sa->m, BOSC_DID_MAPPER_PID_BASE + sa->slot * 4);

	if (val)
		reg |= BOSC_DID_MAPPER_PID_TRANSLATED;
	else
		reg &= ~BOSC_DID_MAPPER_PID_TRANSLATED;
	mapper_writel(sa->m, BOSC_DID_MAPPER_PID_BASE + sa->slot * 4, reg);
	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(slot_translated_fops, slot_translated_get,
			 slot_translated_set, "%llu\n");

static int reset_slots_set(void *data, u64 val)
{
	struct bosc_did_mapper *m = data;
	unsigned int slot;

	if (!val)
		return 0;

	for (slot = 0; slot < BOSC_DID_MAPPER_NR_SLOTS; slot++) {
		mapper_writel(m, BOSC_DID_MAPPER_DID_BASE + slot * 4, 0);
		mapper_writel(m, BOSC_DID_MAPPER_PID_BASE + slot * 4, 0);
		mapper_writeq_split(m, BOSC_DID_MAPPER_START_BASE + slot * 8,
				    U64_MAX);
		mapper_writeq_split(m, BOSC_DID_MAPPER_END_BASE + slot * 8,
				    U64_MAX);
	}
	return 0;
}
DEFINE_DEBUGFS_ATTRIBUTE(reset_slots_fops, NULL, reset_slots_set, "%llu\n");

static void bosc_did_mapper_debugfs_init(struct bosc_did_mapper *m,
					 resource_size_t base)
{
	unsigned int slot;
	char name[64];

	snprintf(name, sizeof(name), "bosc-did-mapper@%llx",
		 (unsigned long long)base);
	m->debugfs = debugfs_create_dir(name, NULL);
	debugfs_create_file_unsafe("enable", 0600, m->debugfs, m, &enable_fops);
	debugfs_create_file_unsafe("reset_slots", 0200, m->debugfs, m,
				   &reset_slots_fops);

	for (slot = 0; slot < BOSC_DID_MAPPER_NR_SLOTS; slot++) {
		char name[16];
		struct slot_attr *sa;

		snprintf(name, sizeof(name), "slot%u", slot);
		m->slot_dir[slot] = debugfs_create_dir(name, m->debugfs);
		sa = kzalloc(sizeof(*sa), GFP_KERNEL);
		if (!sa)
			continue;
		sa->m = m;
		sa->slot = slot;
		m->slots[slot] = sa;
		debugfs_create_file_unsafe("start", 0600, m->slot_dir[slot], sa,
					   &slot_start_fops);
		debugfs_create_file_unsafe("end", 0600, m->slot_dir[slot], sa,
					   &slot_end_fops);
		debugfs_create_file_unsafe("did", 0600, m->slot_dir[slot], sa,
					   &slot_did_fops);
		debugfs_create_file_unsafe("pid", 0600, m->slot_dir[slot], sa,
					   &slot_pid_fops);
		debugfs_create_file_unsafe("pv", 0600, m->slot_dir[slot], sa,
					   &slot_pv_fops);
		debugfs_create_file_unsafe("translated", 0600, m->slot_dir[slot],
					   sa, &slot_translated_fops);
	}
}

static int bosc_did_mapper_probe(struct platform_device *pdev)
{
	struct bosc_did_mapper *m;
	struct resource *res;

	m = devm_kzalloc(&pdev->dev, sizeof(*m), GFP_KERNEL);
	if (!m)
		return -ENOMEM;

	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	m->base = devm_ioremap_resource(&pdev->dev, res);
	if (IS_ERR(m->base))
		return PTR_ERR(m->base);

	platform_set_drvdata(pdev, m);
	bosc_did_mapper_debugfs_init(m, res->start);
	dev_info(&pdev->dev, "BOSC DID mapper at %pR\n", res);
	return 0;
}

static void bosc_did_mapper_remove(struct platform_device *pdev)
{
	struct bosc_did_mapper *m = platform_get_drvdata(pdev);
	unsigned int slot;

	debugfs_remove_recursive(m->debugfs);
	for (slot = 0; slot < BOSC_DID_MAPPER_NR_SLOTS; slot++)
		kfree(m->slots[slot]);
}

static const struct of_device_id bosc_did_mapper_of_match[] = {
	{ .compatible = "bosc,did-mapper" },
	{ }
};
MODULE_DEVICE_TABLE(of, bosc_did_mapper_of_match);

static struct platform_driver bosc_did_mapper_driver = {
	.probe = bosc_did_mapper_probe,
	.remove = bosc_did_mapper_remove,
	.driver = {
		.name = "bosc-did-mapper",
		.of_match_table = bosc_did_mapper_of_match,
	},
};
module_platform_driver(bosc_did_mapper_driver);

MODULE_DESCRIPTION("BOSC DID/PID address mapper debug helper");
MODULE_LICENSE("GPL");
