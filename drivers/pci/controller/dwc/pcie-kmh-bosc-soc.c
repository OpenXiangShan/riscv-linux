// SPDX-License-Identifier: GPL-2.0
/* PCIe host controller driver for the BOSC Kunminghu SoC. */

#include <linux/bits.h>
#include <linux/init.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/platform_device.h>
#include <linux/slab.h>

#include "pcie-designware.h"

#define KMH_BOSC_PCIE_DIE_ID_MASK	GENMASK_ULL(46, 44)

static u64 kmh_bosc_pcie_outbound_addr_fixup(struct dw_pcie *pci,
					     u64 parent_bus_addr)
{
	/*
	 * The fabric consumes the die ID when routing CPU requests to an RC.
	 * Its outbound iATU therefore compares the RC-local address. Preserve
	 * CPU resource mappings, PCI target addresses and inbound DMA windows.
	 */
	return parent_bus_addr & ~KMH_BOSC_PCIE_DIE_ID_MASK;
}

static const struct dw_pcie_ops kmh_bosc_pcie_ops = {
	.outbound_addr_fixup = kmh_bosc_pcie_outbound_addr_fixup,
};

static const struct dw_pcie_host_ops kmh_bosc_pcie_host_ops = {
};

static int kmh_bosc_pcie_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct dw_pcie *pci;
	struct dw_pcie_rp *pp;
	int ret;

	pci = devm_kzalloc(dev, sizeof(*pci), GFP_KERNEL);
	if (!pci)
		return -ENOMEM;

	pci->dev = dev;
	pci->ops = &kmh_bosc_pcie_ops;
	pci->mode = DW_PCIE_RC_TYPE;
	pp = &pci->pp;
	pp->ops = &kmh_bosc_pcie_host_ops;
	pp->num_vectors = MAX_MSI_IRQS;

	pp->irq = platform_get_irq_byname(pdev, "hp");
	if (pp->irq < 0)
		return pp->irq;

	platform_set_drvdata(pdev, pci);
	dev_info(dev, "outbound iATU parent addresses strip die-id bits [46:44]\n");

	ret = dw_pcie_host_init(pp);
	if (ret)
		return dev_err_probe(dev, ret, "Failed to initialize host\n");

	return 0;
}

static void kmh_bosc_pcie_remove(struct platform_device *pdev)
{
	struct dw_pcie *pci = platform_get_drvdata(pdev);

	dw_pcie_host_deinit(&pci->pp);
}

static const struct of_device_id kmh_bosc_pcie_of_match[] = {
	{ .compatible = "bosc,kmh-bosc-soc-pcie" },
	{ }
};

static struct platform_driver kmh_bosc_pcie_driver = {
	.probe = kmh_bosc_pcie_probe,
	.remove = kmh_bosc_pcie_remove,
	.driver = {
		.name = "kmh-bosc-soc-pcie",
		.of_match_table = kmh_bosc_pcie_of_match,
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(kmh_bosc_pcie_driver);
