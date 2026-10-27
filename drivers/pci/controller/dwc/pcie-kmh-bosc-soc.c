// SPDX-License-Identifier: GPL-2.0
/* PCIe host controller driver for the BOSC Kunminghu SoC. */

#include <linux/bits.h>
#include <linux/init.h>
#include <linux/irqchip/chained_irq.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/platform_device.h>
#include <linux/slab.h>

#include "pcie-designware.h"

#define KMH_BOSC_PCIE_DIE_ID_MASK	GENMASK_ULL(46, 44)
#define KMH_BOSC_EP_INT_STA_REG0	0x80000
#define KMH_BOSC_MSI_CTRL_INTSTA	GENMASK(15, 8)

struct kmh_bosc_pcie {
	struct dw_pcie pci;
	void __iomem *app_base;
};

static void kmh_bosc_pcie_msi_irq_handler(struct irq_desc *desc)
{
	struct dw_pcie_rp *pp = irq_desc_get_handler_data(desc);
	struct dw_pcie *pci = to_dw_pcie_from_pp(pp);
	struct kmh_bosc_pcie *pcie = container_of(pci, struct kmh_bosc_pcie, pci);
	struct irq_chip *chip = irq_desc_get_chip(desc);
	void __iomem *status = pcie->app_base + KMH_BOSC_EP_INT_STA_REG0;
	u32 pending;

	chained_irq_enter(chip, desc);
	pending = readl(status) & KMH_BOSC_MSI_CTRL_INTSTA;

	/* Each dispatched vector first acknowledges its standard DWC STATUS. */
	dw_handle_msi_irq(pp);

	/* Clear the SoC latch even when all DWC vector STATUS bits were zero. */
	if (pending) {
		/* Flush the vector acknowledgements before clearing the APP latch. */
		dw_pcie_readl_dbi(pci, PCIE_MSI_INTR0_STATUS);
		writel(pending, status);
	}
	/* Complete the APP write before the parent's level-sensitive EOI. */
	readl(status);
	chained_irq_exit(chip, desc);
}

static int kmh_bosc_pcie_msi_init(struct dw_pcie_rp *pp)
{
	struct dw_pcie *pci = to_dw_pcie_from_pp(pp);
	struct device_node *np = pci->dev->of_node;
	unsigned int ctrl;
	int ret;

	/* External MSI domains, including direct IMSIC delivery, own their IRQs. */
	if (of_property_present(np, "msi-parent") || of_property_present(np, "msi-map"))
		return 0;

	ret = dw_pcie_msi_host_init(pp);
	if (ret)
		return ret;

	pp->has_msi_ctrl = true;
	for (ctrl = 0; ctrl < MAX_MSI_CTRLS; ctrl++) {
		if (pp->msi_irq[ctrl] > 0)
			irq_set_chained_handler_and_data(pp->msi_irq[ctrl],
							 kmh_bosc_pcie_msi_irq_handler, pp);
	}
	return 0;
}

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
	.msi_init = kmh_bosc_pcie_msi_init,
};

static int kmh_bosc_pcie_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct dw_pcie *pci;
	struct kmh_bosc_pcie *pcie;
	struct dw_pcie_rp *pp;
	struct resource *res;
	int ret;

	pcie = devm_kzalloc(dev, sizeof(*pcie), GFP_KERNEL);
	if (!pcie)
		return -ENOMEM;

	res = platform_get_resource_byname(pdev, IORESOURCE_MEM, "app");
	pcie->app_base = devm_ioremap_resource(dev, res);
	if (IS_ERR(pcie->app_base))
		return PTR_ERR(pcie->app_base);
	pci = &pcie->pci;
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
