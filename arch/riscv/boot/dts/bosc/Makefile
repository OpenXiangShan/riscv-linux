# SPDX-License-Identifier: GPL-2.0

# kunminghu-v2 has the H externsion, kmh-v1 don't have

dtb-$(CONFIG_SOC_XIANGSHAN) += \
	kmh-bosc-soc-1die1c-pcie-die1.dtb \
	kmh-bosc-soc-1die1c-pcie.dtb \
	kmh-bosc-soc-2die2c-pcie-die1-die2.dtb \
	kmh-bosc-soc-2die2c-pcie-die1-die2-pldm.dtb \
	kmh-bosc-soc-2die2c-pcie-die1-die2-imsi-rx-pldm.dtb \
	kmh-bosc-soc-2die2c-pcie-die1-die2-imsi-rx.dtb \
	kmh-bosc-soc-2die32c.dtb \
	kmh-bosc-soc-1die16c.dtb \
	kmh-bosc-soc-1die16c-autotest.dtb \
	kmh-bosc-soc-1die1c.dtb \
	kmh-bosc-soc-1die1c-pcie-imsi-rx.dtb \
	kmh-bosc-soc-iommu-1die1c.dtb \
	kmh-bosc-soc-1die1c-iommu-pldm.dtb \
	kmh-v2-1core.dtb \
	kmh-v2-2core.dtb \
	kmh-v2-2core_h64.dtb \
	kmh-v2-2core_h64_256.dtb \
	kmh-v2-4core.dtb \
	kmh-v2-4core-nvme-acpi.dtb \
	kmh-v2-8core.dtb \
	kmh-v2-16core.dtb \
	kmh-v2-1core-uartlite.dtb \
	kmh-v2-2core-uartlite.dtb \
	kmh-v2-4core-uartlite.dtb \
	kmh-v2-8core-uartlite.dtb \
	kmh-v2-16core-uartlite.dtb \
	kmh-v2-1core-virtio.dtb \
	kmh-v2-1core-virtio-iommu.dtb \

dtb-$(CONFIG_SOC_XIANGSHAN) += kmh-v2-4core-genirq.dtb \
	kmh-v2-2core-video-abc.dtb \
	kmh-v2-4core-pcie-iommu.dtb \
	kmh-bosc-soc-1die16c-pcie-iommu.dtb \
	kmh-bosc-soc-1die16c-pcie-iommu-imsic.dtb \
	kmh-v2-1core-genirq-iommu.dtb

obj-$(CONFIG_BUILTIN_DTB) += $(addsuffix .o, $(dtb-y))
