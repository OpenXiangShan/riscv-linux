// SPDX-License-Identifier: GPL-2.0
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/module.h>
#include <linux/virtio_mmio.h>

#include "../vfio_platform_private.h"

static int vfio_platform_virtio_mmio_reset(struct vfio_platform_device *vdev)
{
	struct vfio_platform_region *reg;
	u32 status;

	if (!vdev->num_regions)
		return -EINVAL;
	reg = &vdev->regions[0];
	if (reg->type != VFIO_PLATFORM_REGION_TYPE_MMIO ||
	    reg->size < VIRTIO_MMIO_CONFIG)
		return -EINVAL;
	if (!reg->ioaddr) {
		reg->ioaddr = ioremap(reg->addr, reg->size);
		if (!reg->ioaddr)
			return -ENOMEM;
	}
	if (readl(reg->ioaddr + VIRTIO_MMIO_MAGIC_VALUE) != 0x74726976)
		return -ENODEV;
	writel(0, reg->ioaddr + VIRTIO_MMIO_STATUS);
	return readl_poll_timeout(reg->ioaddr + VIRTIO_MMIO_STATUS,
				  status, !status, 10, 1000000);
}

module_vfio_reset_handler("virtio,mmio", vfio_platform_virtio_mmio_reset);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Reset support for VFIO platform virtio MMIO devices");
