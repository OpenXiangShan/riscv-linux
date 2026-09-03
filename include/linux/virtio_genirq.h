/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_VIRTIO_GENIRQ_H
#define _LINUX_VIRTIO_GENIRQ_H

#include <linux/stddef.h>
#include <uapi/linux/virtio_genirq.h>

#define VIRTIO_GENIRQ_MMIO_CONFIG	0x100
#define VIRTIO_GENIRQ_RAW_OFFSET(_field) \
	(VIRTIO_GENIRQ_MMIO_CONFIG + offsetof(struct virtio_genirq_config, _field))

#endif /* _LINUX_VIRTIO_GENIRQ_H */
