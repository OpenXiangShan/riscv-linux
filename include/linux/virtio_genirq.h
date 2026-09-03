/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_VIRTIO_GENIRQ_H
#define _LINUX_VIRTIO_GENIRQ_H

#include <linux/errno.h>
#include <linux/kconfig.h>
#include <linux/stddef.h>
#include <linux/types.h>
#include <uapi/linux/virtio_genirq.h>

#define VIRTIO_GENIRQ_MMIO_CONFIG	0x100
#define VIRTIO_GENIRQ_RAW_OFFSET(_field) \
	(VIRTIO_GENIRQ_MMIO_CONFIG + offsetof(struct virtio_genirq_config, _field))
#define VIRTIO_GENIRQ_RELAY_TIMEOUT_MS	30000U

#if IS_REACHABLE(CONFIG_VIRTIO_GENIRQ)
int virtio_genirq_relay_submit(u64 mmio_base, const void *req, u32 req_len,
			       struct virtio_genirq_resp *resp,
			       unsigned int timeout_ms);
#else
static inline int
virtio_genirq_relay_submit(u64 mmio_base, const void *req, u32 req_len,
			   struct virtio_genirq_resp *resp,
			   unsigned int timeout_ms)
{
	return -ENODEV;
}
#endif

#endif /* _LINUX_VIRTIO_GENIRQ_H */
