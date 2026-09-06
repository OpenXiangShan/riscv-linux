/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __KVM_RISCV_VIRTIO_IOMMU_H
#define __KVM_RISCV_VIRTIO_IOMMU_H

#include <linux/kvm_types.h>
#include <linux/mutex.h>
#include <kvm/iodev.h>

struct kvm_virtio_iommu_vq {
	u32 num;
	u64 desc;
	u64 avail;
	u64 used;
	u16 last_avail_idx;
	u16 used_idx;
	bool ready;
};

struct kvm_virtio_iommu {
	gpa_t addr;
	unsigned long size;
	unsigned int irq;
	phys_addr_t backing_addr;
	unsigned long backing_size;
	void __iomem *backing_base;
	struct kvm_io_device iodev;
	struct mutex lock;
	bool initialized;

	u32 device_features_sel;
	u32 driver_features_sel;
	u32 queue_sel;
	u32 interrupt_status;
	u32 status;
	u64 driver_features;
	struct kvm_virtio_iommu_vq vq[2];
	u64 namespace_id;
	/* Guest endpoint is translated to this assigned physical endpoint. */
	u32 physical_endpoint;
	u32 guest_endpoint;
	u32 inner_domain;
	bool endpoint_attached;
};

int kvm_riscv_virtio_iommu_init(void);

#endif /* __KVM_RISCV_VIRTIO_IOMMU_H */
