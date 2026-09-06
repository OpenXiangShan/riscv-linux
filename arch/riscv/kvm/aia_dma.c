// SPDX-License-Identifier: GPL-2.0
/* IMSIC page mappings for assigned platform devices issuing MSI DMA. */
#include <linux/iommu.h>
#include <linux/irqchip/riscv-imsic.h>
#include <linux/kvm_host.h>
#include <linux/kvm_riscv_aia_dma.h>
#include <linux/slab.h>

struct aia_dma_page {
	gpa_t gpa;
	phys_addr_t hpa;
};

struct aia_dma_device {
	struct list_head node;
	struct kvm *kvm;
	struct device *dev;
	struct iommu_domain *domain;
	struct aia_dma_page pages[KVM_MAX_VCPUS];
};

/* Serializes attachment, VS-file migration and synchronous IOTLB updates. */
static DEFINE_SPINLOCK(aia_dma_lock);
static LIST_HEAD(aia_dma_devices);

static int aia_dma_map(struct aia_dma_device *d, unsigned int index,
		       gpa_t gpa, phys_addr_t hpa)
{
	struct aia_dma_page *page = &d->pages[index];
	int ret;

	if (page->hpa == hpa && (!hpa || page->gpa == gpa))
		return 0;
	if (page->hpa) {
		if (iommu_unmap(d->domain, page->gpa, IMSIC_MMIO_PAGE_SZ) !=
		    IMSIC_MMIO_PAGE_SZ)
			return -EIO;
		page->hpa = 0;
	}
	if (!hpa)
		return 0;
	ret = iommu_map(d->domain, gpa, hpa, IMSIC_MMIO_PAGE_SZ,
			IOMMU_WRITE | IOMMU_NOEXEC | IOMMU_MMIO, GFP_ATOMIC);
	if (ret)
		return ret;
	page->gpa = gpa;
	page->hpa = hpa;
	return 0;
}

int kvm_riscv_aia_dma_attach(struct kvm *kvm, struct device *dev)
{
	struct aia_dma_device *d, *other;
	struct iommu_domain *domain;
	struct kvm_vcpu *vcpu;
	unsigned long flags, i;
	int ret = 0;

	if (!kvm || !irqchip_in_kernel(kvm) ||
	    kvm->arch.aia.mode != KVM_DEV_RISCV_AIA_MODE_HWACCEL)
		return -EOPNOTSUPP;
	domain = iommu_get_domain_for_dev(dev);
	if (!domain || domain->type != IOMMU_DOMAIN_UNMANAGED)
		return -ENODEV;
	d = kzalloc(sizeof(*d), GFP_KERNEL);
	if (!d)
		return -ENOMEM;
	d->dev = dev;
	d->kvm = kvm;
	d->domain = domain;
	spin_lock_irqsave(&aia_dma_lock, flags);
	/* A domain with a direct IMSIC aperture belongs to one assignment. */
	list_for_each_entry(other, &aia_dma_devices, node) {
		if (other->domain == domain || other->dev == dev) {
			ret = -EBUSY;
			goto out_unlock;
		}
	}
	kvm_for_each_vcpu(i, vcpu, kvm) {
		ret = aia_dma_map(d, vcpu->vcpu_idx,
				 vcpu->arch.aia_context.imsic_addr,
				 vcpu->arch.aia_context.dma_pa);
		if (ret)
			goto out_unmap;
	}
	list_add_tail(&d->node, &aia_dma_devices);
	spin_unlock_irqrestore(&aia_dma_lock, flags);
	return 0;
out_unmap:
	for (i = 0; i < KVM_MAX_VCPUS; i++)
		aia_dma_map(d, i, 0, 0);
out_unlock:
	spin_unlock_irqrestore(&aia_dma_lock, flags);
	kfree(d);
	return ret;
}
EXPORT_SYMBOL_GPL(kvm_riscv_aia_dma_attach);

void kvm_riscv_aia_dma_detach(struct kvm *kvm, struct device *dev)
{
	struct aia_dma_device *d, *found = NULL;
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&aia_dma_lock, flags);
	list_for_each_entry(d, &aia_dma_devices, node) {
		if (d->kvm != kvm || d->dev != dev)
			continue;
		for (i = 0; i < KVM_MAX_VCPUS; i++)
			WARN_ON(aia_dma_map(d, i, 0, 0));
		list_del(&d->node);
		found = d;
		break;
	}
	spin_unlock_irqrestore(&aia_dma_lock, flags);
	kfree(found);
}
EXPORT_SYMBOL_GPL(kvm_riscv_aia_dma_detach);

int kvm_riscv_aia_dma_update(struct kvm_vcpu *vcpu, phys_addr_t hpa)
{
	struct aia_dma_device *d;
	unsigned long flags;
	int ret = 0;

	spin_lock_irqsave(&aia_dma_lock, flags);
	list_for_each_entry(d, &aia_dma_devices, node) {
		if (d->kvm != vcpu->kvm)
			continue;
		ret = aia_dma_map(d, vcpu->vcpu_idx,
				 vcpu->arch.aia_context.imsic_addr, hpa);
		if (ret)
			break;
	}
	if (ret) {
		list_for_each_entry(d, &aia_dma_devices, node) {
			if (d->kvm == vcpu->kvm)
				WARN_ON(aia_dma_map(d, vcpu->vcpu_idx, 0, 0));
		}
		hpa = 0;
	}
	vcpu->arch.aia_context.dma_pa = hpa;
	spin_unlock_irqrestore(&aia_dma_lock, flags);
	return ret;
}
