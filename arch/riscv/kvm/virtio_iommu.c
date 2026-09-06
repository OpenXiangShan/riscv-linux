// SPDX-License-Identifier: GPL-2.0
/*
 * In-kernel virtio-iommu relay for the Kunminghu RISC-V platform.
 *
 * The guest-facing device implements the standard virtio-mmio transport and
 * virtio-iommu request ABI.  Translation state remains in the userspace
 * reference model; this device forwards control requests through the small
 * relay MMIO window supplied by QEMU.
 */

#include <linux/align.h>
#include <linux/errno.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/kvm_host.h>
#include <linux/limits.h>
#include <linux/mutex.h>
#include <linux/overflow.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ids.h>
#include <linux/virtio_ring.h>
#include <uapi/linux/virtio_iommu.h>
#include <uapi/linux/virtio_mmio.h>
#include <asm/kvm_aia.h>

#include <asm/kvm_virtio_iommu.h>

#define KVM_VIOMMU_VENDOR_ID		0x52535658U /* XVSR */
#define KVM_VIOMMU_MAGIC_VALUE		0x74726976U /* virt */
#define KVM_VIOMMU_MAX_CHAIN		256
#define KVM_VIOMMU_MAX_REQUEST		4096
#define KVM_VIOMMU_RELAY_MAGIC_OFFSET	0x00
#define KVM_VIOMMU_RELAY_VERSION_OFFSET	0x04
#define KVM_VIOMMU_RELAY_MAGIC		0x52494f56U /* V O I R */
#define KVM_VIOMMU_RELAY_VERSION	1U
#define KVM_VIOMMU_RELAY_COMMAND	0x10
#define KVM_VIOMMU_RELAY_NAMESPACE	0x18
#define KVM_VIOMMU_RELAY_DOMAIN		0x20
#define KVM_VIOMMU_RELAY_ENDPOINT	0x24
#define KVM_VIOMMU_RELAY_FLAGS		0x28
#define KVM_VIOMMU_RELAY_VIRT_START	0x30
#define KVM_VIOMMU_RELAY_VIRT_END	0x38
#define KVM_VIOMMU_RELAY_PHYS_START	0x40
#define KVM_VIOMMU_RELAY_RESULT		0x48
#define KVM_VIOMMU_RELAY_ATTACH	1U
#define KVM_VIOMMU_RELAY_DETACH	2U
#define KVM_VIOMMU_RELAY_MAP		3U
#define KVM_VIOMMU_RELAY_UNMAP		4U

struct kvm_viommu_iov {
	gpa_t addr;
	u32 len;
	bool write;
};

struct kvm_viommu_desc {
	__le64 addr;
	__le32 len;
	__le16 flags;
	__le16 next;
} __packed;

struct kvm_viommu_used_elem {
	__le32 id;
	__le32 len;
} __packed;

/* The outer QEMU relay window is a single command mailbox shared by all
 * inner VMs. Serialize field programming and completion reads so requests
 * from different KVM instances cannot be interleaved. */
static DEFINE_MUTEX(kvm_viommu_relay_lock);

static u64 kvm_viommu_features(void)
{
	return BIT_ULL(VIRTIO_IOMMU_F_INPUT_RANGE) |
	       BIT_ULL(VIRTIO_IOMMU_F_DOMAIN_RANGE) |
	       BIT_ULL(VIRTIO_IOMMU_F_MAP_UNMAP) |
	       BIT_ULL(VIRTIO_IOMMU_F_PROBE) |
	       BIT_ULL(VIRTIO_IOMMU_F_MMIO) |
	       BIT_ULL(VIRTIO_F_VERSION_1);
}

static gpa_t kvm_viommu_vring_avail(struct kvm_virtio_iommu_vq *vq)
{
	return vq->avail;
}

static int kvm_viommu_read_u16(struct kvm *kvm, gpa_t addr, u16 *value)
{
	__le16 tmp;

	if (kvm_read_guest(kvm, addr, &tmp, sizeof(tmp)))
		return -EFAULT;
	*value = le16_to_cpu(tmp);
	return 0;
}

static int kvm_viommu_read_chain(struct kvm *kvm,
				 struct kvm_virtio_iommu_vq *vq, u16 head,
				 struct kvm_viommu_iov *riov, u32 *nr_riov,
				 struct kvm_viommu_iov *wiov, u32 *nr_wiov,
				 u32 *read_len)
{
	u16 idx = head;
	u32 chain;
	bool write_seen = false;

	*nr_riov = 0;
	*nr_wiov = 0;
	*read_len = 0;
	if (!vq->ready || !vq->num || !vq->desc || !vq->avail || !vq->used)
		return -EINVAL;

	for (chain = 0; chain < min_t(u32, vq->num, KVM_VIOMMU_MAX_CHAIN);
	     chain++) {
		struct kvm_viommu_desc desc;
		struct kvm_viommu_iov *iov;
		u16 flags;

		if (idx >= vq->num ||
		    kvm_read_guest(kvm, vq->desc + idx * sizeof(desc), &desc,
				   sizeof(desc)))
			return -EFAULT;
		flags = le16_to_cpu(desc.flags);
		if (flags & VRING_DESC_F_INDIRECT)
			return -EOPNOTSUPP;
		if (flags & VRING_DESC_F_WRITE) {
			write_seen = true;
			if (*nr_wiov >= KVM_VIOMMU_MAX_CHAIN)
				return -EINVAL;
			iov = &wiov[(*nr_wiov)++];
		} else {
			if (write_seen)
				return -EINVAL;
			if (*nr_riov >= KVM_VIOMMU_MAX_CHAIN ||
			    check_add_overflow(*read_len, le32_to_cpu(desc.len),
					       read_len) ||
			    *read_len > KVM_VIOMMU_MAX_REQUEST)
				return -EINVAL;
			iov = &riov[(*nr_riov)++];
		}
		iov->addr = le64_to_cpu(desc.addr);
		iov->len = le32_to_cpu(desc.len);
		iov->write = !!(flags & VRING_DESC_F_WRITE);
		if (!(flags & VRING_DESC_F_NEXT))
			return 0;
		idx = le16_to_cpu(desc.next);
	}

	return -EINVAL;
}

static int kvm_viommu_copy_from_iov(struct kvm *kvm,
				    const struct kvm_viommu_iov *iov, u32 nr_iov,
				    void *buf, u32 len)
{
	u32 i, off = 0;

	for (i = 0; i < nr_iov; i++) {
		if (iov[i].len > len - off ||
		    kvm_read_guest(kvm, iov[i].addr, (u8 *)buf + off, iov[i].len))
			return -EFAULT;
		off += iov[i].len;
	}
	return off == len ? 0 : -EINVAL;
}

static u32 kvm_viommu_copy_to_iov(struct kvm *kvm,
				  const struct kvm_viommu_iov *iov, u32 nr_iov,
				  const void *buf, u32 len)
{
	u32 i, off = 0;

	for (i = 0; i < nr_iov && off < len; i++) {
		u32 todo = min(iov[i].len, len - off);

		if (kvm_write_guest(kvm, iov[i].addr, (const u8 *)buf + off, todo))
			break;
		off += todo;
	}
	return off;
}

static int kvm_viommu_relay_write64(struct kvm_virtio_iommu *g, u32 off,
					     u64 value)
{
	if (!g->backing_base)
		return -ENODEV;
	writel((u32)value, g->backing_base + off);
	writel((u32)(value >> 32), g->backing_base + off + 4);
	return 0;
}

static int kvm_viommu_relay_write32(struct kvm_virtio_iommu *g, u32 off,
					     u32 value)
{
	if (!g->backing_base)
		return -ENODEV;
	writel(value, g->backing_base + off);
	return 0;
}

static int kvm_viommu_relay_submit(struct kvm_virtio_iommu *g, u32 command,
					   u32 domain, u32 endpoint, u32 flags,
					   u64 virt_start, u64 virt_end,
					   u64 phys_start)
{
	int ret;
	s32 result;

	if (!g->backing_base)
		return -ENODEV;
	mutex_lock(&kvm_viommu_relay_lock);
	ret = kvm_viommu_relay_write64(g, KVM_VIOMMU_RELAY_NAMESPACE,
					       g->namespace_id);
	if (ret)
		goto out_unlock;
	ret = kvm_viommu_relay_write32(g, KVM_VIOMMU_RELAY_DOMAIN, domain);
	if (ret)
		goto out_unlock;
	ret = kvm_viommu_relay_write32(g, KVM_VIOMMU_RELAY_ENDPOINT, endpoint);
	if (ret)
		goto out_unlock;
	ret = kvm_viommu_relay_write32(g, KVM_VIOMMU_RELAY_FLAGS, flags);
	if (ret)
		goto out_unlock;
	ret = kvm_viommu_relay_write64(g, KVM_VIOMMU_RELAY_VIRT_START,
					       virt_start);
	if (ret)
		goto out_unlock;
	ret = kvm_viommu_relay_write64(g, KVM_VIOMMU_RELAY_VIRT_END, virt_end);
	if (ret)
		goto out_unlock;
	ret = kvm_viommu_relay_write64(g, KVM_VIOMMU_RELAY_PHYS_START,
					       phys_start);
	if (ret)
		goto out_unlock;
	ret = kvm_viommu_relay_write32(g, KVM_VIOMMU_RELAY_COMMAND, command);
	if (ret)
		goto out_unlock;
	result = (s32)readl(g->backing_base + KVM_VIOMMU_RELAY_RESULT);
out_unlock:
	mutex_unlock(&kvm_viommu_relay_lock);
	return ret ? ret : result;
}

static u8 kvm_viommu_status(int ret)
{
	if (!ret)
		return VIRTIO_IOMMU_S_OK;
	switch (ret) {
	case -ENOMEM:
		return VIRTIO_IOMMU_S_NOMEM;
	case -EINVAL:
	case -EEXIST:
		return VIRTIO_IOMMU_S_INVAL;
	case -ERANGE:
		return VIRTIO_IOMMU_S_RANGE;
	case -ENOENT:
		return VIRTIO_IOMMU_S_NOENT;
	case -EOPNOTSUPP:
	case -ENOSYS:
		return VIRTIO_IOMMU_S_UNSUPP;
	case -EFAULT:
		return VIRTIO_IOMMU_S_FAULT;
	default:
		return VIRTIO_IOMMU_S_IOERR;
	}
}

static int kvm_viommu_handle_request(struct kvm_virtio_iommu *g,
					     const void *buf, u32 len)
{
	const struct virtio_iommu_req_head *head = buf;
	u32 domain, endpoint, flags;
	u64 virt_start, virt_end, phys_start;

	if (len < sizeof(*head))
		return -EINVAL;

	switch (head->type) {
	case VIRTIO_IOMMU_T_ATTACH: {
		const struct virtio_iommu_req_attach *req = buf;

		if (len != sizeof(*req) - sizeof(req->tail))
			return -EINVAL;
		domain = le32_to_cpu(req->domain);
		endpoint = le32_to_cpu(req->endpoint);
		flags = le32_to_cpu(req->flags);
		if (flags & ~VIRTIO_IOMMU_ATTACH_F_BYPASS)
			return -EINVAL;
		/* The guest endpoint is a logical ID.  The physical endpoint is
		 * configured by the VMM and is the only ID sent to the refmodel. */
		if (!g->physical_endpoint || !endpoint)
			return -EINVAL;
		if (g->endpoint_attached &&
		    (domain != g->inner_domain || endpoint != g->guest_endpoint))
			return -EBUSY;
		{
			int ret = kvm_viommu_relay_submit(g, KVM_VIOMMU_RELAY_ATTACH,
						 domain, g->physical_endpoint, flags, 0, 0, 0);
			if (!ret) {
				g->guest_endpoint = endpoint;
				g->inner_domain = domain;
				g->endpoint_attached = true;
			}
			return ret;
		}
	}
	case VIRTIO_IOMMU_T_DETACH: {
		const struct virtio_iommu_req_detach *req = buf;

		if (len != sizeof(*req) - sizeof(req->tail))
			return -EINVAL;
		domain = le32_to_cpu(req->domain);
		endpoint = le32_to_cpu(req->endpoint);
		if (!g->endpoint_attached || domain != g->inner_domain ||
		    endpoint != g->guest_endpoint)
			return -EINVAL;
		{
			int ret = kvm_viommu_relay_submit(g, KVM_VIOMMU_RELAY_DETACH,
						 domain, g->physical_endpoint, 0, 0, 0, 0);
			if (!ret) {
				g->guest_endpoint = 0;
				g->inner_domain = 0;
				g->endpoint_attached = false;
			}
			return ret;
		}
	}
	case VIRTIO_IOMMU_T_MAP: {
		const struct virtio_iommu_req_map *req = buf;

		if (len != sizeof(*req) - sizeof(req->tail))
			return -EINVAL;
		domain = le32_to_cpu(req->domain);
		virt_start = le64_to_cpu(req->virt_start);
		virt_end = le64_to_cpu(req->virt_end);
		phys_start = le64_to_cpu(req->phys_start);
		flags = le32_to_cpu(req->flags);
		if (!g->endpoint_attached || domain != g->inner_domain)
			return -EINVAL;
		if (virt_end < virt_start ||
		    (flags & ~VIRTIO_IOMMU_MAP_F_MASK) ||
		    !(flags & (VIRTIO_IOMMU_MAP_F_READ | VIRTIO_IOMMU_MAP_F_WRITE)))
			return -EINVAL;
		return kvm_viommu_relay_submit(g, KVM_VIOMMU_RELAY_MAP,
					       domain, g->physical_endpoint, flags, virt_start, virt_end,
					       phys_start);
	}
	case VIRTIO_IOMMU_T_UNMAP: {
		const struct virtio_iommu_req_unmap *req = buf;

		if (len != sizeof(*req) - sizeof(req->tail))
			return -EINVAL;
		domain = le32_to_cpu(req->domain);
		virt_start = le64_to_cpu(req->virt_start);
		virt_end = le64_to_cpu(req->virt_end);
		if (!g->endpoint_attached || domain != g->inner_domain)
			return -EINVAL;
		if (virt_end < virt_start)
			return -EINVAL;
		return kvm_viommu_relay_submit(g, KVM_VIOMMU_RELAY_UNMAP,
					       domain, g->physical_endpoint, 0, virt_start, virt_end, 0);
	}
	case VIRTIO_IOMMU_T_PROBE:
		/* The adapter has no reserved ranges; probe returns an empty list. */
		return len >= sizeof(struct virtio_iommu_req_head) + sizeof(__le32) ?
			0 : -EINVAL;
	default:
		return -EOPNOTSUPP;
	}
}

static int kvm_viommu_add_used(struct kvm *kvm, struct kvm_virtio_iommu_vq *vq,
				       u16 head, u32 len)
{
	struct kvm_viommu_used_elem elem = {
		.id = cpu_to_le32(head),
		.len = cpu_to_le32(len),
	};
	__le16 used_idx;
	gpa_t elem_addr;

	if (!vq->num || vq->used_idx == U16_MAX)
		return -EINVAL;
	elem_addr = vq->used + sizeof(__le16) * 2 +
			(vq->used_idx % vq->num) * sizeof(elem);
	if (kvm_write_guest(kvm, elem_addr, &elem, sizeof(elem)))
		return -EFAULT;
	/* Publish used-ring contents only after the used element is visible. */
	smp_wmb();
	vq->used_idx++;
	used_idx = cpu_to_le16(vq->used_idx);
	return kvm_write_guest(kvm, vq->used + sizeof(__le16), &used_idx,
				       sizeof(used_idx));
}

static int kvm_viommu_process_one(struct kvm *kvm, struct kvm_virtio_iommu *g,
					  struct kvm_virtio_iommu_vq *vq, u16 head)
{
	struct kvm_viommu_iov *riov, *wiov;
	struct virtio_iommu_req_tail tail = { 0 };
	u32 nr_riov, nr_wiov, req_len;
	u8 *req;
	int ret, status;

	riov = kmalloc_array(KVM_VIOMMU_MAX_CHAIN, sizeof(*riov), GFP_KERNEL);
	wiov = kmalloc_array(KVM_VIOMMU_MAX_CHAIN, sizeof(*wiov), GFP_KERNEL);
	if (!riov || !wiov) {
		kfree(riov);
		kfree(wiov);
		return -ENOMEM;
	}
	ret = kvm_viommu_read_chain(kvm, vq, head, riov, &nr_riov, wiov,
					&nr_wiov, &req_len);
	if (ret)
		goto out_free_iov;
	if (!nr_wiov || !wiov[0].len)
		ret = -EINVAL;
	if (ret)
		goto out_free_iov;
	req = kzalloc(req_len ?: 1, GFP_KERNEL);
	if (!req) {
		ret = -ENOMEM;
		goto out_free_iov;
	}
	ret = kvm_viommu_copy_from_iov(kvm, riov, nr_riov, req, req_len);
	status = ret ? VIRTIO_IOMMU_S_IOERR :
		kvm_viommu_status(kvm_viommu_handle_request(g, req, req_len));
	tail.status = status;
	if (kvm_viommu_copy_to_iov(kvm, wiov, nr_wiov, &tail, sizeof(tail)) !=
		 sizeof(tail))
		ret = -EFAULT;
	kfree(req);
	if (ret)
		goto out_free_iov;
	ret = kvm_viommu_add_used(kvm, vq, head, sizeof(tail));
out_free_iov:
	kfree(riov);
	kfree(wiov);
	return ret;
}

static int kvm_viommu_process_vq(struct kvm *kvm, struct kvm_virtio_iommu *g,
					 struct kvm_virtio_iommu_vq *vq)
{
	u16 avail_idx;
	int ret;
	bool used = false;

	ret = kvm_viommu_read_u16(kvm, kvm_viommu_vring_avail(vq) +
				       sizeof(__le16), &avail_idx);
	if (ret)
		return ret;
	while (vq->last_avail_idx != avail_idx) {
		__le16 le_head;
		u16 head;

		if (kvm_read_guest(kvm, vq->avail + sizeof(__le16) * 2 +
				   (vq->last_avail_idx % vq->num) * sizeof(le_head),
				   &le_head, sizeof(le_head)))
			return -EFAULT;
		head = le16_to_cpu(le_head);
		ret = kvm_viommu_process_one(kvm, g, vq, head);
		if (ret) {
			/* Consume malformed chains as an IOERR completion so the guest
			 * cannot wait forever on a descriptor the relay rejected. */
			if (kvm_viommu_add_used(kvm, vq, head, 0))
				return ret;
		}
		vq->last_avail_idx++;
		used = true;
	}
	if (used) {
		g->interrupt_status |= VIRTIO_MMIO_INT_VRING;
		kvm_riscv_aia_inject_irq(kvm, g->irq, true);
		kvm_riscv_aia_inject_irq(kvm, g->irq, false);
	}
	return 0;
}

static int kvm_viommu_config_read(struct kvm_virtio_iommu *g, u32 off,
					  int len, void *val)
{
	struct virtio_iommu_config config = {
		.page_size_mask = cpu_to_le64(BIT_ULL(12)),
		.input_range = {
			.start = cpu_to_le64(0),
			.end = cpu_to_le64(BIT_ULL(38) - 1),
		},
		.domain_range = {
			.start = cpu_to_le32(1),
			.end = cpu_to_le32((1U << 20) - 1),
		},
		.probe_size = cpu_to_le32(0),
		.bypass = 0,
	};

	memset(val, 0, len);
	if (off >= sizeof(config))
		return 0;
	len = min_t(int, len, sizeof(config) - off);
	memcpy(val, (u8 *)&config + off, len);
	return 0;
}

static int kvm_viommu_mmio_read(struct kvm_vcpu *vcpu,
					struct kvm_io_device *dev, gpa_t addr,
					int len, void *val)
{
	struct kvm_virtio_iommu *g = container_of(dev, struct kvm_virtio_iommu,
						 iodev);
	u32 off = addr - g->addr;
	u32 out = 0;

	mutex_lock(&g->lock);
	if (off >= VIRTIO_MMIO_CONFIG) {
		kvm_viommu_config_read(g, off - VIRTIO_MMIO_CONFIG, len, val);
		goto out;
	}
	if (len != sizeof(out))
		goto zero;
	switch (off) {
	case VIRTIO_MMIO_MAGIC_VALUE:
		out = KVM_VIOMMU_MAGIC_VALUE;
		break;
	case VIRTIO_MMIO_VERSION:
		out = 2;
		break;
	case VIRTIO_MMIO_DEVICE_ID:
		out = VIRTIO_ID_IOMMU;
		break;
	case VIRTIO_MMIO_VENDOR_ID:
		out = KVM_VIOMMU_VENDOR_ID;
		break;
	case VIRTIO_MMIO_DEVICE_FEATURES:
		if (g->device_features_sel < 2)
			out = (u32)(kvm_viommu_features() >>
					(g->device_features_sel * 32));
		break;
	case VIRTIO_MMIO_QUEUE_NUM_MAX:
		out = g->queue_sel < ARRAY_SIZE(g->vq) ? 128 : 0;
		break;
	case VIRTIO_MMIO_QUEUE_NUM:
		out = g->queue_sel < ARRAY_SIZE(g->vq) ? g->vq[g->queue_sel].num : 0;
		break;
	case VIRTIO_MMIO_QUEUE_READY:
		out = g->queue_sel < ARRAY_SIZE(g->vq) &&
			g->vq[g->queue_sel].ready;
		break;
	case VIRTIO_MMIO_QUEUE_DESC_LOW:
	case VIRTIO_MMIO_QUEUE_DESC_HIGH:
	case VIRTIO_MMIO_QUEUE_AVAIL_LOW:
	case VIRTIO_MMIO_QUEUE_AVAIL_HIGH:
	case VIRTIO_MMIO_QUEUE_USED_LOW:
	case VIRTIO_MMIO_QUEUE_USED_HIGH: {
		struct kvm_virtio_iommu_vq *vq;
		u64 value;

		if (g->queue_sel >= ARRAY_SIZE(g->vq))
			break;
		vq = &g->vq[g->queue_sel];
		value = off >= VIRTIO_MMIO_QUEUE_USED_LOW ? vq->used :
			off >= VIRTIO_MMIO_QUEUE_AVAIL_LOW ? vq->avail : vq->desc;
		if (off & 4)
			value >>= 32;
		out = value;
		break;
	}
	case VIRTIO_MMIO_INTERRUPT_STATUS:
		out = g->interrupt_status;
		break;
	case VIRTIO_MMIO_STATUS:
		out = g->status;
		break;
	case VIRTIO_MMIO_CONFIG_GENERATION:
		out = 0;
		break;
	default:
		break;
	}
	memcpy(val, &out, sizeof(out));
	goto out;
zero:
	memset(val, 0, len);
out:
	mutex_unlock(&g->lock);
	return 0;
}

static int kvm_viommu_mmio_write(struct kvm_vcpu *vcpu,
					 struct kvm_io_device *dev, gpa_t addr,
					 int len, const void *val)
{
	struct kvm *kvm = vcpu->kvm;
	struct kvm_virtio_iommu *g = container_of(dev, struct kvm_virtio_iommu,
						  iodev);
	u32 off = addr - g->addr;
	u32 v = 0;

	if (len > sizeof(v))
		return 0;
	memcpy(&v, val, len);
	mutex_lock(&g->lock);
	if (off >= VIRTIO_MMIO_CONFIG)
		goto out;
	if (len != sizeof(v))
		goto out;
	switch (off) {
	case VIRTIO_MMIO_DEVICE_FEATURES_SEL:
		g->device_features_sel = v;
		break;
	case VIRTIO_MMIO_DRIVER_FEATURES_SEL:
		g->driver_features_sel = v;
		break;
	case VIRTIO_MMIO_DRIVER_FEATURES:
		if (g->driver_features_sel >= 2)
			break;
		g->driver_features &= ~((u64)U32_MAX << (g->driver_features_sel * 32));
		g->driver_features |= (u64)v << (g->driver_features_sel * 32);
		break;
	case VIRTIO_MMIO_GUEST_PAGE_SIZE:
		break;
	case VIRTIO_MMIO_QUEUE_SEL:
		g->queue_sel = v;
		break;
	case VIRTIO_MMIO_QUEUE_NUM:
		if (g->queue_sel < ARRAY_SIZE(g->vq) && v <= 128)
			g->vq[g->queue_sel].num = v;
		break;
	case VIRTIO_MMIO_QUEUE_READY:
		if (g->queue_sel < ARRAY_SIZE(g->vq))
			g->vq[g->queue_sel].ready = !!v;
		break;
	case VIRTIO_MMIO_QUEUE_DESC_LOW:
	case VIRTIO_MMIO_QUEUE_DESC_HIGH:
	case VIRTIO_MMIO_QUEUE_AVAIL_LOW:
	case VIRTIO_MMIO_QUEUE_AVAIL_HIGH:
	case VIRTIO_MMIO_QUEUE_USED_LOW:
	case VIRTIO_MMIO_QUEUE_USED_HIGH: {
		struct kvm_virtio_iommu_vq *vq;
		u64 *field;

		if (g->queue_sel >= ARRAY_SIZE(g->vq))
			break;
		vq = &g->vq[g->queue_sel];
		field = off >= VIRTIO_MMIO_QUEUE_USED_LOW ? &vq->used :
			off >= VIRTIO_MMIO_QUEUE_AVAIL_LOW ? &vq->avail : &vq->desc;
		if (off & 4)
			*field = (*field & (U64_MAX >> 32)) | ((u64)v << 32);
		else
			*field = (*field & (U64_MAX << 32)) | v;
		break;
	}
	case VIRTIO_MMIO_QUEUE_NOTIFY:
		if (v == 0 && ARRAY_SIZE(g->vq) > 0)
			kvm_viommu_process_vq(kvm, g, &g->vq[0]);
		else if (v == 1 && ARRAY_SIZE(g->vq) > 1)
			/* Event buffers are guest-owned; no host event is pending yet. */
			break;
		break;
	case VIRTIO_MMIO_INTERRUPT_ACK:
		g->interrupt_status &= ~v;
		break;
	case VIRTIO_MMIO_STATUS:
		if (!v) {
			if (g->endpoint_attached && g->backing_base)
				kvm_viommu_relay_submit(
					g, KVM_VIOMMU_RELAY_DETACH,
					g->inner_domain, g->physical_endpoint,
					0, 0, 0, 0);
			memset(g->vq, 0, sizeof(g->vq));
			g->queue_sel = 0;
			g->driver_features = 0;
			g->interrupt_status = 0;
			g->guest_endpoint = 0;
			g->inner_domain = 0;
			g->endpoint_attached = false;
			g->status = 0;
		} else {
			g->status = v;
		}
		break;
	default:
		break;
	}
out:
	mutex_unlock(&g->lock);
	return 0;
}

static const struct kvm_io_device_ops kvm_viommu_iodev_ops = {
	.read = kvm_viommu_mmio_read,
	.write = kvm_viommu_mmio_write,
};

static int kvm_viommu_create(struct kvm_device *dev, u32 type)
{
	struct kvm_virtio_iommu *g = &dev->kvm->arch.virtio_iommu;

	mutex_init(&g->lock);
	return 0;
}

static void kvm_viommu_destroy(struct kvm_device *dev)
{
	struct kvm *kvm = dev->kvm;
	struct kvm_virtio_iommu *g = &kvm->arch.virtio_iommu;

	mutex_lock(&g->lock);
	if (g->endpoint_attached && g->backing_base) {
		kvm_viommu_relay_submit(g, KVM_VIOMMU_RELAY_DETACH,
					 g->inner_domain, g->physical_endpoint,
					 0, 0, 0, 0);
		g->guest_endpoint = 0;
		g->inner_domain = 0;
		g->endpoint_attached = false;
	}
	if (g->initialized) {
		mutex_lock(&kvm->slots_lock);
		kvm_io_bus_unregister_dev(kvm, KVM_MMIO_BUS, &g->iodev);
		mutex_unlock(&kvm->slots_lock);
		g->initialized = false;
	}
	if (g->backing_base) {
		iounmap(g->backing_base);
		g->backing_base = NULL;
	}
	mutex_unlock(&g->lock);
}

static int kvm_viommu_do_init(struct kvm_device *dev)
{
	struct kvm *kvm = dev->kvm;
	struct kvm_virtio_iommu *g = &kvm->arch.virtio_iommu;
	int ret;

	if (!g->addr || !g->size || !g->backing_addr || !g->backing_size ||
	    !g->irq || !g->namespace_id || !g->physical_endpoint ||
	    g->size < VIRTIO_MMIO_CONFIG + sizeof(struct virtio_iommu_config) ||
	    g->backing_size < KVM_VIOMMU_RELAY_RESULT + sizeof(u32))
		return -EINVAL;
	if (!kvm_riscv_aia_initialized(kvm) || !irqchip_in_kernel(kvm))
		return -ENODEV;
	if (kvm->arch.aia.mode != KVM_DEV_RISCV_AIA_MODE_HWACCEL)
		return -EOPNOTSUPP;
	if (g->initialized)
		return -EBUSY;

	g->backing_base = ioremap(g->backing_addr, g->backing_size);
	if (!g->backing_base)
		return -ENOMEM;
	if (readl(g->backing_base + KVM_VIOMMU_RELAY_MAGIC_OFFSET) !=
	    KVM_VIOMMU_RELAY_MAGIC ||
	    readl(g->backing_base + KVM_VIOMMU_RELAY_VERSION_OFFSET) !=
	    KVM_VIOMMU_RELAY_VERSION) {
		iounmap(g->backing_base);
		g->backing_base = NULL;
		return -ENODEV;
	}
	kvm_iodevice_init(&g->iodev, &kvm_viommu_iodev_ops);
	mutex_lock(&kvm->slots_lock);
	ret = kvm_io_bus_register_dev(kvm, KVM_MMIO_BUS, g->addr, g->size,
					      &g->iodev);
	mutex_unlock(&kvm->slots_lock);
	if (ret) {
		iounmap(g->backing_base);
		g->backing_base = NULL;
		return ret;
	}
	g->initialized = true;
	return 0;
}

static int kvm_viommu_set_attr(struct kvm_device *dev,
				       struct kvm_device_attr *attr)
{
	struct kvm_virtio_iommu *g = &dev->kvm->arch.virtio_iommu;
	void __user *uaddr = (void __user *)(unsigned long)attr->addr;
	u64 value;
	int ret = 0;

	if (attr->group == KVM_DEV_RISCV_VIOMMU_GRP_CTRL &&
	    attr->attr == KVM_DEV_RISCV_VIOMMU_CTRL_INIT) {
		mutex_lock(&g->lock);
		ret = kvm_viommu_do_init(dev);
		mutex_unlock(&g->lock);
		return ret;
	}
	if (copy_from_user(&value, uaddr, sizeof(value)))
		return -EFAULT;
	mutex_lock(&g->lock);
	if (g->initialized) {
		ret = -EBUSY;
		goto out;
	}
	switch (attr->group) {
	case KVM_DEV_RISCV_VIOMMU_GRP_DEVICE:
		switch (attr->attr) {
		case KVM_DEV_RISCV_VIOMMU_DEV_ADDR:
			g->addr = value;
			break;
		case KVM_DEV_RISCV_VIOMMU_DEV_SIZE:
			g->size = value;
			break;
		case KVM_DEV_RISCV_VIOMMU_DEV_IRQ:
			g->irq = value;
			break;
		default:
			ret = -ENXIO;
			break;
		}
		break;
	case KVM_DEV_RISCV_VIOMMU_GRP_BACKING:
		switch (attr->attr) {
		case KVM_DEV_RISCV_VIOMMU_BACKING_ADDR:
			g->backing_addr = value;
			break;
		case KVM_DEV_RISCV_VIOMMU_BACKING_SIZE:
			g->backing_size = value;
			break;
		default:
			ret = -ENXIO;
			break;
		}
		break;
	case KVM_DEV_RISCV_VIOMMU_GRP_CTRL:
		switch (attr->attr) {
		case KVM_DEV_RISCV_VIOMMU_CTRL_NAMESPACE:
			g->namespace_id = value;
			break;
		case KVM_DEV_RISCV_VIOMMU_CTRL_ENDPOINT:
			if (!value || value > U32_MAX)
				ret = -EINVAL;
			else
				g->physical_endpoint = value;
			break;
		default:
			ret = -ENXIO;
			break;
		}
		break;
	default:
		ret = -ENXIO;
		break;
	}
out:
	mutex_unlock(&g->lock);
	return ret;
}

static int kvm_viommu_get_attr(struct kvm_device *dev,
				       struct kvm_device_attr *attr)
{
	struct kvm_virtio_iommu *g = &dev->kvm->arch.virtio_iommu;
	void __user *uaddr = (void __user *)(unsigned long)attr->addr;
	u64 value = 0;
	int ret = 0;

	mutex_lock(&g->lock);
	switch (attr->group) {
	case KVM_DEV_RISCV_VIOMMU_GRP_DEVICE:
		switch (attr->attr) {
		case KVM_DEV_RISCV_VIOMMU_DEV_ADDR:
			value = g->addr;
			break;
		case KVM_DEV_RISCV_VIOMMU_DEV_SIZE:
			value = g->size;
			break;
		case KVM_DEV_RISCV_VIOMMU_DEV_IRQ:
			value = g->irq;
			break;
		default:
			ret = -ENXIO;
			break;
		}
		break;
	case KVM_DEV_RISCV_VIOMMU_GRP_BACKING:
		switch (attr->attr) {
		case KVM_DEV_RISCV_VIOMMU_BACKING_ADDR:
			value = g->backing_addr;
			break;
		case KVM_DEV_RISCV_VIOMMU_BACKING_SIZE:
			value = g->backing_size;
			break;
		default:
			ret = -ENXIO;
			break;
		}
		break;
	case KVM_DEV_RISCV_VIOMMU_GRP_CTRL:
		switch (attr->attr) {
		case KVM_DEV_RISCV_VIOMMU_CTRL_NAMESPACE:
			value = g->namespace_id;
			break;
		case KVM_DEV_RISCV_VIOMMU_CTRL_ENDPOINT:
			value = g->physical_endpoint;
			break;
		default:
			ret = -ENXIO;
			break;
		}
		break;
	default:
		ret = -ENXIO;
		break;
	}
	mutex_unlock(&g->lock);
	if (ret)
		return ret;
	return copy_to_user(uaddr, &value, sizeof(value)) ? -EFAULT : 0;
}

static int kvm_viommu_has_attr(struct kvm_device *dev,
				       struct kvm_device_attr *attr)
{
	switch (attr->group) {
	case KVM_DEV_RISCV_VIOMMU_GRP_DEVICE:
		return attr->attr <= KVM_DEV_RISCV_VIOMMU_DEV_IRQ ? 0 : -ENXIO;
	case KVM_DEV_RISCV_VIOMMU_GRP_BACKING:
		return attr->attr <= KVM_DEV_RISCV_VIOMMU_BACKING_SIZE ? 0 : -ENXIO;
	case KVM_DEV_RISCV_VIOMMU_GRP_CTRL:
		return attr->attr <= KVM_DEV_RISCV_VIOMMU_CTRL_ENDPOINT ? 0 : -ENXIO;
	default:
		return -ENXIO;
	}
}

static struct kvm_device_ops kvm_viommu_device_ops = {
	.name = "kvm-riscv-virtio-iommu",
	.create = kvm_viommu_create,
	.destroy = kvm_viommu_destroy,
	.set_attr = kvm_viommu_set_attr,
	.get_attr = kvm_viommu_get_attr,
	.has_attr = kvm_viommu_has_attr,
};

int kvm_riscv_virtio_iommu_init(void)
{
	return kvm_register_device_ops(&kvm_viommu_device_ops,
				       KVM_DEV_TYPE_MY_VIRTIO_IOMMU);
}
