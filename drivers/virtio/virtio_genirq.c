// SPDX-License-Identifier: GPL-2.0
#include <linux/completion.h>
#include <linux/compat.h>
#include <linux/debugfs.h>
#include <linux/dma-mapping.h>
#include <linux/idr.h>
#include <linux/interrupt.h>
#include <linux/irqchip/riscv-imsic.h>
#include <linux/kref.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/msi.h>
#include <linux/platform_device.h>
#include <linux/poll.h>
#include <linux/refcount.h>
#include <linux/scatterlist.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/virtio.h>
#include <linux/virtio_config.h>
#include <linux/virtio_genirq.h>
#include <linux/virtio_ids.h>

enum virtio_genirq_pattern {
	VIRTIO_GENIRQ_PATTERN_SAME,
	VIRTIO_GENIRQ_PATTERN_RANGE,
	VIRTIO_GENIRQ_PATTERN_RANDOM,
};

struct virtio_genirq;

struct virtio_genirq_target_state {
	struct virtio_genirq *g;
	u64 addr;
	u32 data;
	int virq;
	u32 index;
	bool requested;
	atomic64_t actual;
};

struct virtio_genirq_vq_cmd {
	struct completion done;
	refcount_t refs;
	u32 resp_len;
	struct virtio_genirq_resp resp;
	u8 req[];
};

struct virtio_genirq_msi_page {
	phys_addr_t phys;
	dma_addr_t dma;
	bool mapped;
};

struct virtio_genirq {
	struct virtio_device *vdev;
	struct virtqueue *vq;
	struct mutex lock;
	struct kref kref;
	struct platform_device *msi_pdev;
	struct virtio_genirq_target_state *targets;
	struct virtio_genirq_msi_page *msi_pages;
	struct dentry *debugfs_dir;
	struct miscdevice miscdev;
	wait_queue_head_t waitq;
	atomic64_t event_seq;
	struct list_head registry_node;
	phys_addr_t mmio_base;

	u32 target_count;
	u32 pattern;
	u32 repeat;
	u32 target;
	u32 seed;
	u32 timeout_ms;
	u64 seq;
	int last_ret;
	u32 last_status;
	u32 last_error_op;
	u64 last_sends;
	u64 last_errors;
	int index;
	bool dead;
	bool misc_registered;
	bool registry_registered;
};

struct virtio_genirq_file {
	struct virtio_genirq *g;
	u64 seen_seq;
};

static struct dentry *virtio_genirq_debugfs_root;
static DEFINE_IDA(virtio_genirq_ida);
static LIST_HEAD(virtio_genirq_registry);
static DEFINE_MUTEX(virtio_genirq_registry_lock);

#define VIRTIO_GENIRQ_MAX_REQ_LEN \
	(sizeof(struct virtio_genirq_req_hdr) + \
	 VIRTIO_GENIRQ_MAX_TARGETS * sizeof(struct virtio_genirq_target) + \
	 VIRTIO_GENIRQ_MAX_OPS * sizeof(struct virtio_genirq_op))

static const struct file_operations virtio_genirq_chr_fops;

static void virtio_genirq_release(struct kref *kref)
{
	struct virtio_genirq *g = container_of(kref, struct virtio_genirq, kref);

	kfree(g->miscdev.name);
	kfree(g);
}

static void virtio_genirq_put(struct virtio_genirq *g)
{
	kref_put(&g->kref, virtio_genirq_release);
}

static void virtio_genirq_cmd_put(struct virtio_genirq_vq_cmd *cmd)
{
	if (refcount_dec_and_test(&cmd->refs))
		kfree(cmd);
}

static struct virtio_genirq *virtio_genirq_registry_get(u64 mmio_base)
{
	struct virtio_genirq *g;

	mutex_lock(&virtio_genirq_registry_lock);
	list_for_each_entry(g, &virtio_genirq_registry, registry_node) {
		if (g->mmio_base == mmio_base && !g->dead &&
		    kref_get_unless_zero(&g->kref)) {
			mutex_unlock(&virtio_genirq_registry_lock);
			return g;
		}
	}
	mutex_unlock(&virtio_genirq_registry_lock);

	return NULL;
}

static int virtio_genirq_registry_add(struct virtio_genirq *g)
{
	struct device *parent = g->vdev->dev.parent;
	struct virtio_genirq *entry;
	struct resource *res;

	if (!parent || !dev_is_platform(parent))
		return -ENODEV;

	res = platform_get_resource(to_platform_device(parent),
				    IORESOURCE_MEM, 0);
	if (!res)
		return -ENODEV;

	g->mmio_base = res->start;
	mutex_lock(&virtio_genirq_registry_lock);
	list_for_each_entry(entry, &virtio_genirq_registry, registry_node) {
		if (entry->mmio_base == g->mmio_base) {
			mutex_unlock(&virtio_genirq_registry_lock);
			return -EEXIST;
		}
	}
	list_add_tail(&g->registry_node, &virtio_genirq_registry);
	g->registry_registered = true;
	mutex_unlock(&virtio_genirq_registry_lock);

	return 0;
}

static void virtio_genirq_registry_remove(struct virtio_genirq *g)
{
	mutex_lock(&virtio_genirq_registry_lock);
	mutex_lock(&g->lock);
	g->dead = true;
	if (g->registry_registered) {
		list_del_init(&g->registry_node);
		g->registry_registered = false;
	}
	mutex_unlock(&g->lock);
	mutex_unlock(&virtio_genirq_registry_lock);
}

static const char *virtio_genirq_pattern_name(u32 pattern)
{
	switch (pattern) {
	case VIRTIO_GENIRQ_PATTERN_SAME:
		return "same";
	case VIRTIO_GENIRQ_PATTERN_RANGE:
		return "range";
	case VIRTIO_GENIRQ_PATTERN_RANDOM:
		return "random";
	default:
		return "unknown";
	}
}

static irqreturn_t virtio_genirq_msi_handler(int irq, void *data)
{
	struct virtio_genirq_target_state *target = data;
	struct virtio_genirq *g = target->g;

	atomic64_inc(&target->actual);
	atomic64_inc(&g->event_seq);
	wake_up_interruptible_poll(&g->waitq, EPOLLIN | EPOLLRDNORM);

	return IRQ_HANDLED;
}

static void virtio_genirq_write_msi_msg(struct msi_desc *desc,
					struct msi_msg *msg)
{
	struct virtio_genirq *g = dev_get_drvdata(desc->dev);
	struct virtio_genirq_target_state *target;
	u64 addr = ((u64)msg->address_hi << 32) | msg->address_lo;
	unsigned int cpu;
	u32 index = desc->msi_index;

	if (!g || index >= g->target_count)
		return;

	target = &g->targets[index];
	target->addr = DMA_MAPPING_ERROR;
	target->data = msg->data;
	for_each_possible_cpu(cpu) {
		struct virtio_genirq_msi_page *page = &g->msi_pages[cpu];

		if (page->mapped && addr >= page->phys &&
		    addr - page->phys < IMSIC_MMIO_PAGE_SZ) {
			target->addr = page->dma + addr - page->phys;
			return;
		}
	}
}

static void virtio_genirq_unmap_msi(struct virtio_genirq *g)
{
	unsigned int cpu;

	if (!g->msi_pages)
		return;
	for_each_possible_cpu(cpu) {
		struct virtio_genirq_msi_page *page = &g->msi_pages[cpu];

		if (page->mapped)
			dma_unmap_resource(g->vdev->dev.parent, page->dma,
					   IMSIC_MMIO_PAGE_SZ, DMA_FROM_DEVICE, 0);
	}
	kfree(g->msi_pages);
	g->msi_pages = NULL;
}

static int virtio_genirq_map_msi(struct virtio_genirq *g)
{
	const struct imsic_global_config *config = imsic_get_global_config();
	struct device *dev = g->vdev->dev.parent;
	unsigned int cpu;

	if (!config)
		return -ENODEV;
	g->msi_pages = kcalloc(nr_cpu_ids, sizeof(*g->msi_pages), GFP_KERNEL);
	if (!g->msi_pages)
		return -ENOMEM;
	/* Pre-map all CPU files so affinity callbacks never allocate or sleep. */
	for_each_possible_cpu(cpu) {
		struct virtio_genirq_msi_page *page = &g->msi_pages[cpu];
		struct imsic_local_config *local = per_cpu_ptr(config->local, cpu);

		if (!local->msi_pa)
			continue;
		page->phys = local->msi_pa;
		page->dma = dma_map_resource(dev, page->phys, IMSIC_MMIO_PAGE_SZ,
					     DMA_FROM_DEVICE, 0);
		if (dma_mapping_error(dev, page->dma)) {
			virtio_genirq_unmap_msi(g);
			return -EIO;
		}
		page->mapped = true;
	}
	return 0;
}

static void virtio_genirq_free_targets_locked(struct virtio_genirq *g)
{
	u32 i;

	if (g->targets) {
		for (i = 0; i < g->target_count; i++) {
			if (g->targets[i].requested)
				free_irq(g->targets[i].virq, &g->targets[i]);
		}
	}

	if (g->msi_pdev) {
		platform_device_msi_free_irqs_all(&g->msi_pdev->dev);
		platform_device_unregister(g->msi_pdev);
		g->msi_pdev = NULL;
	}
	virtio_genirq_unmap_msi(g);

	kfree(g->targets);
	g->targets = NULL;
	g->target_count = 0;
}

static int virtio_genirq_alloc_targets_locked(struct virtio_genirq *g,
					      u32 count)
{
	struct irq_domain *domain;
	u32 i;
	int ret;

	if (count > VIRTIO_GENIRQ_MAX_TARGETS)
		return -EINVAL;

	virtio_genirq_free_targets_locked(g);
	if (!count)
		return 0;

	domain = imsic_get_irqdomain();
	if (!domain)
		return -ENODEV;

	g->targets = kcalloc(count, sizeof(*g->targets), GFP_KERNEL);
	if (!g->targets)
		return -ENOMEM;
	ret = virtio_genirq_map_msi(g);
	if (ret)
		goto err_free_targets;

	g->msi_pdev = platform_device_alloc("virtio_genirq_msi",
					       PLATFORM_DEVID_AUTO);
	if (!g->msi_pdev) {
		ret = -ENOMEM;
		goto err_free_targets;
	}

	g->msi_pdev->dev.parent = &g->vdev->dev;
	g->msi_pdev->dev.msi.domain = domain;
	dev_set_drvdata(&g->msi_pdev->dev, g);

	ret = platform_device_add(g->msi_pdev);
	if (ret)
		goto err_put_platform;

	g->target_count = count;
	for (i = 0; i < count; i++) {
		g->targets[i].g = g;
		g->targets[i].virq = -1;
		g->targets[i].index = i;
		atomic64_set(&g->targets[i].actual, 0);
	}

	ret = platform_device_msi_init_and_alloc_irqs(&g->msi_pdev->dev,
							 count,
							 virtio_genirq_write_msi_msg);
	if (ret)
		goto err_unreg_platform;

	for (i = 0; i < count; i++) {
		struct msi_msg msg;

		g->targets[i].virq = msi_get_virq(&g->msi_pdev->dev, i);
		if (g->targets[i].virq <= 0) {
			ret = -ENODEV;
			goto err_free_irqs;
		}

		get_cached_msi_msg(g->targets[i].virq, &msg);
		virtio_genirq_write_msi_msg(irq_get_msi_desc(g->targets[i].virq),
					    &msg);

		ret = request_irq(g->targets[i].virq, virtio_genirq_msi_handler,
				  0, "virtio_genirq", &g->targets[i]);
		if (ret)
			goto err_free_irqs;
		g->targets[i].requested = true;
		if (g->targets[i].addr == DMA_MAPPING_ERROR) {
			ret = -EIO;
			goto err_free_irqs;
		}
	}

	return 0;

err_free_irqs:
	for (i = 0; i < count; i++) {
		if (g->targets[i].requested)
			free_irq(g->targets[i].virq, &g->targets[i]);
		g->targets[i].requested = false;
		g->targets[i].virq = -1;
	}
	platform_device_msi_free_irqs_all(&g->msi_pdev->dev);
err_unreg_platform:
	g->target_count = 0;
	platform_device_unregister(g->msi_pdev);
	g->msi_pdev = NULL;
	goto err_free_targets;
err_put_platform:
	platform_device_put(g->msi_pdev);
	g->msi_pdev = NULL;
err_free_targets:
	virtio_genirq_unmap_msi(g);
	kfree(g->targets);
	g->targets = NULL;
	return ret;
}

static void virtio_genirq_vq_done(struct virtqueue *vq)
{
	struct virtio_genirq_vq_cmd *cmd;
	unsigned int len;

	while ((cmd = virtqueue_get_buf(vq, &len))) {
		cmd->resp_len = len;
		complete(&cmd->done);
		virtio_genirq_cmd_put(cmd);
	}
}

static int virtio_genirq_send_request(struct virtio_genirq *g, const void *req,
				      u32 req_len, struct virtio_genirq_resp *resp,
				      u32 timeout_ms)
{
	struct virtio_genirq_vq_cmd *cmd;
	struct scatterlist out_sg, in_sg;
	struct scatterlist *sgs[] = { &out_sg, &in_sg };
	unsigned long timeout;
	int ret;

	cmd = kzalloc(struct_size(cmd, req, req_len), GFP_KERNEL);
	if (!cmd)
		return -ENOMEM;

	init_completion(&cmd->done);
	refcount_set(&cmd->refs, 2);
	memcpy(cmd->req, req, req_len);
	sg_init_one(&out_sg, cmd->req, req_len);
	sg_init_one(&in_sg, &cmd->resp, sizeof(cmd->resp));

	ret = virtqueue_add_sgs(g->vq, sgs, 1, 1, cmd, GFP_KERNEL);
	if (ret) {
		kfree(cmd);
		return ret;
	}

	virtqueue_kick(g->vq);
	timeout = msecs_to_jiffies(timeout_ms ?: 5000);
	if (!wait_for_completion_timeout(&cmd->done, timeout)) {
		ret = -ETIMEDOUT;
		goto out_put;
	}
	if (cmd->resp_len < sizeof(cmd->resp)) {
		ret = -EIO;
		goto out_put;
	}
	memcpy(resp, &cmd->resp, sizeof(*resp));
	ret = 0;

out_put:
	virtio_genirq_cmd_put(cmd);
	return ret;
}

int virtio_genirq_relay_submit(u64 mmio_base, const void *req, u32 req_len,
			       struct virtio_genirq_resp *resp,
			       unsigned int timeout_ms)
{
	struct virtio_genirq *g;
	int ret;

	might_sleep();
	if (!req || !resp || req_len < sizeof(struct virtio_genirq_req_hdr) ||
	    req_len > VIRTIO_GENIRQ_MAX_REQ_LEN)
		return -EINVAL;

	memset(resp, 0, sizeof(*resp));
	g = virtio_genirq_registry_get(mmio_base);
	if (!g)
		return -ENODEV;

	mutex_lock(&g->lock);
	if (g->dead || !g->vq) {
		ret = -ESHUTDOWN;
	} else {
		ret = virtio_genirq_send_request(
			g, req, req_len, resp,
			timeout_ms ?: VIRTIO_GENIRQ_RELAY_TIMEOUT_MS);
	}
	mutex_unlock(&g->lock);
	virtio_genirq_put(g);

	return ret;
}
EXPORT_SYMBOL_GPL(virtio_genirq_relay_submit);

static int virtio_genirq_submit_ops_locked(struct virtio_genirq *g,
					   const struct virtio_genirq_ioctl_op *in_ops,
					   u32 op_count, u32 timeout_ms)
{
	struct virtio_genirq_req_hdr *hdr;
	struct virtio_genirq_target *targets;
	struct virtio_genirq_op *ops;
	struct virtio_genirq_resp *resp;
	u32 req_len;
	u32 i;
	void *req;
	int ret;

	if (g->dead)
		return -ENODEV;
	if (!g->target_count || !g->targets)
		return -EINVAL;
	if (!g->vq)
		return -ENODEV;
	if (!op_count || op_count > VIRTIO_GENIRQ_MAX_OPS)
		return -EINVAL;

	req_len = sizeof(*hdr) + g->target_count * sizeof(*targets) +
		  op_count * sizeof(*ops);
	req = kzalloc(req_len, GFP_KERNEL);
	resp = kzalloc(sizeof(*resp), GFP_KERNEL);
	if (!req || !resp) {
		ret = -ENOMEM;
		goto out_free;
	}

	hdr = req;
	targets = req + sizeof(*hdr);
	ops = req + sizeof(*hdr) + g->target_count * sizeof(*targets);

	hdr->magic = cpu_to_le32(VIRTIO_GENIRQ_REQ_MAGIC);
	hdr->version = cpu_to_le16(VIRTIO_GENIRQ_VERSION);
	hdr->opcode = cpu_to_le16(VIRTIO_GENIRQ_CMD_RUN);
	hdr->target_count = cpu_to_le32(g->target_count);
	hdr->op_count = cpu_to_le32(op_count);
	hdr->seq = cpu_to_le64(++g->seq);

	for (i = 0; i < g->target_count; i++) {
		targets[i].addr = cpu_to_le64(g->targets[i].addr);
		targets[i].data = cpu_to_le32(g->targets[i].data);
	}

	for (i = 0; i < op_count; i++) {
		ops[i].type = cpu_to_le16(in_ops[i].type);
		ops[i].target = cpu_to_le16(in_ops[i].target);
		ops[i].count = cpu_to_le32(in_ops[i].count);
		ops[i].arg0 = cpu_to_le64(in_ops[i].arg0);
		ops[i].arg1 = cpu_to_le64(in_ops[i].arg1);
	}

	ret = virtio_genirq_send_request(g, req, req_len, resp, timeout_ms);
	g->last_ret = ret;
	if (!ret) {
		g->last_status = le32_to_cpu(resp->status);
		g->last_error_op = le32_to_cpu(resp->error_op);
		g->last_sends = le64_to_cpu(resp->sends);
		g->last_errors = le64_to_cpu(resp->errors);
	} else {
		g->last_status = VIRTIO_GENIRQ_STATUS_IOERR;
		g->last_error_op = U32_MAX;
	}

out_free:
	kfree(resp);
	kfree(req);
	return ret;
}

static int virtio_genirq_run_locked(struct virtio_genirq *g)
{
	struct virtio_genirq_ioctl_op op = {};

	if ((g->repeat ?: 1) > VIRTIO_GENIRQ_MAX_REPEAT)
		return -EINVAL;
	if (g->pattern == VIRTIO_GENIRQ_PATTERN_SAME &&
	    g->target >= g->target_count)
		return -EINVAL;

	switch (g->pattern) {
	case VIRTIO_GENIRQ_PATTERN_SAME:
		op.type = VIRTIO_GENIRQ_OP_SEND;
		op.target = g->target;
		op.count = g->repeat ?: 1;
		break;
	case VIRTIO_GENIRQ_PATTERN_RANGE:
		op.type = VIRTIO_GENIRQ_OP_SEND_RANGE;
		op.count = g->target_count;
		op.arg0 = g->repeat ?: 1;
		op.arg1 = 1;
		break;
	case VIRTIO_GENIRQ_PATTERN_RANDOM:
		op.type = VIRTIO_GENIRQ_OP_RANDOM;
		op.count = g->repeat ?: 1;
		op.arg0 = g->seed ?: 1;
		break;
	default:
		return -EINVAL;
	}

	return virtio_genirq_submit_ops_locked(g, &op, 1, g->timeout_ms);
}

static void virtio_genirq_clear_locked(struct virtio_genirq *g)
{
	u32 i;

	for (i = 0; i < g->target_count; i++) {
		atomic64_set(&g->targets[i].actual, 0);
	}
	g->last_ret = 0;
	g->last_status = 0;
	g->last_error_op = 0;
	g->last_sends = 0;
	g->last_errors = 0;
}

static int virtio_genirq_target_count_get(void *data, u64 *val)
{
	struct virtio_genirq *g = data;

	mutex_lock(&g->lock);
	*val = g->target_count;
	mutex_unlock(&g->lock);
	return 0;
}

static int virtio_genirq_target_count_set(void *data, u64 val)
{
	struct virtio_genirq *g = data;
	int ret;

	if (val > VIRTIO_GENIRQ_MAX_TARGETS)
		return -EINVAL;

	mutex_lock(&g->lock);
	ret = virtio_genirq_alloc_targets_locked(g, (u32)val);
	mutex_unlock(&g->lock);
	return ret;
}

DEFINE_DEBUGFS_ATTRIBUTE(virtio_genirq_target_count_fops,
				 virtio_genirq_target_count_get,
				 virtio_genirq_target_count_set, "%llu\n");

static ssize_t virtio_genirq_pattern_read(struct file *file, char __user *buf,
					  size_t len, loff_t *ppos)
{
	struct virtio_genirq *g = file->private_data;
	char tmp[16];
	int n;

	mutex_lock(&g->lock);
	n = scnprintf(tmp, sizeof(tmp), "%s\n",
		      virtio_genirq_pattern_name(g->pattern));
	mutex_unlock(&g->lock);
	return simple_read_from_buffer(buf, len, ppos, tmp, n);
}

static ssize_t virtio_genirq_pattern_write(struct file *file,
					   const char __user *buf, size_t len,
					   loff_t *ppos)
{
	struct virtio_genirq *g = file->private_data;
	char tmp[16];
	char *name;
	u32 pattern;

	if (len >= sizeof(tmp))
		return -EINVAL;
	if (copy_from_user(tmp, buf, len))
		return -EFAULT;
	tmp[len] = '\0';
	name = strim(tmp);

	if (!strcmp(name, "same"))
		pattern = VIRTIO_GENIRQ_PATTERN_SAME;
	else if (!strcmp(name, "range"))
		pattern = VIRTIO_GENIRQ_PATTERN_RANGE;
	else if (!strcmp(name, "random"))
		pattern = VIRTIO_GENIRQ_PATTERN_RANDOM;
	else
		return -EINVAL;

	mutex_lock(&g->lock);
	g->pattern = pattern;
	mutex_unlock(&g->lock);
	return len;
}

static const struct file_operations virtio_genirq_pattern_fops = {
	.open = simple_open,
	.read = virtio_genirq_pattern_read,
	.write = virtio_genirq_pattern_write,
	.llseek = default_llseek,
};

static ssize_t virtio_genirq_run_write(struct file *file,
				       const char __user *buf, size_t len,
				       loff_t *ppos)
{
	struct virtio_genirq *g = file->private_data;
	int ret;

	mutex_lock(&g->lock);
	ret = virtio_genirq_run_locked(g);
	mutex_unlock(&g->lock);
	return ret ? ret : len;
}

static const struct file_operations virtio_genirq_run_fops = {
	.open = simple_open,
	.write = virtio_genirq_run_write,
	.llseek = noop_llseek,
};

static ssize_t virtio_genirq_clear_write(struct file *file,
					 const char __user *buf, size_t len,
					 loff_t *ppos)
{
	struct virtio_genirq *g = file->private_data;

	mutex_lock(&g->lock);
	virtio_genirq_clear_locked(g);
	mutex_unlock(&g->lock);
	return len;
}

static const struct file_operations virtio_genirq_clear_fops = {
	.open = simple_open,
	.write = virtio_genirq_clear_write,
	.llseek = noop_llseek,
};

static bool virtio_genirq_op_valid(struct virtio_genirq *g,
				   const struct virtio_genirq_ioctl_op *op)
{
	u64 stride, last;

	switch (op->type) {
	case VIRTIO_GENIRQ_OP_SEND:
		if (op->target >= g->target_count)
			return false;
		return op->count <= VIRTIO_GENIRQ_MAX_REPEAT;
	case VIRTIO_GENIRQ_OP_SEND_RANGE:
		if (!op->count || op->target >= g->target_count)
			return false;
		if (op->arg0 > VIRTIO_GENIRQ_MAX_REPEAT)
			return false;
		stride = op->arg1 ?: 1;
		last = op->target + (u64)(op->count - 1) * stride;
		return last < g->target_count;
	case VIRTIO_GENIRQ_OP_DELAY_NS:
		return true;
	case VIRTIO_GENIRQ_OP_RANDOM:
		return op->count <= VIRTIO_GENIRQ_MAX_REPEAT;
	default:
		return false;
	}
}

static int virtio_genirq_ioctl_get_info(struct virtio_genirq *g,
					void __user *argp)
{
	struct virtio_genirq_ioctl_info info = {};
	int ret = 0;

	mutex_lock(&g->lock);
	if (g->dead) {
		ret = -ENODEV;
	} else {
		info.version = VIRTIO_GENIRQ_IOCTL_VERSION;
		info.max_targets = VIRTIO_GENIRQ_MAX_TARGETS;
		info.max_ops = VIRTIO_GENIRQ_MAX_OPS;
		info.max_repeat = VIRTIO_GENIRQ_MAX_REPEAT;
		info.target_count = g->target_count;
	}
	mutex_unlock(&g->lock);

	if (ret)
		return ret;
	return copy_to_user(argp, &info, sizeof(info)) ? -EFAULT : 0;
}

static int virtio_genirq_ioctl_set_targets(struct virtio_genirq *g,
					   void __user *argp)
{
	struct virtio_genirq_ioctl_set_targets set;
	int ret;

	if (copy_from_user(&set, argp, sizeof(set)))
		return -EFAULT;
	if (set.reserved)
		return -EINVAL;

	mutex_lock(&g->lock);
	ret = g->dead ? -ENODEV :
		virtio_genirq_alloc_targets_locked(g, set.count);
	mutex_unlock(&g->lock);

	return ret;
}

static int virtio_genirq_ioctl_get_targets(struct virtio_genirq *g,
					   void __user *argp)
{
	struct virtio_genirq_ioctl_targets *targets;
	u32 i;
	int ret = 0;

	targets = kzalloc(sizeof(*targets), GFP_KERNEL);
	if (!targets)
		return -ENOMEM;

	mutex_lock(&g->lock);
	if (g->dead) {
		ret = -ENODEV;
	} else {
		targets->count = g->target_count;
		for (i = 0; i < g->target_count; i++) {
			targets->targets[i].index = i;
			targets->targets[i].virq = g->targets[i].virq;
			targets->targets[i].addr = g->targets[i].addr;
			targets->targets[i].data = g->targets[i].data;
		}
	}
	mutex_unlock(&g->lock);

	if (!ret && copy_to_user(argp, targets, sizeof(*targets)))
		ret = -EFAULT;
	kfree(targets);
	return ret;
}

static int virtio_genirq_ioctl_clear(struct virtio_genirq_file *priv)
{
	struct virtio_genirq *g = priv->g;
	int ret = 0;

	mutex_lock(&g->lock);
	if (g->dead) {
		ret = -ENODEV;
	} else {
		virtio_genirq_clear_locked(g);
		priv->seen_seq = (u64)atomic64_read(&g->event_seq);
	}
	mutex_unlock(&g->lock);

	return ret;
}

static int virtio_genirq_ioctl_run(struct virtio_genirq *g, void __user *argp)
{
	struct virtio_genirq_ioctl_run *run;
	u32 i;
	int ret;

	run = memdup_user(argp, sizeof(*run));
	if (IS_ERR(run))
		return PTR_ERR(run);

	mutex_lock(&g->lock);
	if (g->dead) {
		ret = -ENODEV;
		goto out_unlock;
	}
	if (run->flags || run->target_count != g->target_count ||
	    !run->op_count || run->op_count > VIRTIO_GENIRQ_MAX_OPS) {
		ret = -EINVAL;
		goto out_unlock;
	}

	for (i = 0; i < run->op_count; i++) {
		if (!virtio_genirq_op_valid(g, &run->ops[i])) {
			ret = -EINVAL;
			goto out_unlock;
		}
	}

	ret = virtio_genirq_submit_ops_locked(g, run->ops, run->op_count,
					      run->timeout_ms);

out_unlock:
	mutex_unlock(&g->lock);
	kfree(run);
	return ret;
}

static int virtio_genirq_ioctl_get_counts(struct virtio_genirq_file *priv,
					  void __user *argp)
{
	struct virtio_genirq *g = priv->g;
	struct virtio_genirq_ioctl_counts *counts;
	u64 event_seq;
	u32 i;
	int ret = 0;

	counts = kzalloc(sizeof(*counts), GFP_KERNEL);
	if (!counts)
		return -ENOMEM;

	mutex_lock(&g->lock);
	if (g->dead) {
		ret = -ENODEV;
	} else {
		event_seq = (u64)atomic64_read(&g->event_seq);
		counts->target_count = g->target_count;
		counts->last_ret = g->last_ret;
		counts->last_status = g->last_status;
		counts->last_error_op = g->last_error_op;
		counts->last_sends = g->last_sends;
		counts->last_errors = g->last_errors;
		counts->seq = g->seq;
		counts->event_seq = event_seq;
		for (i = 0; i < g->target_count; i++) {
			counts->counts[i].index = i;
			counts->counts[i].actual =
				(u64)atomic64_read(&g->targets[i].actual);
		}
		priv->seen_seq = event_seq;
	}
	mutex_unlock(&g->lock);

	if (!ret && copy_to_user(argp, counts, sizeof(*counts)))
		ret = -EFAULT;
	kfree(counts);
	return ret;
}

static int virtio_genirq_chr_open(struct inode *inode, struct file *file)
{
	struct miscdevice *miscdev = file->private_data;
	struct virtio_genirq *g = container_of(miscdev, struct virtio_genirq,
					       miscdev);
	struct virtio_genirq_file *priv;
	int ret;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	mutex_lock(&g->lock);
	if (g->dead) {
		ret = -ENODEV;
	} else {
		kref_get(&g->kref);
		priv->g = g;
		priv->seen_seq = (u64)atomic64_read(&g->event_seq);
		ret = 0;
	}
	mutex_unlock(&g->lock);

	if (ret) {
		kfree(priv);
		return ret;
	}

	file->private_data = priv;
	return nonseekable_open(inode, file);
}

static int virtio_genirq_chr_release(struct inode *inode, struct file *file)
{
	struct virtio_genirq_file *priv = file->private_data;

	if (priv) {
		virtio_genirq_put(priv->g);
		kfree(priv);
	}

	return 0;
}

static __poll_t virtio_genirq_chr_poll(struct file *file, poll_table *wait)
{
	struct virtio_genirq_file *priv = file->private_data;
	struct virtio_genirq *g = priv->g;
	u64 event_seq;

	poll_wait(file, &g->waitq, wait);
	if (READ_ONCE(g->dead))
		return EPOLLHUP | EPOLLERR;

	event_seq = (u64)atomic64_read(&g->event_seq);
	if (event_seq != priv->seen_seq)
		return EPOLLIN | EPOLLRDNORM;

	return 0;
}

static long virtio_genirq_chr_ioctl(struct file *file, unsigned int cmd,
				    unsigned long arg)
{
	struct virtio_genirq_file *priv = file->private_data;
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case VIRTIO_GENIRQ_GET_INFO:
		return virtio_genirq_ioctl_get_info(priv->g, argp);
	case VIRTIO_GENIRQ_SET_TARGETS:
		return virtio_genirq_ioctl_set_targets(priv->g, argp);
	case VIRTIO_GENIRQ_GET_TARGETS:
		return virtio_genirq_ioctl_get_targets(priv->g, argp);
	case VIRTIO_GENIRQ_CLEAR:
		return virtio_genirq_ioctl_clear(priv);
	case VIRTIO_GENIRQ_RUN:
		return virtio_genirq_ioctl_run(priv->g, argp);
	case VIRTIO_GENIRQ_GET_COUNTS:
		return virtio_genirq_ioctl_get_counts(priv, argp);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations virtio_genirq_chr_fops = {
	.owner = THIS_MODULE,
	.open = virtio_genirq_chr_open,
	.release = virtio_genirq_chr_release,
	.poll = virtio_genirq_chr_poll,
	.unlocked_ioctl = virtio_genirq_chr_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.llseek = noop_llseek,
};

static int virtio_genirq_stats_show(struct seq_file *s, void *unused)
{
	struct virtio_genirq *g = s->private;
	u32 i;
	u64 total_actual = 0;

	mutex_lock(&g->lock);
	for (i = 0; i < g->target_count; i++) {
		u64 actual = (u64)atomic64_read(&g->targets[i].actual);

		total_actual += actual;
	}

	seq_printf(s,
		   "device=%s backend=virtqueue target_count=%u pattern=%s repeat=%u target=%u seed=%u timeout_ms=%u\n",
		   dev_name(&g->vdev->dev), g->target_count,
		   virtio_genirq_pattern_name(g->pattern), g->repeat,
		   g->target, g->seed, g->timeout_ms);
	seq_printf(s,
		   "last_ret=%d last_status=%u last_error_op=%u last_sends=%llu last_errors=%llu seq=%llu\n",
		   g->last_ret, g->last_status, g->last_error_op,
		   (unsigned long long)g->last_sends,
		   (unsigned long long)g->last_errors,
		   (unsigned long long)g->seq);
	seq_printf(s, "summary actual=%llu event_seq=%llu\n",
		   (unsigned long long)total_actual,
		   (unsigned long long)atomic64_read(&g->event_seq));

	for (i = 0; i < g->target_count; i++) {
		struct virtio_genirq_target_state *target = &g->targets[i];
		u64 actual = (u64)atomic64_read(&target->actual);

		seq_printf(s,
			   "target[%u] virq=%d addr=0x%llx data=%u actual=%llu\n",
			   i, target->virq,
			   (unsigned long long)target->addr, target->data,
			   (unsigned long long)actual);
	}
	mutex_unlock(&g->lock);

	return 0;
}

static int virtio_genirq_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, virtio_genirq_stats_show, inode->i_private);
}

static const struct file_operations virtio_genirq_stats_fops = {
	.open = virtio_genirq_stats_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
};

static void virtio_genirq_debugfs_create(struct virtio_genirq *g)
{
	g->debugfs_dir = debugfs_create_dir(dev_name(&g->vdev->dev),
						 virtio_genirq_debugfs_root);
	debugfs_create_file("target_count", 0600, g->debugfs_dir, g,
			    &virtio_genirq_target_count_fops);
	debugfs_create_file("pattern", 0600, g->debugfs_dir, g,
			    &virtio_genirq_pattern_fops);
	debugfs_create_u32("repeat", 0600, g->debugfs_dir, &g->repeat);
	debugfs_create_u32("target", 0600, g->debugfs_dir, &g->target);
	debugfs_create_u32("seed", 0600, g->debugfs_dir, &g->seed);
	debugfs_create_u32("timeout_ms", 0600, g->debugfs_dir, &g->timeout_ms);
	debugfs_create_file("run", 0200, g->debugfs_dir, g,
			    &virtio_genirq_run_fops);
	debugfs_create_file("clear", 0200, g->debugfs_dir, g,
			    &virtio_genirq_clear_fops);
	debugfs_create_file("stats", 0400, g->debugfs_dir, g,
			    &virtio_genirq_stats_fops);
}

static int virtio_genirq_chrdev_register(struct virtio_genirq *g)
{
	int ret;

	ret = ida_alloc(&virtio_genirq_ida, GFP_KERNEL);
	if (ret < 0)
		return ret;
	g->index = ret;

	g->miscdev.name = kasprintf(GFP_KERNEL, "virtio-genirq%d", g->index);
	if (!g->miscdev.name) {
		ret = -ENOMEM;
		goto err_ida;
	}

	g->miscdev.minor = MISC_DYNAMIC_MINOR;
	g->miscdev.fops = &virtio_genirq_chr_fops;
	g->miscdev.parent = &g->vdev->dev;
	g->miscdev.mode = 0600;

	ret = misc_register(&g->miscdev);
	if (ret)
		goto err_name;

	g->misc_registered = true;
	return 0;

err_name:
	kfree(g->miscdev.name);
	g->miscdev.name = NULL;
err_ida:
	ida_free(&virtio_genirq_ida, g->index);
	g->index = -1;
	return ret;
}

static void virtio_genirq_chrdev_unregister(struct virtio_genirq *g)
{
	if (!g->misc_registered)
		return;

	misc_deregister(&g->miscdev);
	g->misc_registered = false;
	ida_free(&virtio_genirq_ida, g->index);
	g->index = -1;
}

static void virtio_genirq_reset_vq(struct virtio_genirq *g)
{
	struct virtio_genirq_vq_cmd *cmd;

	if (!g->vq)
		return;

	virtio_reset_device(g->vdev);
	while ((cmd = virtqueue_detach_unused_buf(g->vq)))
		virtio_genirq_cmd_put(cmd);
	g->vdev->config->del_vqs(g->vdev);
	g->vq = NULL;
}

static int virtio_genirq_probe(struct virtio_device *vdev)
{
	struct virtio_genirq *g;
	int ret;

	g = kzalloc(sizeof(*g), GFP_KERNEL);
	if (!g)
		return -ENOMEM;

	g->vdev = vdev;
	g->index = -1;
	g->pattern = VIRTIO_GENIRQ_PATTERN_RANGE;
	g->repeat = 1;
	g->seed = 1;
	g->timeout_ms = 5000;
	g->last_status = VIRTIO_GENIRQ_STATUS_OK;
	mutex_init(&g->lock);
	kref_init(&g->kref);
	init_waitqueue_head(&g->waitq);
	INIT_LIST_HEAD(&g->registry_node);
	vdev->priv = g;

	g->vq = virtio_find_single_vq(vdev, virtio_genirq_vq_done, "cmd");
	if (IS_ERR(g->vq)) {
		ret = PTR_ERR(g->vq);
		goto err_put;
	}

	virtio_device_ready(vdev);

	ret = virtio_genirq_chrdev_register(g);
	if (ret)
		goto err_reset_vq;

	ret = virtio_genirq_registry_add(g);
	if (ret)
		goto err_chrdev;

	virtio_genirq_debugfs_create(g);
	dev_info(&vdev->dev, "virtio genirq ready at /dev/%s base=%pa\n",
		 g->miscdev.name, &g->mmio_base);

	return 0;

err_chrdev:
	virtio_genirq_chrdev_unregister(g);
err_reset_vq:
	virtio_genirq_reset_vq(g);
err_put:
	vdev->priv = NULL;
	virtio_genirq_put(g);
	return ret;
}

static void virtio_genirq_remove(struct virtio_device *vdev)
{
	struct virtio_genirq *g = vdev->priv;

	virtio_genirq_registry_remove(g);
	wake_up_interruptible_poll(&g->waitq, EPOLLHUP | EPOLLERR);
	debugfs_remove_recursive(g->debugfs_dir);
	virtio_genirq_chrdev_unregister(g);
	mutex_lock(&g->lock);
	virtio_genirq_free_targets_locked(g);
	virtio_genirq_reset_vq(g);
	mutex_unlock(&g->lock);
	vdev->priv = NULL;
	virtio_genirq_put(g);
}

static const struct virtio_device_id virtio_genirq_id_table[] = {
	{ VIRTIO_ID_GENIRQ, VIRTIO_DEV_ANY_ID },
	{ 0 },
};

static struct virtio_driver virtio_genirq_driver = {
	.driver.name = KBUILD_MODNAME,
	.id_table = virtio_genirq_id_table,
	.probe = virtio_genirq_probe,
	.remove = virtio_genirq_remove,
};

static int __init virtio_genirq_init(void)
{
	virtio_genirq_debugfs_root = debugfs_create_dir("virtio_genirq", NULL);
	return register_virtio_driver(&virtio_genirq_driver);
}

static void __exit virtio_genirq_exit(void)
{
	unregister_virtio_driver(&virtio_genirq_driver);
	debugfs_remove_recursive(virtio_genirq_debugfs_root);
	ida_destroy(&virtio_genirq_ida);
}

module_init(virtio_genirq_init);
module_exit(virtio_genirq_exit);
MODULE_DEVICE_TABLE(virtio, virtio_genirq_id_table);
MODULE_DESCRIPTION("Virtio generic IRQ/MSI stress test driver");
MODULE_LICENSE("GPL");
