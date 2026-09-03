/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_VIRTIO_GENIRQ_H
#define _UAPI_LINUX_VIRTIO_GENIRQ_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define VIRTIO_GENIRQ_VERSION		1
#define VIRTIO_GENIRQ_QUEUE_SIZE	128
#define VIRTIO_GENIRQ_NUM_QUEUES	1
#define VIRTIO_GENIRQ_CMD_QUEUE		0
#define VIRTIO_GENIRQ_MAX_TARGETS	64
#define VIRTIO_GENIRQ_MAX_OPS		512
#define VIRTIO_GENIRQ_MAX_REPEAT	1000000U
#define VIRTIO_GENIRQ_REQ_MAGIC		0x51524947U

enum virtio_genirq_cmd {
	VIRTIO_GENIRQ_CMD_RUN = 1,
	VIRTIO_GENIRQ_CMD_GET_STATS = 2,
	VIRTIO_GENIRQ_CMD_RESET_STATS = 3,
};

enum virtio_genirq_op_type {
	VIRTIO_GENIRQ_OP_SEND = 1,
	VIRTIO_GENIRQ_OP_SEND_RANGE = 2,
	VIRTIO_GENIRQ_OP_DELAY_NS = 3,
	VIRTIO_GENIRQ_OP_RANDOM = 4,
};

enum virtio_genirq_status {
	VIRTIO_GENIRQ_STATUS_OK = 0,
	VIRTIO_GENIRQ_STATUS_INVALID = 1,
	VIRTIO_GENIRQ_STATUS_UNSUPPORTED = 2,
	VIRTIO_GENIRQ_STATUS_IOERR = 3,
};

#define VIRTIO_GENIRQ_RAW_F_DATA_INC	(1U << 0)
#define VIRTIO_GENIRQ_RAW_KICK_SEND	1U

struct virtio_genirq_config {
	__le32 version;
	__le32 max_targets;
	__le32 max_ops;
	__le32 max_repeat;
	__le64 total_sends;
	__le64 total_errors;
	__le32 raw_status;
	__le32 raw_flags;
	__le64 raw_addr;
	__le32 raw_data;
	__le32 raw_count;
	__le32 raw_stride;
	__le32 raw_kick;
} __attribute__((packed));

struct virtio_genirq_req_hdr {
	__le32 magic;
	__le16 version;
	__le16 opcode;
	__le32 flags;
	__le32 target_count;
	__le32 op_count;
	__le64 seq;
} __attribute__((packed));

struct virtio_genirq_target {
	__le64 addr;
	__le32 data;
	__le32 flags;
} __attribute__((packed));

struct virtio_genirq_op {
	__le16 type;
	__le16 target;
	__le32 count;
	__le64 arg0;
	__le64 arg1;
} __attribute__((packed));

struct virtio_genirq_resp {
	__le32 status;
	__le32 error_op;
	__le64 seq;
	__le64 sends;
	__le64 errors;
} __attribute__((packed));

#define VIRTIO_GENIRQ_IOCTL_VERSION	1

struct virtio_genirq_ioctl_info {
	__u32 version;
	__u32 max_targets;
	__u32 max_ops;
	__u32 max_repeat;
	__u32 target_count;
	__u32 reserved;
};

struct virtio_genirq_ioctl_set_targets {
	__u32 count;
	__u32 reserved;
};

struct virtio_genirq_ioctl_target {
	__u32 index;
	__s32 virq;
	__u64 addr;
	__u32 data;
	__u32 flags;
};

struct virtio_genirq_ioctl_targets {
	__u32 count;
	__u32 reserved;
	struct virtio_genirq_ioctl_target targets[VIRTIO_GENIRQ_MAX_TARGETS];
};

struct virtio_genirq_ioctl_op {
	__u16 type;
	__u16 target;
	__u32 count;
	__u64 arg0;
	__u64 arg1;
};

struct virtio_genirq_ioctl_run {
	__u32 target_count;
	__u32 op_count;
	__u32 timeout_ms;
	__u32 flags;
	struct virtio_genirq_ioctl_op ops[VIRTIO_GENIRQ_MAX_OPS];
};

struct virtio_genirq_ioctl_count {
	__u32 index;
	__u32 reserved;
	__u64 actual;
};

struct virtio_genirq_ioctl_counts {
	__u32 target_count;
	__u32 reserved;
	__s32 last_ret;
	__u32 last_status;
	__u32 last_error_op;
	__u32 reserved2;
	__u64 last_sends;
	__u64 last_errors;
	__u64 seq;
	__u64 event_seq;
	struct virtio_genirq_ioctl_count counts[VIRTIO_GENIRQ_MAX_TARGETS];
};

#define VIRTIO_GENIRQ_IOC_MAGIC		'G'

#define VIRTIO_GENIRQ_GET_INFO \
	_IOR(VIRTIO_GENIRQ_IOC_MAGIC, 0x00, struct virtio_genirq_ioctl_info)
#define VIRTIO_GENIRQ_SET_TARGETS \
	_IOW(VIRTIO_GENIRQ_IOC_MAGIC, 0x01, struct virtio_genirq_ioctl_set_targets)
#define VIRTIO_GENIRQ_GET_TARGETS \
	_IOR(VIRTIO_GENIRQ_IOC_MAGIC, 0x02, struct virtio_genirq_ioctl_targets)
#define VIRTIO_GENIRQ_CLEAR \
	_IO(VIRTIO_GENIRQ_IOC_MAGIC, 0x03)
#define VIRTIO_GENIRQ_RUN \
	_IOW(VIRTIO_GENIRQ_IOC_MAGIC, 0x04, struct virtio_genirq_ioctl_run)
#define VIRTIO_GENIRQ_GET_COUNTS \
	_IOR(VIRTIO_GENIRQ_IOC_MAGIC, 0x05, struct virtio_genirq_ioctl_counts)

#endif /* _UAPI_LINUX_VIRTIO_GENIRQ_H */
