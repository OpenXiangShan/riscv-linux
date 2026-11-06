#ifndef _UAPI_LINUX_VIRTIO_VIDEO_H
#define _UAPI_LINUX_VIRTIO_VIDEO_H

#include <linux/types.h>

#define VIRTIO_VIDEO_F_ENCODER 0
#define BOSC_VIDEO_CAPTURE_ID 0xff01
#define BOSC_VIDEO_TX_ID 0xff02
#define BOSC_VIDEO_VERSION 1
#define BOSC_VIDEO_TLV_FORMAT 0x80000001U
#define V4L2_CID_BOSC_VIDEO_SESSION 0x00982900U
#define VIRTIO_VIDEO_F_DECODER 1
#define VIRTIO_VIDEO_F_RESOURCE_GUEST_PAGES 2
#define VIRTIO_VIDEO_F_RESOURCE_NON_CONTIG 3

#define VIRTIO_VIDEO_CMD_DEVICE_QUERY_CAPS 0x100
#define VIRTIO_VIDEO_CMD_STREAM_OPEN 0x200
#define VIRTIO_VIDEO_CMD_STREAM_CLOSE 0x201
#define VIRTIO_VIDEO_CMD_STREAM_SET_PARAMS 0x202
#define VIRTIO_VIDEO_CMD_STREAM_GET_PARAMS 0x203
#define VIRTIO_VIDEO_CMD_STREAM_UNBLOCK 0x204
#define VIRTIO_VIDEO_CMD_STREAM_DRAIN 0x205
#define VIRTIO_VIDEO_CMD_STREAM_QUEUE_RESET 0x206
#define VIRTIO_VIDEO_CMD_STREAM_RESOURCE_QUEUE 0x207

#define VIRTIO_VIDEO_QUEUE_MAIN 0
#define VIRTIO_VIDEO_QUEUE_INPUT 1
#define VIRTIO_VIDEO_QUEUE_OUTPUT 2
#define VIRTIO_VIDEO_STREAM_ENCODER 1

#define VIRTIO_VIDEO_EVENT_ERROR (1U << 0)
#define VIRTIO_VIDEO_EVENT_STANDALONE (1U << 1)
#define VIRTIO_VIDEO_EVENT_CANCELED (1U << 2)
#define VIRTIO_VIDEO_EVENT_BLOCKED (1U << 3)

#define VIRTIO_VIDEO_TLV_CODED_SET 1
#define VIRTIO_VIDEO_TLV_RAW_SET 2
#define VIRTIO_VIDEO_TLV_LINK 3
#define VIRTIO_VIDEO_TLV_CODED_FORMAT 4
#define VIRTIO_VIDEO_TLV_RAW_FORMAT 5
#define VIRTIO_VIDEO_TLV_CODED_RESOURCES 6
#define VIRTIO_VIDEO_TLV_RAW_RESOURCES 7
#define VIRTIO_VIDEO_TLV_RESOURCE_GUEST_PAGES 8

#define VIRTIO_VIDEO_FLAG_KEY_FRAME (1U << 0)
#define VIRTIO_VIDEO_FLAG_P_FRAME (1U << 1)
#define VIRTIO_VIDEO_FLAG_B_FRAME (1U << 2)
#define VIRTIO_VIDEO_MAX_PLANES 8

struct virtio_video_config {
	__le32 max_streams;
	__le32 caps_length;
};

struct bosc_video_config {
	struct virtio_video_config video;
	__le32 version;
};

struct virtio_video_command {
	__le32 type;
	__le32 stream_id;
	__le32 queue_type;
	__le32 cookie;
};

struct virtio_video_event {
	__le32 type;
	__le32 stream_id;
	__le32 cookie;
	__le32 flags;
};

struct virtio_video_resource_queue {
	struct virtio_video_command header;
	__le32 resource_id;
	__le32 flags;
	__le64 timestamp;
	__le32 offsets[VIRTIO_VIDEO_MAX_PLANES];
	__le32 sizes[VIRTIO_VIDEO_MAX_PLANES];
};

struct virtio_video_resource_event {
	struct virtio_video_event header;
	__le32 flags;
	__u8 padding[4];
	__le64 timestamp;
	__le32 offsets[VIRTIO_VIDEO_MAX_PLANES];
	__le32 sizes[VIRTIO_VIDEO_MAX_PLANES];
};

struct virtio_video_tlv {
	__le32 type;
	__le32 length;
	__u8 value[];
};

#endif
