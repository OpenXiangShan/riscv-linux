#ifndef VIRTIO_VIDEO_TRANSPORT_H
#define VIRTIO_VIDEO_TRANSPORT_H

#include <linux/virtio.h>
#include <linux/virtio_video.h>

#define VV_MAX_COMMAND 4096U
#define VV_MAX_REPLY 512U
#define VV_MAX_REQUESTS 32U

struct vv_transport;

struct vv_transport *vv_transport_create(struct virtio_device *vdev);
void vv_transport_stop(struct vv_transport *transport, int error);
void vv_transport_destroy(struct vv_transport *transport);
void vv_transport_queue_enable(struct vv_transport *transport, u32 queue, bool enable);
int vv_transport_query_caps(struct vv_transport *transport, void *reply,
			    size_t length);
int vv_transport_call(struct vv_transport *transport, void *command,
		      size_t length, void *reply, size_t *reply_length);

#endif
