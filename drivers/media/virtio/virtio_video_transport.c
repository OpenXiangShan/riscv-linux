#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/err.h>
#include <linux/jiffies.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/virtio_config.h>
#include <linux/workqueue.h>
#include "virtio_video_transport.h"

#define VV_EVENTS 16U
#define VV_TIMEOUT (10 * HZ)

struct vv_request {
	struct completion ack;
	struct completion event;
	u8 command[VV_MAX_COMMAND];
	u8 response[VV_MAX_REPLY];
	u8 result[VV_MAX_REPLY];
	size_t response_length;
	size_t result_length;
	u32 cookie;
	int error;
	bool used;
	bool query;
	bool received;
};

struct vv_event_buffer {
	u8 bytes[VV_MAX_REPLY];
};

struct vv_transport {
	struct virtio_device *vdev;
	struct virtqueue *commandq;
	struct virtqueue *eventq;
	struct vv_request *requests[VV_MAX_REQUESTS];
	struct vv_event_buffer events[VV_EVENTS];
	struct mutex stop_lock;
	spinlock_t lock;
	struct work_struct failure_work;
	u64 next_cookie;
	bool stopped;
	bool queue_enabled[2];
};

static void failed(struct work_struct *work)
{
	struct vv_transport *transport = container_of(work, struct vv_transport,
						    failure_work);

	vv_transport_stop(transport, -EPROTO);
}

static void command_done(struct virtqueue *queue)
{
	struct vv_transport *transport = queue->vdev->priv;
	struct vv_request *request;
	unsigned long flags;
	unsigned int length;

	spin_lock_irqsave(&transport->lock, flags);
	while ((request = virtqueue_get_buf(queue, &length))) {
		if (!request->used || (request->query &&
		    length > request->response_length)) {
			schedule_work(&transport->failure_work);
			continue;
		}
		if (request->query)
			request->result_length = length;
		complete(&request->ack);
	}
	spin_unlock_irqrestore(&transport->lock, flags);
}

static void event_done(struct virtqueue *queue)
{
	struct vv_transport *transport = queue->vdev->priv;
	struct vv_event_buffer *buffer;
	unsigned long flags;
	unsigned int length, index;
	bool kick = false;

	spin_lock_irqsave(&transport->lock, flags);
	while ((buffer = virtqueue_get_buf(queue, &length))) {
		struct virtio_video_event *event = (void *)buffer->bytes;
		struct vv_request *found = NULL;
		u32 event_flags;
		struct scatterlist entry;

		if (length < sizeof(*event) || length > sizeof(buffer->bytes))
			goto bad_event;
		event_flags = le32_to_cpu(event->flags);
		if (event_flags & ~(VIRTIO_VIDEO_EVENT_ERROR |
		    VIRTIO_VIDEO_EVENT_CANCELED | VIRTIO_VIDEO_EVENT_BLOCKED) ||
		    event->stream_id)
			goto bad_event;
		for (index = 0; index < VV_MAX_REQUESTS; index++) {
			struct vv_request *request = transport->requests[index];
			struct virtio_video_command *command = (void *)request->command;

			if (request->used && !request->query &&
			    request->cookie == le32_to_cpu(event->cookie) &&
			    command->type == event->type) {
				found = request;
				break;
			}
		}
		if (!found || found->received ||
		    (le32_to_cpu(event->type) == VIRTIO_VIDEO_CMD_STREAM_RESOURCE_QUEUE &&
		     length != sizeof(struct virtio_video_resource_event)))
			goto bad_event;
		memcpy(found->result, buffer->bytes, length);
		found->result_length = length;
		found->received = true;
		found->error = event_flags & VIRTIO_VIDEO_EVENT_CANCELED ? -ECANCELED :
			event_flags & VIRTIO_VIDEO_EVENT_ERROR ? -EIO : 0;
		complete(&found->event);
		if (!transport->stopped) {
			sg_init_one(&entry, buffer->bytes, sizeof(buffer->bytes));
			if (virtqueue_add_inbuf(queue, &entry, 1, buffer, GFP_ATOMIC))
				goto bad_event;
			kick = true;
		}
		continue;
bad_event:
		schedule_work(&transport->failure_work);
	}
	if (kick)
		virtqueue_kick(queue);
	spin_unlock_irqrestore(&transport->lock, flags);
}

void vv_transport_stop(struct vv_transport *transport, int error)
{
	unsigned long flags;
	unsigned int index;

	mutex_lock(&transport->stop_lock);
	if (transport->stopped)
		goto unlock;
	WRITE_ONCE(transport->stopped, true);
	virtio_reset_device(transport->vdev);
	virtio_synchronize_cbs(transport->vdev);
	spin_lock_irqsave(&transport->lock, flags);
	for (index = 0; index < VV_MAX_REQUESTS; index++) {
		struct vv_request *request = transport->requests[index];

		if (!request->used)
			continue;
		request->error = error;
		complete_all(&request->ack);
		complete_all(&request->event);
	}
	spin_unlock_irqrestore(&transport->lock, flags);
unlock:
	mutex_unlock(&transport->stop_lock);
}

static int call(struct vv_transport *transport, const void *bytes, size_t length,
		void *reply, size_t *reply_length, bool query)
{
	struct vv_request *request = NULL;
	struct scatterlist input, output, *entries[2] = { &input, &output };
	unsigned int index;
	unsigned long flags;
	int ret;

	if (!transport || !bytes || !reply || !reply_length ||
	    length > VV_MAX_COMMAND || length < (query ? 4 : 16) ||
	    !*reply_length || *reply_length > VV_MAX_REPLY)
		return -EINVAL;
	spin_lock_irqsave(&transport->lock, flags);
	if (transport->stopped || transport->next_cookie > U32_MAX) {
		ret = -ENODEV;
		goto unlock;
	}
	if (!query) {
		const struct virtio_video_command *command = bytes;
		u32 queue = le32_to_cpu(command->queue_type);

		if (le32_to_cpu(command->type) == VIRTIO_VIDEO_CMD_STREAM_RESOURCE_QUEUE &&
		    (queue < 1 || queue > 2 || !transport->queue_enabled[queue - 1])) {
			ret = -ECANCELED;
			goto unlock;
		}
	}
	for (index = 0; index < VV_MAX_REQUESTS; index++)
		if (!transport->requests[index]->used) {
			request = transport->requests[index];
			break;
		}
	if (!request) {
		ret = -EBUSY;
		goto unlock;
	}
	reinit_completion(&request->ack);
	reinit_completion(&request->event);
	request->used = true;
	request->query = query;
	request->received = false;
	request->error = 0;
	request->result_length = 0;
	request->cookie = transport->next_cookie++;
	memcpy(request->command, bytes, length);
	memset(request->response, 0, sizeof(request->response));
	request->response_length = *reply_length;
	if (!query)
		((struct virtio_video_command *)request->command)->cookie =
			cpu_to_le32(request->cookie);
	sg_init_one(&input, request->command, length);
	sg_init_one(&output, request->response, *reply_length);
	ret = virtqueue_add_sgs(transport->commandq, entries, 1, query ? 1 : 0,
				request, GFP_ATOMIC);
	if (ret) {
		request->used = false;
		goto unlock;
	}
	virtqueue_kick(transport->commandq);
	spin_unlock_irqrestore(&transport->lock, flags);
	if (!wait_for_completion_timeout(&request->ack, VV_TIMEOUT) ||
	    (!query && !wait_for_completion_timeout(&request->event, VV_TIMEOUT)))
		vv_transport_stop(transport, -ETIMEDOUT);
	spin_lock_irqsave(&transport->lock, flags);
	ret = request->error;
	if (!ret && request->result_length > *reply_length)
		ret = -EOVERFLOW;
	if (!ret) {
		*reply_length = request->result_length;
		memcpy(reply, query ? request->response : request->result, *reply_length);
	}
	request->used = false;
unlock:
	spin_unlock_irqrestore(&transport->lock, flags);
	return ret;
}

int vv_transport_call(struct vv_transport *transport, void *command,
		      size_t length, void *reply, size_t *reply_length)
{
	return call(transport, command, length, reply, reply_length, false);
}

void vv_transport_queue_enable(struct vv_transport *transport, u32 queue, bool enable)
{
	unsigned long flags;

	if (queue < 1 || queue > 2)
		return;
	spin_lock_irqsave(&transport->lock, flags);
	transport->queue_enabled[queue - 1] = enable;
	spin_unlock_irqrestore(&transport->lock, flags);
}

int vv_transport_query_caps(struct vv_transport *transport, void *reply, size_t length)
{
	__le32 query = cpu_to_le32(VIRTIO_VIDEO_CMD_DEVICE_QUERY_CAPS);
	size_t actual = length;
	int ret = call(transport, &query, sizeof(query), reply, &actual, true);

	return ret ? ret : actual == length ? 0 : -EPROTO;
}

void vv_transport_destroy(struct vv_transport *transport)
{
	unsigned int index;

	if (!transport)
		return;
	vv_transport_stop(transport, -ENODEV);
	cancel_work_sync(&transport->failure_work);
	transport->vdev->config->del_vqs(transport->vdev);
	transport->vdev->priv = NULL;
	for (index = 0; index < VV_MAX_REQUESTS; index++)
		kfree(transport->requests[index]);
	kfree(transport);
}

struct vv_transport *vv_transport_create(struct virtio_device *vdev)
{
	struct virtqueue_info info[] = {
		{ "command", command_done }, { "event", event_done },
	};
	struct virtqueue *queues[2];
	struct vv_transport *transport;
	unsigned int index;
	int ret = -ENOMEM;

	transport = kzalloc(sizeof(*transport), GFP_KERNEL);
	if (!transport)
		return ERR_PTR(-ENOMEM);
	transport->vdev = vdev;
	spin_lock_init(&transport->lock);
	mutex_init(&transport->stop_lock);
	INIT_WORK(&transport->failure_work, failed);
	for (index = 0; index < VV_MAX_REQUESTS; index++) {
		transport->requests[index] = kzalloc(sizeof(struct vv_request), GFP_KERNEL);
		if (!transport->requests[index])
			goto free_requests;
		init_completion(&transport->requests[index]->ack);
		init_completion(&transport->requests[index]->event);
	}
	vdev->priv = transport;
	ret = virtio_find_vqs(vdev, 2, queues, info, NULL);
	if (ret)
		goto free_requests;
	transport->commandq = queues[0];
	transport->eventq = queues[1];
	for (index = 0; index < VV_EVENTS; index++) {
		struct scatterlist entry;

		sg_init_one(&entry, transport->events[index].bytes, VV_MAX_REPLY);
		ret = virtqueue_add_inbuf(transport->eventq, &entry, 1,
					&transport->events[index], GFP_KERNEL);
		if (ret) {
			vdev->config->del_vqs(vdev);
			goto free_requests;
		}
	}
	virtio_device_ready(vdev);
	virtqueue_kick(transport->eventq);
	return transport;
free_requests:
	for (index = 0; index < VV_MAX_REQUESTS; index++)
		kfree(transport->requests[index]);
	vdev->priv = NULL;
	kfree(transport);
	return ERR_PTR(ret);
}
