#include <linux/dma-mapping.h>
#include <linux/module.h>
#include <linux/poll.h>
#include <linux/property.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <linux/virtio_config.h>
#include <linux/workqueue.h>
#include <media/v4l2-device.h>
#include <media/v4l2-fh.h>
#include <media/v4l2-ctrls.h>
#include <media/v4l2-ioctl.h>
#include <media/videobuf2-dma-sg.h>
#include "virtio_video_transport.h"

#define VV_SIZE_LIMIT (2U * 1024U * 1024U)
#define VV_SG_LIMIT 64U

struct vv_context;

struct vv_device {
	struct virtio_device *vdev;
	struct vv_transport *transport;
	struct v4l2_device v4l2;
	struct video_device *video;
	struct mutex lock;
	struct vv_context *context;
	bool removed;
	u32 profile;
	const char *endpoint;
};

struct vv_context {
	struct v4l2_fh fh;
	struct v4l2_ctrl_handler controls;
	struct vv_device *device;
	struct vb2_queue queues[2];
	struct workqueue_struct *workers;
	u32 width, height;
	u32 fourcc, session;
	atomic_t sequence[2];
};

struct vv_buffer {
	struct vb2_v4l2_buffer vb;
	struct work_struct work;
	bool initialized;
};

static struct vv_context *context_of(struct file *file)
{
	return container_of(file_to_v4l2_fh(file), struct vv_context, fh);
}

static int queue_index(u32 type)
{
	if (type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE)
		return 0;
	if (type == V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE)
		return 1;
	return -EINVAL;
}

static struct vb2_queue *queue_of(struct vv_context *context, u32 type)
{
	int index = queue_index(type);

	if ((context->device->profile == 1 && index != 1) ||
	    (context->device->profile == 2 && index != 0))
		return NULL;
	return index < 0 ? NULL : &context->queues[index];
}

static size_t frame_size(struct vv_context *context, unsigned int queue)
{
	if (context->device->profile)
		return context->fourcc == V4L2_PIX_FMT_VP8 ? VV_SIZE_LIMIT :
			PAGE_ALIGN(context->width * context->height *
			(context->fourcc == V4L2_PIX_FMT_YUYV ? 4 : 3) / 2);
	return queue ? VV_SIZE_LIMIT : PAGE_ALIGN(context->width * context->height * 3 / 2);
}

static void header(void *bytes, u32 type, u32 queue)
{
	struct virtio_video_command *command = bytes;

	command->type = cpu_to_le32(type);
	command->stream_id = 0;
	command->queue_type = cpu_to_le32(queue);
	command->cookie = 0;
}

static int control(struct vv_device *device, u32 type, u32 queue, u32 value)
{
	u8 bytes[20] = { 0 }, reply[VV_MAX_REPLY];
	size_t length = sizeof(reply);
	size_t command_length = type == VIRTIO_VIDEO_CMD_STREAM_OPEN ||
		type == VIRTIO_VIDEO_CMD_STREAM_QUEUE_RESET ? 20 : 16;

	if (device->removed)
		return -ENODEV;
	header(bytes, type, queue);
	put_unaligned_le32(value, bytes + 16);
	return vv_transport_call(device->transport, bytes, command_length, reply, &length);
}

static int set_format(struct vv_context *context)
{
	u8 bytes[68] = { 0 }, reply[VV_MAX_REPLY];
	size_t length = sizeof(reply);
	int ret;

	header(bytes, VIRTIO_VIDEO_CMD_STREAM_SET_PARAMS, 0);
	if (context->device->profile) {
		put_unaligned_le32(BOSC_VIDEO_TLV_FORMAT, bytes + 16);
		put_unaligned_le32(24, bytes + 20);
		put_unaligned_le32(context->fourcc == V4L2_PIX_FMT_NV12 ? 1 :
			context->fourcc == V4L2_PIX_FMT_VP8 ? 2 : 3, bytes + 24);
		put_unaligned_le32(context->width, bytes + 28);
		put_unaligned_le32(context->height, bytes + 32);
		put_unaligned_le32(context->session, bytes + 36);
		put_unaligned_le32(BOSC_VIDEO_VERSION, bytes + 40);
		ret = vv_transport_call(context->device->transport, bytes, 48, reply, &length);
		if (!ret && (length != 48 || memcmp(bytes + 16, reply + 16, 32)))
			ret = -EPROTO;
		return ret;
	}
	put_unaligned_le32(VIRTIO_VIDEO_TLV_RAW_SET, bytes + 16);
	put_unaligned_le32(44, bytes + 20);
	put_unaligned_le32(VIRTIO_VIDEO_TLV_RAW_FORMAT, bytes + 24);
	put_unaligned_le32(36, bytes + 28);
	put_unaligned_le32(1, bytes + 32);
	put_unaligned_le32(V4L2_PIX_FMT_NV12, bytes + 36);
	put_unaligned_le32(context->width, bytes + 48);
	put_unaligned_le32(context->height, bytes + 52);
	put_unaligned_le32(1, bytes + 56);
	put_unaligned_le32(1, bytes + 60);
	put_unaligned_le32(1, bytes + 64);
	ret = vv_transport_call(context->device->transport, bytes, sizeof(bytes), reply, &length);
	if (!ret && (length != 68 || get_unaligned_le32(reply + 24) !=
	    VIRTIO_VIDEO_TLV_RAW_FORMAT || get_unaligned_le32(reply + 48) != context->width ||
	    get_unaligned_le32(reply + 52) != context->height))
		ret = -EPROTO;
	return ret;
}

static int attach_buffer(struct vv_context *context, struct vb2_buffer *buffer)
{
	struct sg_table *table = vb2_dma_sg_plane_desc(buffer, 0);
	struct scatterlist *segment;
	u8 bytes[32 + 40 + 16 * VV_SG_LIMIT] = { 0 }, reply[VV_MAX_REPLY];
	size_t length = sizeof(reply), capacity = 0;
	unsigned int index, count = 0;
	int queue = queue_index(buffer->type);

	if (!table || table->nents > VV_SG_LIMIT)
		return -E2BIG;
	header(bytes, VIRTIO_VIDEO_CMD_STREAM_SET_PARAMS, 0);
	put_unaligned_le32(queue ? VIRTIO_VIDEO_TLV_CODED_SET :
			   VIRTIO_VIDEO_TLV_RAW_SET, bytes + 16);
	put_unaligned_le32(VIRTIO_VIDEO_TLV_RESOURCE_GUEST_PAGES, bytes + 24);
	put_unaligned_le32(buffer->index, bytes + 32);
	for_each_sgtable_dma_sg(table, segment, index) {
		dma_addr_t address = sg_dma_address(segment);
		u32 size = sg_dma_len(segment);

		if (!IS_ALIGNED(address, 4096) || !IS_ALIGNED(size, 4096) ||
		    !size || size > VV_SIZE_LIMIT - capacity)
			return -EINVAL;
		put_unaligned_le64(address, bytes + 72 + count * 16);
		put_unaligned_le32(size, bytes + 80 + count * 16);
		capacity += size;
		count++;
	}
	if (capacity < frame_size(context, queue))
		return -ENOSPC;
	put_unaligned_le32(count, bytes + 40);
	put_unaligned_le32(40 + count * 16, bytes + 28);
	put_unaligned_le32(48 + count * 16, bytes + 20);
	return vv_transport_call(context->device->transport, bytes, 72 + count * 16,
				 reply, &length);
}

static void buffer_work(struct work_struct *work)
{
	struct vv_buffer *buffer = container_of(work, struct vv_buffer, work);
	struct vb2_buffer *vb = &buffer->vb.vb2_buf;
	struct vv_context *context = vb2_get_drv_priv(vb->vb2_queue);
	struct virtio_video_resource_queue request = { 0 };
	struct virtio_video_resource_event reply;
	size_t length = sizeof(reply);
	u32 size, flags;
	int queue = queue_index(vb->type);
	int ret;

	ret = attach_buffer(context, vb);
	if (ret)
		goto done;
	header(&request, VIRTIO_VIDEO_CMD_STREAM_RESOURCE_QUEUE, queue + 1);
	request.resource_id = cpu_to_le32(vb->index);
	request.timestamp = cpu_to_le64(vb->timestamp);
	if (!queue && context->device->profile) {
		request.sizes[0] = cpu_to_le32(vb2_get_plane_payload(vb, 0));
	} else if (!queue) {
		u32 luma = context->width * context->height;

		request.offsets[1] = cpu_to_le32(luma);
		request.sizes[0] = cpu_to_le32(luma);
		request.sizes[1] = cpu_to_le32(luma / 2);
	}
	ret = vv_transport_call(context->device->transport, &request, sizeof(request),
				 &reply, &length);
	if (ret)
		goto done;
	if (length != sizeof(reply)) {
		ret = -EPROTO;
		goto done;
	}
	if (queue) {
		size = le32_to_cpu(reply.sizes[0]);
		flags = le32_to_cpu(reply.flags);
		if (!size || size > vb2_plane_size(vb, 0) ||
		    (context->device->profile ? flags != 0 :
		     (flags != VIRTIO_VIDEO_FLAG_KEY_FRAME && flags != VIRTIO_VIDEO_FLAG_P_FRAME &&
		      flags != VIRTIO_VIDEO_FLAG_B_FRAME))) {
			ret = -EPROTO;
			goto done;
		}
		vb2_set_plane_payload(vb, 0, size);
		vb->timestamp = le64_to_cpu(reply.timestamp);
		buffer->vb.flags = context->device->profile ? 0 : flags == VIRTIO_VIDEO_FLAG_KEY_FRAME ? V4L2_BUF_FLAG_KEYFRAME :
			flags == VIRTIO_VIDEO_FLAG_P_FRAME ? V4L2_BUF_FLAG_PFRAME : V4L2_BUF_FLAG_BFRAME;
	}
	buffer->vb.sequence = atomic_inc_return(&context->sequence[queue]) - 1;
	buffer->vb.field = V4L2_FIELD_NONE;
done:
	if (ret) {
		dev_err_ratelimited(&context->device->vdev->dev,
				    "queue %d buffer %u failed: %d\n", queue, vb->index, ret);
		vb2_set_plane_payload(vb, 0, 0);
	}
	vb2_buffer_done(vb, ret ? VB2_BUF_STATE_ERROR : VB2_BUF_STATE_DONE);
}

static int queue_setup(struct vb2_queue *queue, unsigned int *count,
	unsigned int *planes, unsigned int sizes[], struct device *devices[])
{
	struct vv_context *context = vb2_get_drv_priv(queue);
	size_t size = frame_size(context, queue_index(queue->type));

	*count = clamp_t(unsigned int, *count, 1, 3);
	if (*planes)
		return *planes == 1 && sizes[0] >= size ? 0 : -EINVAL;
	*planes = 1;
	sizes[0] = size;
	return 0;
}

static int buffer_init(struct vb2_buffer *buffer)
{
	struct vv_buffer *video = container_of(to_vb2_v4l2_buffer(buffer), struct vv_buffer, vb);

	INIT_WORK(&video->work, buffer_work);
	video->initialized = true;
	return 0;
}

static void buffer_cleanup(struct vb2_buffer *buffer)
{
	struct vv_buffer *video = container_of(to_vb2_v4l2_buffer(buffer), struct vv_buffer, vb);

	cancel_work_sync(&video->work);
}

static int buffer_prepare(struct vb2_buffer *buffer)
{
	struct vv_context *context = vb2_get_drv_priv(buffer->vb2_queue);
	int queue = queue_index(buffer->type);

	if (buffer->index >= 3 || vb2_plane_size(buffer, 0) < frame_size(context, queue))
		return -EINVAL;
	if (!queue) {
		u32 size = vb2_get_plane_payload(buffer, 0);

		if (!size || (context->device->profile ?
		    (context->fourcc == V4L2_PIX_FMT_YUYV && size != context->width * context->height * 2) :
		    size != context->width * context->height * 3 / 2))
			return -EINVAL;
	}
	return 0;
}

static void buffer_queue(struct vb2_buffer *buffer)
{
	struct vv_context *context = vb2_get_drv_priv(buffer->vb2_queue);
	struct vv_buffer *video = container_of(to_vb2_v4l2_buffer(buffer), struct vv_buffer, vb);

	queue_work(context->workers, &video->work);
}

static void stop_streaming(struct vb2_queue *queue)
{
	struct vv_context *context = vb2_get_drv_priv(queue);
	u32 number = queue_index(queue->type) + 1;
	unsigned int index;
	int ret;

	if (!context->device->removed) {
		vv_transport_queue_enable(context->device->transport, number, false);
		ret = control(context->device, VIRTIO_VIDEO_CMD_STREAM_QUEUE_RESET, 0, number);
		if (ret)
			vv_transport_stop(context->device->transport, ret);
	}
	for (index = 0; index < 3; index++) {
		struct vb2_buffer *buffer = vb2_get_buffer(queue, index);
		struct vv_buffer *video;

		if (!buffer)
			continue;
		video = container_of(to_vb2_v4l2_buffer(buffer), struct vv_buffer, vb);
		if (video->initialized)
			flush_work(&video->work);
	}
}

static const struct vb2_ops queue_ops = {
	.queue_setup = queue_setup, .buf_init = buffer_init,
	.buf_cleanup = buffer_cleanup, .buf_prepare = buffer_prepare,
	.buf_queue = buffer_queue, .stop_streaming = stop_streaming,
	.wait_prepare = vb2_ops_wait_prepare, .wait_finish = vb2_ops_wait_finish,
};

static int querycap(struct file *file, void *priv, struct v4l2_capability *cap)
{
	struct vv_context *context = context_of(file);

	strscpy(cap->driver, "virtio-video", sizeof(cap->driver));
	strscpy(cap->card, context->device->endpoint, sizeof(cap->card));
	snprintf(cap->bus_info, sizeof(cap->bus_info), "virtio:%s",
		 dev_name(&context->device->vdev->dev));
	return 0;
}

static int enum_format(struct file *file, void *priv, struct v4l2_fmtdesc *format)
{
	struct vv_context *context = context_of(file);
	int queue = queue_index(format->type);

	if (!queue_of(context, format->type) || format->index > !!context->device->profile)
		return -EINVAL;
	format->pixelformat = context->device->profile ?
		(format->index ? V4L2_PIX_FMT_YUYV : queue ? V4L2_PIX_FMT_NV12 : V4L2_PIX_FMT_VP8) :
		queue ? V4L2_PIX_FMT_VP8 : V4L2_PIX_FMT_NV12;
	return 0;
}

static int try_format(struct file *file, void *priv, struct v4l2_format *format)
{
	struct v4l2_pix_format_mplane *pixels = &format->fmt.pix_mp;
	struct vv_context *context = context_of(file);
	int queue = queue_index(format->type);

	if (!queue_of(context, format->type))
		return -EINVAL;
	if (pixels->width != 640 || pixels->height != 480) {
		pixels->width = 320;
		pixels->height = 240;
	}
	if (context->device->profile)
		pixels->pixelformat = pixels->pixelformat == V4L2_PIX_FMT_YUYV ? V4L2_PIX_FMT_YUYV :
			queue ? V4L2_PIX_FMT_NV12 : V4L2_PIX_FMT_VP8;
	else
		pixels->pixelformat = queue ? V4L2_PIX_FMT_VP8 : V4L2_PIX_FMT_NV12;
	pixels->field = V4L2_FIELD_NONE;
	pixels->num_planes = 1;
	pixels->colorspace = V4L2_COLORSPACE_SMPTE170M;
	pixels->plane_fmt[0].bytesperline = pixels->pixelformat == V4L2_PIX_FMT_VP8 ? 0 :
		pixels->width * (pixels->pixelformat == V4L2_PIX_FMT_YUYV ? 2 : 1);
	pixels->plane_fmt[0].sizeimage = pixels->pixelformat == V4L2_PIX_FMT_VP8 ? VV_SIZE_LIMIT :
		PAGE_ALIGN(pixels->width * pixels->height * (pixels->pixelformat == V4L2_PIX_FMT_YUYV ? 4 : 3) / 2);
	return 0;
}

static int get_format(struct file *file, void *priv, struct v4l2_format *format)
{
	struct vv_context *context = context_of(file);

	memset(&format->fmt.pix_mp, 0, sizeof(format->fmt.pix_mp));
	format->fmt.pix_mp.width = context->width;
	format->fmt.pix_mp.height = context->height;
	format->fmt.pix_mp.pixelformat = context->fourcc;
	return try_format(file, priv, format);
}

static int set_format_ioctl(struct file *file, void *priv, struct v4l2_format *format)
{
	struct vv_context *context = context_of(file);
	u32 width = context->width, height = context->height, fourcc = context->fourcc;
	int ret;

	if (vb2_is_busy(&context->queues[0]) || vb2_is_busy(&context->queues[1]))
		return -EBUSY;
	ret = try_format(file, priv, format);
	if (ret)
		return ret;
	context->width = format->fmt.pix_mp.width;
	context->height = format->fmt.pix_mp.height;
	context->fourcc = format->fmt.pix_mp.pixelformat;
	ret = set_format(context);
	if (ret) {
		context->width = width;
		context->height = height;
		context->fourcc = fourcc;
	}
	return ret;
}

static int reqbufs(struct file *file, void *priv, struct v4l2_requestbuffers *request)
{
	struct vv_context *context = context_of(file);
	struct vb2_queue *queue = queue_of(context, request->type);
	u8 bytes[36] = { 0 }, reply[VV_MAX_REPLY];
	size_t length = sizeof(reply);
	int number = queue_index(request->type);
	int ret;

	if (!queue)
		return -EINVAL;
	ret = vb2_reqbufs(queue, request);
	if (ret)
		return ret;
	header(bytes, VIRTIO_VIDEO_CMD_STREAM_SET_PARAMS, 0);
	put_unaligned_le32(number ? VIRTIO_VIDEO_TLV_CODED_SET : VIRTIO_VIDEO_TLV_RAW_SET, bytes + 16);
	put_unaligned_le32(12, bytes + 20);
	put_unaligned_le32(number ? VIRTIO_VIDEO_TLV_CODED_RESOURCES : VIRTIO_VIDEO_TLV_RAW_RESOURCES, bytes + 24);
	put_unaligned_le32(4, bytes + 28);
	put_unaligned_le32(request->count, bytes + 32);
	return vv_transport_call(context->device->transport, bytes, sizeof(bytes), reply, &length);
}

static int querybuf(struct file *file, void *priv, struct v4l2_buffer *buffer)
{
	struct vb2_queue *queue = queue_of(context_of(file), buffer->type);

	return queue ? vb2_querybuf(queue, buffer) : -EINVAL;
}

static int qbuf(struct file *file, void *priv, struct v4l2_buffer *buffer)
{
	struct vb2_queue *queue = queue_of(context_of(file), buffer->type);

	return queue ? vb2_qbuf(queue, NULL, buffer) : -EINVAL;
}

static int dqbuf(struct file *file, void *priv, struct v4l2_buffer *buffer)
{
	struct vb2_queue *queue = queue_of(context_of(file), buffer->type);

	return queue ? vb2_dqbuf(queue, buffer, file->f_flags & O_NONBLOCK) : -EINVAL;
}

static int streamon(struct file *file, void *priv, enum v4l2_buf_type type)
{
	struct vv_context *context = context_of(file);
	struct vb2_queue *queue = queue_of(context, type);
	int ret;

	if (!queue)
		return -EINVAL;
	vv_transport_queue_enable(context->device->transport, queue_index(type) + 1, true);
	ret = vb2_streamon(queue, type);
	if (ret)
		vv_transport_queue_enable(context->device->transport, queue_index(type) + 1, false);
	return ret;
}

static int streamoff(struct file *file, void *priv, enum v4l2_buf_type type)
{
	struct vb2_queue *queue = queue_of(context_of(file), type);

	return queue ? vb2_streamoff(queue, type) : -EINVAL;
}

static int encoder_command(struct file *file, void *priv, struct v4l2_encoder_cmd *command)
{
	struct vv_context *context = context_of(file);

	if (command->cmd != V4L2_ENC_CMD_STOP || command->flags)
		return -EINVAL;
	return control(context->device, VIRTIO_VIDEO_CMD_STREAM_DRAIN, 1, 0);
}

static int set_control(struct v4l2_ctrl *control)
{
	struct vv_context *context = container_of(control->handler, struct vv_context, controls);
	u32 previous = context->session;
	int ret;

	if (!context->device->profile || control->id != V4L2_CID_BOSC_VIDEO_SESSION ||
	    control->val <= 0)
		return -EINVAL;
	if (vb2_is_busy(&context->queues[0]) || vb2_is_busy(&context->queues[1]))
		return -EBUSY;
	context->session = control->val;
	ret = set_format(context);
	if (ret)
		context->session = previous;
	return ret;
}

static const struct v4l2_ctrl_ops control_ops = { .s_ctrl = set_control };
static const struct v4l2_ctrl_config session_control = {
	.ops = &control_ops, .id = V4L2_CID_BOSC_VIDEO_SESSION,
	.name = "BOSC video session", .type = V4L2_CTRL_TYPE_INTEGER,
	.min = 1, .max = INT_MAX, .step = 1, .def = 1,
};

static const struct v4l2_ioctl_ops ioctl_ops = {
	.vidioc_querycap = querycap,
	.vidioc_enum_fmt_vid_cap = enum_format, .vidioc_enum_fmt_vid_out = enum_format,
	.vidioc_g_fmt_vid_cap_mplane = get_format, .vidioc_g_fmt_vid_out_mplane = get_format,
	.vidioc_try_fmt_vid_cap_mplane = try_format, .vidioc_try_fmt_vid_out_mplane = try_format,
	.vidioc_s_fmt_vid_cap_mplane = set_format_ioctl, .vidioc_s_fmt_vid_out_mplane = set_format_ioctl,
	.vidioc_reqbufs = reqbufs, .vidioc_querybuf = querybuf,
	.vidioc_qbuf = qbuf, .vidioc_dqbuf = dqbuf,
	.vidioc_streamon = streamon, .vidioc_streamoff = streamoff,
	.vidioc_encoder_cmd = encoder_command,
};

static int open_file(struct file *file)
{
	struct vv_device *device = video_drvdata(file);
	struct vv_context *context;
	unsigned int index;
	int ret;

	mutex_lock(&device->lock);
	if (device->removed || device->context) {
		ret = device->removed ? -ENODEV : -EBUSY;
		goto unlock;
	}
	context = kzalloc(sizeof(*context), GFP_KERNEL);
	if (!context) {
		ret = -ENOMEM;
		goto unlock;
	}
	context->device = device;
	context->width = 320;
	context->height = 240;
	context->session = 1;
	context->fourcc = device->profile == 2 ? V4L2_PIX_FMT_VP8 : V4L2_PIX_FMT_NV12;
	atomic_set(&context->sequence[0], 0);
	atomic_set(&context->sequence[1], 0);
	context->workers = alloc_workqueue("virtio-video", WQ_UNBOUND | WQ_MEM_RECLAIM, 6);
	if (!context->workers) {
		ret = -ENOMEM;
		goto free_context;
	}
	for (index = 0; index < 2; index++) {
		struct vb2_queue *queue = &context->queues[index];

		queue->type = index ? V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE :
			V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
		queue->io_modes = VB2_DMABUF;
		queue->drv_priv = context;
		queue->buf_struct_size = sizeof(struct vv_buffer);
		queue->ops = &queue_ops;
		queue->mem_ops = &vb2_dma_sg_memops;
		queue->timestamp_flags = V4L2_BUF_FLAG_TIMESTAMP_COPY;
		queue->lock = &device->lock;
		queue->dev = device->vdev->dev.parent;
		ret = vb2_queue_init(queue);
		if (ret)
			goto release_queues;
	}
	ret = control(device, VIRTIO_VIDEO_CMD_STREAM_OPEN, 0, VIRTIO_VIDEO_STREAM_ENCODER);
	if (ret)
		goto release_queues;
	if (device->profile) {
		ret = set_format(context);
		if (ret) {
			control(device, VIRTIO_VIDEO_CMD_STREAM_CLOSE, 0, 0);
			goto release_queues;
		}
	}
	v4l2_fh_init(&context->fh, device->video);
	v4l2_ctrl_handler_init(&context->controls, 1);
	if (device->profile)
		v4l2_ctrl_new_custom(&context->controls, &session_control, NULL);
	if (context->controls.error) {
		ret = context->controls.error;
		v4l2_ctrl_handler_free(&context->controls);
		v4l2_fh_exit(&context->fh);
		control(device, VIRTIO_VIDEO_CMD_STREAM_CLOSE, 0, 0);
		goto release_queues;
	}
	context->fh.ctrl_handler = &context->controls;
	v4l2_fh_add(&context->fh, file);
	device->context = context;
	mutex_unlock(&device->lock);
	return 0;
release_queues:
	while (index--)
		vb2_queue_release(&context->queues[index]);
	destroy_workqueue(context->workers);
free_context:
	kfree(context);
unlock:
	mutex_unlock(&device->lock);
	return ret;
}

static int release_file(struct file *file)
{
	struct vv_context *context = context_of(file);
	struct vv_device *device = context->device;
	unsigned int index;

	mutex_lock(&device->lock);
	if (!device->removed) {
		for (index = 1; index <= 2; index++)
			vv_transport_queue_enable(device->transport, index, false);
		for (index = 0; index < 2; index++)
			if (vb2_is_streaming(&context->queues[index]))
				vb2_streamoff(&context->queues[index], context->queues[index].type);
		if (control(device, VIRTIO_VIDEO_CMD_STREAM_CLOSE, 0, 0))
			vv_transport_stop(device->transport, -ECANCELED);
	}
	flush_workqueue(context->workers);
	for (index = 0; index < 2; index++)
		vb2_queue_release(&context->queues[index]);
	destroy_workqueue(context->workers);
	v4l2_fh_del(&context->fh, file);
	v4l2_ctrl_handler_free(&context->controls);
	v4l2_fh_exit(&context->fh);
	device->context = NULL;
	mutex_unlock(&device->lock);
	kfree(context);
	return 0;
}

static __poll_t poll_file(struct file *file, poll_table *wait)
{
	struct vv_context *context = context_of(file);
	__poll_t events;

	mutex_lock(&context->device->lock);
	events = vb2_poll(&context->queues[0], file, wait) |
		 vb2_poll(&context->queues[1], file, wait);
	mutex_unlock(&context->device->lock);
	return events;
}

static const struct v4l2_file_operations file_ops = {
	.owner = THIS_MODULE, .open = open_file, .release = release_file,
	.unlocked_ioctl = video_ioctl2, .poll = poll_file,
};

static void release_device(struct v4l2_device *v4l2)
{
	struct vv_device *device = container_of(v4l2, struct vv_device, v4l2);

	kfree(device);
}

static const u8 *cap_value(const u8 *bytes, size_t end, size_t *cursor, u32 type, u32 length)
{
	const u8 *value;

	if (*cursor > end || end - *cursor < 8 ||
	    get_unaligned_le32(bytes + *cursor) != type ||
	    get_unaligned_le32(bytes + *cursor + 4) != length || length > end - *cursor - 8)
		return NULL;
	value = bytes + *cursor + 8;
	*cursor += 8 + length;
	return value;
}

static bool cap_range(const u8 *bytes, u32 minimum, u32 maximum)
{
	return bytes && get_unaligned_le32(bytes) == minimum &&
		get_unaligned_le32(bytes + 4) == maximum &&
		get_unaligned_le32(bytes + 8) == 1 && !get_unaligned_le32(bytes + 12);
}

static int validate_caps(const u8 *bytes, size_t length)
{
	const u8 *set, *format, *resources, *link;
	size_t cursor = 8, nested;
	u32 width, height;

	if (length != 316 || get_unaligned_le32(bytes) || get_unaligned_le32(bytes + 4))
		return -EPROTO;
	set = cap_value(bytes, length, &cursor, VIRTIO_VIDEO_TLV_CODED_SET, 60);
	if (!set)
		return -EPROTO;
	nested = 0;
	format = cap_value(set, 60, &nested, VIRTIO_VIDEO_TLV_CODED_FORMAT, 4);
	resources = cap_value(set, 60, &nested, VIRTIO_VIDEO_TLV_CODED_RESOURCES, 32);
	if (!format || get_unaligned_le32(format) != 5 || !cap_range(resources, 1, 3) ||
	    !cap_range(resources + 16, 1, VV_SIZE_LIMIT) ||
	    !cap_value(set, 60, &nested, VIRTIO_VIDEO_TLV_RESOURCE_GUEST_PAGES, 0) || nested != 60)
		return -EPROTO;
	for (width = 320, height = 240; width <= 640; width *= 2, height *= 2) {
		set = cap_value(bytes, length, &cursor, VIRTIO_VIDEO_TLV_RAW_SET, 100);
		if (!set)
			return -EPROTO;
		nested = 0;
		format = cap_value(set, 100, &nested, VIRTIO_VIDEO_TLV_RAW_FORMAT, 60);
		resources = cap_value(set, 100, &nested, VIRTIO_VIDEO_TLV_RAW_RESOURCES, 16);
		if (!format || get_unaligned_le32(format) != 1 ||
		    get_unaligned_le32(format + 4) != V4L2_PIX_FMT_NV12 ||
		    get_unaligned_le64(format + 8) || !cap_range(format + 16, width, width) ||
		    !cap_range(format + 32, height, height) || get_unaligned_le32(format + 48) != 1 ||
		    get_unaligned_le32(format + 52) != 1 || get_unaligned_le32(format + 56) != 1 ||
		    !cap_range(resources, 1, 3) ||
		    !cap_value(set, 100, &nested, VIRTIO_VIDEO_TLV_RESOURCE_GUEST_PAGES, 0) || nested != 100)
			return -EPROTO;
	}
	link = cap_value(bytes, length, &cursor, VIRTIO_VIDEO_TLV_LINK, 16);
	return link && get_unaligned_le32(link) == 1 && !get_unaligned_le32(link + 4) &&
		get_unaligned_le64(link + 8) == 3 && cursor == length ? 0 : -EPROTO;
}

static int probe(struct virtio_device *vdev)
{
	struct vv_device *device;
	u8 caps[316];
	u32 streams, length;
	int ret;

	if ((vdev->id.device == 50 && !virtio_has_feature(vdev, VIRTIO_VIDEO_F_ENCODER)) ||
	    !virtio_has_feature(vdev, VIRTIO_VIDEO_F_RESOURCE_GUEST_PAGES))
		return -ENODEV;
	virtio_cread_le(vdev, struct virtio_video_config, max_streams, &streams);
	virtio_cread_le(vdev, struct virtio_video_config, caps_length, &length);
	if (streams != 1 || length != (vdev->id.device == 50 ? sizeof(caps) : 8))
		return -ENOTSUPP;
	device = kzalloc(sizeof(*device), GFP_KERNEL);
	if (!device)
		return -ENOMEM;
	device->vdev = vdev;
	device->profile = vdev->id.device == BOSC_VIDEO_CAPTURE_ID ? 1 :
		vdev->id.device == BOSC_VIDEO_TX_ID ? 2 : 0;
	device->endpoint = "virtio-video-v10-encoder";
	if (device->profile) {
		const char *endpoint;
		u32 version;

		virtio_cread_le(vdev, struct bosc_video_config, version, &version);
		if (version != BOSC_VIDEO_VERSION ||
		    device_property_read_string(vdev->dev.parent, "bosc,video-endpoint", &endpoint) ||
		    (device->profile == 1 && strcmp(endpoint, "source") && strcmp(endpoint, "loopback-rx")) ||
		    (device->profile == 2 && strcmp(endpoint, "tx"))) {
			ret = -ENODEV;
			goto free_device;
		}
		device->endpoint = endpoint;
	}
	mutex_init(&device->lock);
	device->transport = vv_transport_create(vdev);
	if (IS_ERR(device->transport)) {
		ret = PTR_ERR(device->transport);
		goto free_device;
	}
	ret = vv_transport_query_caps(device->transport, caps, length);
	if (ret || get_unaligned_le32(caps)) {
		ret = ret ?: -EPROTO;
		goto destroy_transport;
	}
	ret = device->profile ? (get_unaligned_le32(caps + 4) ? -EPROTO : 0) :
		validate_caps(caps, length);
	if (ret)
		goto destroy_transport;
	ret = v4l2_device_register(&vdev->dev, &device->v4l2);
	if (ret)
		goto destroy_transport;
	device->v4l2.release = release_device;
	device->video = video_device_alloc();
	if (!device->video) {
		ret = -ENOMEM;
		goto unregister_v4l2;
	}
	strscpy(device->video->name, device->endpoint, sizeof(device->video->name));
	device->video->v4l2_dev = &device->v4l2;
	device->video->fops = &file_ops;
	device->video->ioctl_ops = &ioctl_ops;
	device->video->release = video_device_release;
	device->video->lock = &device->lock;
	device->video->vfl_dir = device->profile == 1 ? VFL_DIR_RX : device->profile == 2 ? VFL_DIR_TX : VFL_DIR_M2M;
	device->video->device_caps = (device->profile == 1 ? V4L2_CAP_VIDEO_CAPTURE_MPLANE :
		device->profile == 2 ? V4L2_CAP_VIDEO_OUTPUT_MPLANE : V4L2_CAP_VIDEO_M2M_MPLANE) | V4L2_CAP_STREAMING;
	video_set_drvdata(device->video, device);
	ret = video_register_device(device->video, VFL_TYPE_VIDEO, -1);
	if (ret) {
		video_device_release(device->video);
		goto unregister_v4l2;
	}
	dev_set_drvdata(&vdev->dev, device);
	return 0;
unregister_v4l2:
	v4l2_device_unregister(&device->v4l2);
destroy_transport:
	vv_transport_destroy(device->transport);
free_device:
	kfree(device);
	return ret;
}

static void remove_device(struct virtio_device *vdev)
{
	struct vv_device *device = dev_get_drvdata(&vdev->dev);

	mutex_lock(&device->lock);
	device->removed = true;
	vv_transport_stop(device->transport, -ENODEV);
	if (device->context) {
		flush_workqueue(device->context->workers);
		vb2_queue_error(&device->context->queues[0]);
		vb2_queue_error(&device->context->queues[1]);
	}
	vv_transport_destroy(device->transport);
	device->transport = NULL;
	mutex_unlock(&device->lock);
	video_unregister_device(device->video);
	v4l2_device_unregister(&device->v4l2);
	v4l2_device_put(&device->v4l2);
}

static const struct virtio_device_id ids[] = {
	{ 50, VIRTIO_DEV_ANY_ID }, { BOSC_VIDEO_CAPTURE_ID, VIRTIO_DEV_ANY_ID },
	{ BOSC_VIDEO_TX_ID, VIRTIO_DEV_ANY_ID }, { 0 },
};

static unsigned int features[] = {
	VIRTIO_VIDEO_F_ENCODER, VIRTIO_VIDEO_F_RESOURCE_GUEST_PAGES,
	VIRTIO_VIDEO_F_RESOURCE_NON_CONTIG,
};

static struct virtio_driver vv_driver = {
	.driver.name = "virtio_video_v10", .driver.owner = THIS_MODULE,
	.id_table = ids, .feature_table = features, .feature_table_size = ARRAY_SIZE(features),
	.probe = probe, .remove = remove_device,
};

module_virtio_driver(vv_driver);
MODULE_DEVICE_TABLE(virtio, ids);
MODULE_DESCRIPTION("Experimental virtio-video v10 encoder");
MODULE_LICENSE("GPL");
