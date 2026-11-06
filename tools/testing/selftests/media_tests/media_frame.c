#include <errno.h>
#include "media_pipeline.h"

int media_frame_validate(const struct frame_info *frame)
{
	uint32_t pixels;

	if (!frame || !frame->session || frame->dmabuf_fd < 0 ||
	    frame->buffer_index >= MEDIA_BUFFER_COUNT ||
	    !((frame->width == 320 && frame->height == 240) ||
	      (frame->width == 640 && frame->height == 480)) ||
	    !frame->sizeimage || frame->sizeimage > MEDIA_SIZE_LIMIT ||
	    !frame->bytesused || frame->bytesused > frame->sizeimage ||
	    frame->timestamp > INT64_MAX)
		return -EINVAL;
	pixels = frame->width * frame->height;
	switch (frame->fourcc) {
	case MEDIA_PIX_FMT_NV12:
		return frame->bytesused == pixels * 3 / 2 ? 0 : -EINVAL;
	case MEDIA_PIX_FMT_YUYV:
		return frame->bytesused == pixels * 2 ? 0 : -EINVAL;
	case MEDIA_PIX_FMT_VP8:
		return frame->bytesused >= 3 ? 0 : -EINVAL;
	default:
		return -EINVAL;
	}
}
