#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include "media_pipeline.h"

int main(void)
{
	struct frame_info frame = {
		.sequence = 9, .buffer_index = 2, .width = 320, .height = 240,
		.fourcc = MEDIA_PIX_FMT_NV12, .bytesused = 320 * 240 * 3 / 2,
		.sizeimage = 320 * 240 * 2, .session = 1, .dmabuf_fd = 0,
	};

	assert(!media_frame_validate(&frame));
	frame.session = 0;
	assert(media_frame_validate(&frame) == -EINVAL);
	frame.session = 1;
	frame.buffer_index = 3;
	assert(media_frame_validate(&frame) == -EINVAL);
	frame.buffer_index = 0;
	frame.sizeimage = frame.bytesused - 1;
	assert(media_frame_validate(&frame) == -EINVAL);
	frame.sizeimage = 640 * 480 * 2;
	frame.width = 640;
	frame.height = 480;
	frame.bytesused = 640 * 480 * 3 / 2;
	assert(!media_frame_validate(&frame));
	frame.fourcc = MEDIA_PIX_FMT_VP8;
	frame.bytesused = 913;
	assert(!media_frame_validate(&frame));
	frame.bytesused = 2;
	assert(media_frame_validate(&frame) == -EINVAL);
	frame.bytesused = 640 * 480 * 2;
	frame.fourcc = MEDIA_PIX_FMT_YUYV;
	assert(!media_frame_validate(&frame));
	frame.dmabuf_fd = -1;
	assert(media_frame_validate(&frame) == -EINVAL);
	frame.dmabuf_fd = 1;
	frame.timestamp = UINT64_MAX;
	assert(media_frame_validate(&frame) == -EINVAL);
	assert(media_frame_validate(NULL) == -EINVAL);
	puts("ABC_METADATA_UNIT_PASS formats=3 resolutions=2 bounds=pass");
	return 0;
}
