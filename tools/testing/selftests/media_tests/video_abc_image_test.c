#include <assert.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "video_abc_image.h"

int main(void)
{
	unsigned int widths[] = { 320, 640 };
	unsigned int heights[] = { 240, 480 };
	unsigned int mode, frame, plane;

	for (mode = 0; mode < 2; mode++) {
		size_t size, offset, luma = widths[mode] * heights[mode];
		uint8_t *image;
		struct abc_quality quality;
		struct abc_identity identity = { .session = 23 };

		assert(!abc_image_size(widths[mode], heights[mode], &size));
		image = malloc(size);
		assert(image);
		for (frame = 0; frame < 64; frame++) {
			identity.frame = frame;
			assert(!abc_reference_nv12(image, size, widths[mode],
						   heights[mode], identity));
			assert(!abc_validate_nv12(image, size, widths[mode],
						  heights[mode], identity, &quality));
			for (plane = 0; plane < 3; plane++)
				assert(isinf(quality.psnr[plane]));
			identity.session++;
			assert(abc_validate_nv12(image, size, widths[mode], heights[mode],
						 identity, &quality) == -ESTALE);
			identity.session--;
			identity.frame++;
			assert(abc_validate_nv12(image, size, widths[mode], heights[mode],
						 identity, &quality) == -ESTALE);
			identity.frame--;
			for (plane = 0; plane < 3; plane++) {
				assert(!abc_reference_nv12(image, size, widths[mode],
							   heights[mode], identity));
				for (offset = plane ? luma + plane - 1 : widths[mode] * 64;
				     offset < (plane ? size : luma); offset += plane ? 2 : 1)
					image[offset] += 16;
				assert(abc_validate_nv12(image, size, widths[mode], heights[mode],
							 identity, &quality) == -ERANGE);
			}
		}
		assert(!abc_reference_nv12(image, size, widths[mode], heights[mode], identity));
		memset(image, 128, widths[mode] * 64);
		assert(abc_read_identity(image, size, widths[mode], heights[mode],
					 &identity) == -EBADMSG);
		assert(abc_read_identity(image, size - 1, widths[mode], heights[mode],
					 &identity) == -EINVAL);
		free(image);
	}
	assert(abc_validate_yuyv((const uint8_t *)"abc", 3,
				 (const uint8_t *)"abd", 3) == -EBADMSG);
	assert(!abc_validate_yuyv((const uint8_t *)"abc", 3,
				  (const uint8_t *)"abc", 3));
	puts("ABC_IMAGE_UNIT_PASS sizes=2 frames=128 planes=3 negative_checks=pass");
	return 0;
}
