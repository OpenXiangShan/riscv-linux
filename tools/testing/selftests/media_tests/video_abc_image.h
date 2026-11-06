#ifndef VIDEO_ABC_IMAGE_H
#define VIDEO_ABC_IMAGE_H

#include <stddef.h>
#include <stdint.h>

#define ABC_POOL_SIZE 3U
#define ABC_MIN_PSNR 35.0

struct abc_identity {
	uint32_t session;
	uint32_t frame;
};

struct abc_quality {
	double psnr[3];
	struct abc_identity identity;
};

int abc_image_size(unsigned int width, unsigned int height, size_t *size);
int abc_reference_nv12(uint8_t *image, size_t capacity, unsigned int width,
		       unsigned int height, struct abc_identity identity);
int abc_read_identity(const uint8_t *image, size_t bytesused,
		      unsigned int width, unsigned int height,
		      struct abc_identity *identity);
int abc_validate_nv12(const uint8_t *image, size_t bytesused,
		      unsigned int width, unsigned int height,
		      struct abc_identity expected, struct abc_quality *quality);
int abc_validate_yuyv(const uint8_t *image, size_t bytesused,
		      const uint8_t *reference, size_t reference_size);

#endif
