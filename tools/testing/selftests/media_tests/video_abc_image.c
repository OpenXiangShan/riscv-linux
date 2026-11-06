#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include "video_abc_image.h"

static uint32_t identity_crc(const uint32_t *words)
{
	uint32_t crc = UINT32_MAX;
	unsigned int byte, bit;

	for (byte = 0; byte < 12; byte++) {
		crc ^= (words[byte / 4] >> (8 * (byte % 4))) & 255;
		for (bit = 0; bit < 8; bit++)
			crc = (crc >> 1) ^ ((0U - (crc & 1)) & 0xedb88320U);
	}
	return ~crc;
}

int abc_image_size(unsigned int width, unsigned int height, size_t *size)
{
	if (!size || !((width == 320 && height == 240) ||
			(width == 640 && height == 480)))
		return -EINVAL;
	*size = (size_t)width * height * 3 / 2;
	return 0;
}

int abc_reference_nv12(uint8_t *image, size_t capacity, unsigned int width,
		       unsigned int height, struct abc_identity identity)
{
	uint32_t words[4] = { 0x41424331, identity.session, identity.frame, 0 };
	size_t size, luma;
	unsigned int row, col;

	if (!image || abc_image_size(width, height, &size) || capacity < size)
		return -EINVAL;
	words[3] = identity_crc(words);
	luma = (size_t)width * height;
	for (row = 0; row < height; row++) {
		for (col = 0; col < width; col++) {
			unsigned int tile = (row / 8) * 16 + col / 8;
			uint8_t value = 48 + 16 * ((col / 32 + row / 32 +
						identity.frame % 8) % 10);

			if (row < 64 && col < 128)
				value = words[tile / 32] & (1U << (tile % 32)) ? 224 : 32;
			image[(size_t)row * width + col] = value;
		}
	}
	for (row = 0; row < height / 2; row++) {
		for (col = 0; col < width; col += 2) {
			size_t offset = luma + (size_t)row * width + col;

			image[offset] = row < 32 && col < 128 ? 128 :
				80 + 16 * ((col / 32 + identity.frame % 8) % 7);
			image[offset + 1] = row < 32 && col < 128 ? 128 :
				80 + 16 * ((row / 16 + identity.frame % 8) % 7);
		}
	}
	return 0;
}

int abc_read_identity(const uint8_t *image, size_t bytesused,
		      unsigned int width, unsigned int height,
		      struct abc_identity *identity)
{
	uint32_t words[4] = { 0 };
	size_t size;
	unsigned int tile, row, col;

	if (!image || !identity || abc_image_size(width, height, &size) ||
	    bytesused != size)
		return -EINVAL;
	for (tile = 0; tile < 128; tile++) {
		unsigned int sum = 0;

		for (row = 2; row < 6; row++)
			for (col = 2; col < 6; col++)
				sum += image[(size_t)(tile / 16 * 8 + row) * width +
					     tile % 16 * 8 + col];
		if (sum > 16 * 96 && sum < 16 * 160)
			return -EBADMSG;
		if (sum >= 16 * 160)
			words[tile / 32] |= 1U << (tile % 32);
	}
	if (words[0] != 0x41424331 || words[3] != identity_crc(words))
		return -EBADMSG;
	identity->session = words[1];
	identity->frame = words[2];
	return 0;
}

int abc_validate_nv12(const uint8_t *image, size_t bytesused,
		      unsigned int width, unsigned int height,
		      struct abc_identity expected, struct abc_quality *quality)
{
	uint64_t squared[3] = { 0 };
	size_t size, luma, offset;
	uint8_t *reference;
	unsigned int plane;
	int ret;

	if (!quality)
		return -EINVAL;
	memset(quality, 0, sizeof(*quality));
	ret = abc_read_identity(image, bytesused, width, height, &quality->identity);
	if (ret)
		return ret;
	if (quality->identity.session != expected.session ||
	    quality->identity.frame != expected.frame)
		return -ESTALE;
	ret = abc_image_size(width, height, &size);
	if (ret)
		return ret;
	reference = malloc(size);
	if (!reference)
		return -ENOMEM;
	ret = abc_reference_nv12(reference, size, width, height, expected);
	if (ret) {
		free(reference);
		return ret;
	}
	luma = (size_t)width * height;
	for (offset = 0; offset < size; offset++) {
		int difference = image[offset] - reference[offset];

		plane = offset < luma ? 0 : 1 + (offset - luma) % 2;
		squared[plane] += difference * difference;
	}
	free(reference);
	for (plane = 0; plane < 3; plane++) {
		double count = plane ? luma / 4 : luma;

		quality->psnr[plane] = squared[plane] ?
			10 * log10(255.0 * 255 * count / squared[plane]) : INFINITY;
		if (quality->psnr[plane] < ABC_MIN_PSNR)
			ret = -ERANGE;
	}
	return ret;
}

int abc_validate_yuyv(const uint8_t *image, size_t bytesused,
		      const uint8_t *reference, size_t reference_size)
{
	if (!image || !reference || !reference_size || bytesused != reference_size)
		return -EINVAL;
	return memcmp(image, reference, reference_size) ? -EBADMSG : 0;
}
