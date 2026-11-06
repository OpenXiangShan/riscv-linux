# SPDX-License-Identifier: GPL-2.0
#
CFLAGS += -I../ $(KHDR_INCLUDES)
TEST_GEN_PROGS := media_device_test media_device_open video_device_test
TEST_GEN_PROGS += video_abc_image_test video_abc_metadata_test
TEST_GEN_PROGS += video_v10_encoder_smoke
TEST_GEN_PROGS += video_abc_loopback

include ../lib.mk

$(OUTPUT)/video_abc_image_test: video_abc_image_test.c video_abc_image.c
	$(CC) $(CFLAGS) $(LDFLAGS) $^ -lm -o $@

$(OUTPUT)/video_abc_metadata_test: video_abc_metadata_test.c media_frame.c
	$(CC) $(CFLAGS) $(LDFLAGS) $^ -o $@

$(OUTPUT)/video_abc_loopback: video_abc_loopback.c video_abc_image.c media_frame.c media_binder.c
	$(CC) $(CFLAGS) $(LDFLAGS) $^ -pthread -lm -o $@
