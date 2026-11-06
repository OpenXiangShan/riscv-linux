/* SPDX-License-Identifier: GPL-2.0 */
#ifndef SELFTEST_MEDIA_PIPELINE_H
#define SELFTEST_MEDIA_PIPELINE_H

#include <stdint.h>
#include <sys/types.h>

#define MEDIA_BUFFER_COUNT 3U
#define MEDIA_PIX_FMT_YUYV 0x56595559U
#define MEDIA_PIX_FMT_NV12 0x3231564eU
#define MEDIA_PIX_FMT_VP8 0x30385056U
#define MEDIA_SIZE_LIMIT (2U * 1024U * 1024U)

struct frame_info {
	uint32_t sequence;
	uint32_t buffer_index;
	uint32_t width;
	uint32_t height;
	uint32_t fourcc;
	uint32_t bytesused;
	uint32_t sizeimage;
	uint32_t session;
	uint64_t timestamp;
	int dmabuf_fd;
};

int media_frame_validate(const struct frame_info *frame);

/* This event is local to the callback process and is never sent over IPC. */
struct media_frame_event {
	struct frame_info frame;
	pid_t producer_pid;
	void *user_data;
};

/* Return zero on completion, or a negative errno to the frame producer. */
typedef int (*media_frame_callback)(void *arg);

struct media_capture_channel;
struct media_capture_service;
struct media_capture_client;

/* Private IPC channel fixture, created before forking the two applications. */
struct media_capture_channel *media_capture_channel_create(void);
const char *media_capture_channel_path(const struct media_capture_channel *channel);
int media_capture_channel_destroy(struct media_capture_channel *channel);

struct media_capture_service *media_capture_service_open(const char *channel_path);
int media_capture_service_wait_callback(struct media_capture_service *service);
/* Synchronous remote call: returns the registered callback's result. */
int media_capture_deliver_frame(struct media_capture_service *service,
			       const struct frame_info *frame);
int media_capture_service_finish(struct media_capture_service *service);
void media_capture_service_close(struct media_capture_service *service);

struct media_capture_client *media_capture_client_open(const char *channel_path);
int media_capture_register_callback(struct media_capture_client *client,
				    media_frame_callback callback, void *user_data);
/* Runs callbacks on the calling process/thread until the service finishes. */
int media_capture_dispatch_callbacks(struct media_capture_client *client);
void media_capture_client_close(struct media_capture_client *client);

/* Frame FD and event pointer are borrowed until the callback returns. To keep
 * an FD afterwards, dup() it; a dup alone does not extend frame ownership.
 * user_data and the function pointer stay local and are never marshalled.
 * Open functions return NULL with errno set; other fallible calls return
 * zero or a negative errno. Handles are used by one thread at a time.
 */

#endif
