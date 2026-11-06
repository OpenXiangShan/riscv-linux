#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/videodev2.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <termios.h>
#include <unistd.h>
#include "media_pipeline.h"
#include "video_abc_image.h"

#define FRAME_COUNT 64U
#define SESSION_CONTROL 0x00982900U
#define INPUT V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE
#define OUTPUT V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE

struct pool_buffer {
	int fd;
	size_t capacity;
	uint8_t *data;
};

struct completed {
	unsigned index;
	size_t used;
	uint64_t timestamp;
};

struct run {
	unsigned width, height, session;
	bool yuyv;
	int video;
	struct pool_buffer buffers[3];
	struct stat identities[3];
	unsigned uses[3];
	bool recorded[FRAME_COUNT], seen[FRAME_COUNT];
	uint64_t timestamps[FRAME_COUNT];
	pthread_mutex_t lock;
	pthread_cond_t condition;
	bool ready, first_a_returned;
	double minimum[3];
	const char *channel;
	int service_ready;
	unsigned job_state[3], job_frame[3];
	uint64_t job_timestamp[3];
};

static pid_t children[2];

static void finish(int result)
{
	unsigned index;

	fflush(NULL);
	for (index = 0; index < 2; index++)
		if (children[index] > 0)
			kill(children[index], SIGKILL);
	if (getpid() == 1) {
		tcdrain(STDOUT_FILENO);
		sync();
		reboot(RB_POWER_OFF);
		for (;;)
			pause();
	}
	exit(result);
}

static void require(bool okay, const char *operation)
{
	if (okay)
		return;
	fprintf(stderr, "ABC_FAIL pid=%d operation=%s errno=%d (%s)\n",
		getpid(), operation, errno, strerror(errno));
	finish(1);
}

static void deadline(int signal_number)
{
	static const char message[] = "ABC_FAIL operation=process-deadline\n";

	if (write(STDERR_FILENO, message, sizeof(message) - 1) < 0)
		_exit(2);
	if (getpid() == 1)
		reboot(RB_POWER_OFF);
	_exit(1);
}

static void checked_ioctl(int fd, unsigned long command, void *argument, const char *name)
{
	int ret;

	do {
		ret = ioctl(fd, command, argument);
	} while (ret < 0 && errno == EINTR);
	require(ret == 0, name);
}

static int discover(const char *endpoint)
{
	DIR *directory = opendir("/sys/class/video4linux");
	struct dirent *entry;
	int result = -1;

	require(directory != NULL, "discovery-directory");
	while ((entry = readdir(directory))) {
		struct v4l2_capability cap;
		char path[512];
		char name[128];
		FILE *identity;
		int fd;

		if (strncmp(entry->d_name, "video", 5))
			continue;
		snprintf(path, sizeof(path), "/sys/class/video4linux/%s/name", entry->d_name);
		identity = fopen(path, "r");
		if (!identity)
			continue;
		fd = fgets(name, sizeof(name), identity) != NULL;
		fclose(identity);
		if (!fd)
			continue;
		name[strcspn(name, "\r\n")] = 0;
		if (strcmp(name, endpoint))
			continue;
		snprintf(path, sizeof(path), "/dev/%s", entry->d_name);
		fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0)
			continue;
		if (!ioctl(fd, VIDIOC_QUERYCAP, &cap) && !strcmp((char *)cap.card, endpoint)) {
			printf("ABC_DEVICE endpoint=%s bus=%s\n", endpoint, cap.bus_info);
			result = fd;
			break;
		}
		close(fd);
	}
	closedir(directory);
	require(result >= 0, endpoint);
	return result;
}

static size_t format(struct run *run, enum v4l2_buf_type type, unsigned fourcc, bool local)
{
	struct v4l2_format format = { .type = type };
	struct v4l2_control session = { .id = SESSION_CONTROL, .value = run->session };

	format.fmt.pix_mp.width = run->width;
	format.fmt.pix_mp.height = run->height;
	format.fmt.pix_mp.pixelformat = fourcc;
	checked_ioctl(run->video, VIDIOC_S_FMT, &format, "S_FMT");
	require(format.fmt.pix_mp.width == run->width &&
		format.fmt.pix_mp.height == run->height &&
		format.fmt.pix_mp.pixelformat == fourcc && format.fmt.pix_mp.num_planes == 1,
		"negotiated-format");
	if (local)
		checked_ioctl(run->video, VIDIOC_S_CTRL, &session, "session-control");
	return format.fmt.pix_mp.plane_fmt[0].sizeimage;
}

static void request_buffers(int fd, enum v4l2_buf_type type)
{
	struct v4l2_requestbuffers request = { .type = type,
		.memory = V4L2_MEMORY_DMABUF, .count = 3 };

	checked_ioctl(fd, VIDIOC_REQBUFS, &request, "REQBUFS");
	require(request.count == 3, "three-buffer-pool");
}

static void allocate_pool(struct run *run, size_t capacity, const char *name)
{
	int heap = open("/dev/dma_heap/default_cma_region", O_RDWR | O_CLOEXEC);
	unsigned index, previous;

	if (heap < 0)
		heap = open("/dev/dma_heap/system", O_RDWR | O_CLOEXEC);
	require(heap >= 0, "dma-heap");
	for (index = 0; index < 3; index++) {
		struct dma_heap_allocation_data allocation = { .len = capacity,
			.fd_flags = O_RDWR | O_CLOEXEC };
		struct pool_buffer *buffer = &run->buffers[index];

		checked_ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &allocation, "dma-allocate");
		buffer->fd = allocation.fd;
		buffer->capacity = capacity;
		buffer->data = mmap(NULL, capacity, PROT_READ | PROT_WRITE, MAP_SHARED, buffer->fd, 0);
		require(buffer->data != MAP_FAILED && !fstat(buffer->fd, &run->identities[index]), "pool-map");
		for (previous = 0; previous < index; previous++)
			require(run->identities[index].st_ino != run->identities[previous].st_ino ||
				run->identities[index].st_dev != run->identities[previous].st_dev, "independent-dmabuf");
		printf("ABC_POOL pool=%s index=%u dev=%llu inode=%llu capacity=%zu\n", name, index,
			(unsigned long long)run->identities[index].st_dev,
			(unsigned long long)run->identities[index].st_ino, capacity);
	}
	close(heap);
}

static void release_pool(struct run *run)
{
	unsigned index;

	for (index = 0; index < 3; index++) {
		munmap(run->buffers[index].data, run->buffers[index].capacity);
		close(run->buffers[index].fd);
	}
}

static void cpu_sync(struct pool_buffer *buffer, uint64_t flags)
{
	struct dma_buf_sync sync = { .flags = flags };

	checked_ioctl(buffer->fd, DMA_BUF_IOCTL_SYNC, &sync, "dma-cpu-sync");
}

static void enqueue(int fd, enum v4l2_buf_type type, unsigned index,
		    const struct pool_buffer *buffer, size_t used, uint64_t timestamp)
{
	struct v4l2_plane plane = { .m.fd = buffer->fd,
		.length = buffer->capacity, .bytesused = used };
	struct v4l2_buffer request = { .type = type, .memory = V4L2_MEMORY_DMABUF,
		.index = index, .m.planes = &plane, .length = 1,
		.timestamp = { .tv_sec = timestamp / 1000000000,
			.tv_usec = timestamp % 1000000000 / 1000 } };

	checked_ioctl(fd, VIDIOC_QBUF, &request, "QBUF");
}

static uint64_t milliseconds(void)
{
	struct timespec now;

	require(!clock_gettime(CLOCK_MONOTONIC, &now), "clock");
	return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static struct completed dequeue(int fd, enum v4l2_buf_type type)
{
	struct v4l2_plane plane = { 0 };
	struct v4l2_buffer request = { .type = type, .memory = V4L2_MEMORY_DMABUF,
		.m.planes = &plane, .length = 1 };
	uint64_t deadline = milliseconds() + 15000;

	while (ioctl(fd, VIDIOC_DQBUF, &request)) {
		struct pollfd pollfd = { .fd = fd, .events = type == INPUT ? POLLOUT : POLLIN };

		require(errno == EAGAIN || errno == EINTR, "DQBUF");
		require(milliseconds() < deadline, "DQBUF-deadline");
		poll(&pollfd, 1, 10);
		usleep(1000);
	}
	require(request.index < 3 && !(request.flags & V4L2_BUF_FLAG_ERROR), "DQBUF-state");
	return (struct completed) { .index = request.index, .used = plane.bytesused,
		.timestamp = (uint64_t)request.timestamp.tv_sec * 1000000000 +
			request.timestamp.tv_usec * 1000 };
}

static void streaming(int fd, enum v4l2_buf_type type, bool start)
{
	checked_ioctl(fd, start ? VIDIOC_STREAMON : VIDIOC_STREAMOFF, &type,
		start ? "STREAMON" : "STREAMOFF");
}

static void imported(struct run *run, const struct media_frame_event *event, const char *hop)
{
	const struct frame_info *frame = &event->frame;
	struct stat identity;
	unsigned index = frame->buffer_index;

	require(frame->width == run->width && frame->height == run->height &&
		frame->session == run->session && frame->sequence < FRAME_COUNT &&
		index < 3 && event->producer_pid != getpid() && !fstat(frame->dmabuf_fd, &identity), "binder-metadata");
	if (!strcmp(hop, "A-ENC")) {
		unsigned output;

		for (output = 0; output < 3; output++) {
			struct stat separate;

			require(!fstat(run->buffers[output].fd, &separate) &&
				(identity.st_ino != separate.st_ino || identity.st_dev != separate.st_dev),
				"independent-A-B-pools");
		}
	}
	if (run->uses[index])
		require(identity.st_dev == run->identities[index].st_dev &&
			identity.st_ino == run->identities[index].st_ino, "binder-fd-stability");
	else {
		run->identities[index] = identity;
		printf("ABC_BINDER hop=%s index=%u inode=%llu producer=%d consumer=%d\n", hop, index,
			(unsigned long long)identity.st_ino, event->producer_pid, getpid());
	}
	run->uses[index]++;
}

static uint8_t *reference_yuyv(struct run *run, unsigned frame)
{
	size_t luma = (size_t)run->width * run->height;
	uint8_t *nv12 = malloc(luma * 3 / 2), *yuyv = malloc(luma * 2);
	unsigned row, column;

	require(nv12 && yuyv && !abc_reference_nv12(nv12, luma * 3 / 2,
		run->width, run->height, (struct abc_identity) { run->session, frame }), "reference");
	for (row = 0; row < run->height; row++)
		for (column = 0; column < run->width; column += 2) {
			size_t pixel = (size_t)row * run->width + column;
			size_t chroma = luma + row / 2 * run->width + column;

			yuyv[2 * pixel] = nv12[pixel];
			yuyv[2 * pixel + 1] = nv12[chroma];
			yuyv[2 * pixel + 2] = nv12[pixel + 1];
			yuyv[2 * pixel + 3] = nv12[chroma + 1];
		}
	free(nv12);
	return yuyv;
}

static struct abc_identity image_identity(struct run *run, struct pool_buffer *buffer, size_t used)
{
	struct abc_identity identity;
	size_t luma = (size_t)run->width * run->height, index;
	uint8_t *nv12 = run->yuyv ? calloc(1, luma * 3 / 2) : buffer->data;

	require(nv12 != NULL, "identity-buffer");
	if (run->yuyv) {
		require(used == luma * 2, "yuyv-length");
		for (index = 0; index < luma; index++)
			nv12[index] = buffer->data[2 * index];
	}
	require(!abc_read_identity(nv12, run->yuyv ? luma * 3 / 2 : used,
		run->width, run->height, &identity), "pixel-frame-id");
	if (run->yuyv)
		free(nv12);
	return identity;
}

static void *receive_images(void *opaque)
{
	struct run *run = opaque;
	size_t capacity;
	unsigned frame, index;

	run->video = discover("loopback-rx");
	capacity = format(run, OUTPUT, run->yuyv ? V4L2_PIX_FMT_YUYV : V4L2_PIX_FMT_NV12, true);
	request_buffers(run->video, OUTPUT);
	allocate_pool(run, capacity, "C");
	for (index = 0; index < 3; index++)
		enqueue(run->video, OUTPUT, index, &run->buffers[index], 0, 0);
	streaming(run->video, OUTPUT, true);
	pthread_mutex_lock(&run->lock);
	run->ready = true;
	pthread_cond_broadcast(&run->condition);
	pthread_mutex_unlock(&run->lock);
	for (frame = 0; frame < FRAME_COUNT; frame++) {
		struct completed done = dequeue(run->video, OUTPUT);
		struct pool_buffer *buffer = &run->buffers[done.index];
		struct abc_identity identity;
		struct abc_quality quality;

		cpu_sync(buffer, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
		identity = image_identity(run, buffer, done.used);
		require(identity.session == run->session && identity.frame < FRAME_COUNT, "rx-session");
		pthread_mutex_lock(&run->lock);
		require(run->recorded[identity.frame] && !run->seen[identity.frame] &&
			run->timestamps[identity.frame] == done.timestamp, "rx-submitted-identity");
		run->seen[identity.frame] = true;
		pthread_mutex_unlock(&run->lock);
		if (run->yuyv) {
			uint8_t *reference = reference_yuyv(run, identity.frame);

			require(!abc_validate_yuyv(buffer->data, done.used, reference,
				(size_t)run->width * run->height * 2), "yuyv-pixel-compare");
			free(reference);
		} else {
			int ret = abc_validate_nv12(buffer->data, done.used, run->width,
				run->height, identity, &quality);

			if (ret)
				fprintf(stderr, "ABC_QUALITY frame=%u result=%d psnr=%.3f,%.3f,%.3f\n",
					identity.frame, ret, quality.psnr[0], quality.psnr[1], quality.psnr[2]);
			require(!ret, "nv12-pixel-psnr");
			for (index = 0; index < 3; index++)
				if (quality.psnr[index] < run->minimum[index])
					run->minimum[index] = quality.psnr[index];
		}
		cpu_sync(buffer, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
		run->uses[done.index]++;
		printf("ABC_RX session=%u frame=%u C=%u bytesused=%zu pixel=pass\n",
			run->session, identity.frame, done.index, done.used);
		if (frame + 3 < FRAME_COUNT)
			enqueue(run->video, OUTPUT, done.index, buffer, 0, 0);
	}
	return NULL;
}

static int transmit_callback(void *opaque)
{
	struct media_frame_event *event = opaque;
	struct run *run = event->user_data;
	struct pool_buffer borrowed = { .fd = event->frame.dmabuf_fd,
		.capacity = event->frame.sizeimage };
	struct completed done;

	imported(run, event, "B-TX");
	enqueue(run->video, INPUT, event->frame.buffer_index, &borrowed,
		event->frame.bytesused, event->frame.timestamp);
	done = dequeue(run->video, INPUT);
	require(done.index == event->frame.buffer_index && done.timestamp == event->frame.timestamp &&
		done.used == event->frame.bytesused, "tx-ownership-return");
	return 0;
}

static void transmit_process(struct run *run, const char *channel)
{
	struct media_capture_client *client;
	struct v4l2_encoder_cmd drain = { .cmd = V4L2_ENC_CMD_STOP };
	unsigned index;

	alarm(90);
	run->video = discover("tx");
	format(run, INPUT, run->yuyv ? V4L2_PIX_FMT_YUYV : V4L2_PIX_FMT_VP8, true);
	request_buffers(run->video, INPUT);
	streaming(run->video, INPUT, true);
	client = media_capture_client_open(channel);
	require(client && !media_capture_register_callback(client, transmit_callback, run), "tx-register");
	require(!media_capture_dispatch_callbacks(client), "tx-dispatch");
	checked_ioctl(run->video, VIDIOC_ENCODER_CMD, &drain, "tx-loop-drain");
	streaming(run->video, INPUT, false);
	close(run->video);
	media_capture_client_close(client);
	for (index = 0; index < 3; index++)
		require(run->uses[index] > 1, "tx-pool-rotation");
	puts("ABC_TX_PASS binder_fd_identity=pass ownership=pass");
	fflush(NULL);
	_exit(0);
}

static int encode_callback(void *opaque)
{
	struct media_frame_event *event = opaque;
	struct run *run = event->user_data;
	struct pool_buffer borrowed = { .fd = event->frame.dmabuf_fd,
		.capacity = event->frame.sizeimage };
	struct completed done;

	imported(run, event, "A-ENC");
	if (run->yuyv) {
		unsigned index;
		uint8_t *input;
		struct pool_buffer *output;

		pthread_mutex_lock(&run->lock);
		index = event->frame.sequence % 3;
		while (run->job_state[index])
			pthread_cond_wait(&run->condition, &run->lock);
		output = &run->buffers[index];
		input = mmap(NULL, borrowed.capacity, PROT_READ, MAP_SHARED, borrowed.fd, 0);
		require(input != MAP_FAILED, "passthrough-A-map");
		cpu_sync(&borrowed, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
		cpu_sync(output, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
		memcpy(output->data, input, event->frame.bytesused);
		cpu_sync(output, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
		cpu_sync(&borrowed, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
		munmap(input, borrowed.capacity);
		run->job_frame[index] = event->frame.sequence;
		run->job_timestamp[index] = event->frame.timestamp;
		run->job_state[index] = 1;
		run->first_a_returned = true;
		pthread_cond_broadcast(&run->condition);
		pthread_mutex_unlock(&run->lock);
		return 0;
	}
	pthread_mutex_lock(&run->lock);
	require(!run->recorded[event->frame.sequence], "encoder-input-duplicate");
	run->recorded[event->frame.sequence] = true;
	run->timestamps[event->frame.sequence] = event->frame.timestamp;
	pthread_mutex_unlock(&run->lock);
	enqueue(run->video, INPUT, event->frame.buffer_index, &borrowed,
		event->frame.bytesused, event->frame.timestamp);
	done = dequeue(run->video, INPUT);
	require(done.index == event->frame.buffer_index && done.timestamp == event->frame.timestamp,
		"encoder-A-return");
	pthread_mutex_lock(&run->lock);
	run->first_a_returned = true;
	pthread_cond_broadcast(&run->condition);
	pthread_mutex_unlock(&run->lock);
	return 0;
}

static void *send_encoded(void *opaque)
{
	struct run *run = opaque;
	struct media_capture_service *service = media_capture_service_open(run->channel);
	unsigned iteration, index;
	char ready = 1;

	require(service != NULL, "encoder-TX-service");
	require(write(run->service_ready, &ready, 1) == 1, "TX-service-ready");
	close(run->service_ready);
	require(!media_capture_service_wait_callback(service), "encoder-TX-ready");
	pthread_mutex_lock(&run->lock);
	run->ready = true;
	pthread_cond_broadcast(&run->condition);
	while (!run->first_a_returned)
		pthread_cond_wait(&run->condition, &run->lock);
	pthread_mutex_unlock(&run->lock);
	if (!run->yuyv) {
		puts("ABC_EARLY_A_PASS B_queued=0 input_DQBUF=done");
		for (index = 0; index < 3; index++)
			enqueue(run->video, OUTPUT, index, &run->buffers[index], 0, 0);
		streaming(run->video, OUTPUT, true);
	}
	for (iteration = 0; iteration < FRAME_COUNT; iteration++) {
		struct completed done;

		if (run->yuyv) {
			index = iteration % 3;
			pthread_mutex_lock(&run->lock);
			while (run->job_state[index] != 1)
				pthread_cond_wait(&run->condition, &run->lock);
			run->job_state[index] = 2;
			done = (struct completed) { .index = index,
				.used = (size_t)run->width * run->height * 2,
				.timestamp = run->job_timestamp[index] };
			pthread_mutex_unlock(&run->lock);
		} else {
			done = dequeue(run->video, OUTPUT);
		}
		struct frame_info frame = { .buffer_index = done.index,
			.width = run->width, .height = run->height,
			.fourcc = run->yuyv ? MEDIA_PIX_FMT_YUYV : MEDIA_PIX_FMT_VP8,
			.bytesused = done.used, .sizeimage = run->buffers[done.index].capacity,
			.session = run->session, .timestamp = done.timestamp,
			.dmabuf_fd = run->buffers[done.index].fd };
		bool found = false;

		pthread_mutex_lock(&run->lock);
		if (run->yuyv) {
			frame.sequence = run->job_frame[done.index];
			found = true;
		}
		for (index = 0; !run->yuyv && index < FRAME_COUNT; index++)
			if (run->recorded[index] && run->timestamps[index] == done.timestamp) {
				require(!run->seen[index], "encoded-duplicate");
				run->seen[index] = true;
				frame.sequence = index;
				found = true;
				break;
			}
		pthread_mutex_unlock(&run->lock);
		require(found && !media_capture_deliver_frame(service, &frame), "B-TX-Binder");
		if (run->yuyv) {
			pthread_mutex_lock(&run->lock);
			run->job_state[done.index] = 0;
			pthread_cond_broadcast(&run->condition);
			pthread_mutex_unlock(&run->lock);
		} else if (iteration + 3 < FRAME_COUNT)
			enqueue(run->video, OUTPUT, done.index, &run->buffers[done.index], 0, 0);
	}
	require(!media_capture_service_finish(service), "TX-finish");
	media_capture_service_close(service);
	return NULL;
}

static void encode_process(struct run *run, const char *input_channel, const char *output_channel)
{
	struct media_capture_client *client;
	struct v4l2_encoder_cmd drain = { .cmd = V4L2_ENC_CMD_STOP };
	pthread_t sender;
	size_t capacity;
	unsigned index;

	alarm(90);
	if (run->yuyv) {
		run->video = -1;
		capacity = ((size_t)run->width * run->height * 2 + 4095) & ~(size_t)4095;
	} else {
		run->video = discover("virtio-video-v10-encoder");
		format(run, INPUT, V4L2_PIX_FMT_NV12, false);
		capacity = format(run, OUTPUT, V4L2_PIX_FMT_VP8, false);
		request_buffers(run->video, INPUT);
		request_buffers(run->video, OUTPUT);
		streaming(run->video, INPUT, true);
	}
	allocate_pool(run, capacity, "B");
	run->channel = output_channel;
	require(!pthread_create(&sender, NULL, send_encoded, run), "encoder-send-thread");
	pthread_mutex_lock(&run->lock);
	while (!run->ready)
		pthread_cond_wait(&run->condition, &run->lock);
	pthread_mutex_unlock(&run->lock);
	client = media_capture_client_open(input_channel);
	require(client && !media_capture_register_callback(client, encode_callback, run), "encoder-register");
	require(!media_capture_dispatch_callbacks(client), "encoder-dispatch");
	require(!pthread_join(sender, NULL), "encoder-send-join");
	if (!run->yuyv) {
		checked_ioctl(run->video, VIDIOC_ENCODER_CMD, &drain, "encoder-drain");
		streaming(run->video, INPUT, false);
		streaming(run->video, OUTPUT, false);
		close(run->video);
	}
	media_capture_client_close(client);
	release_pool(run);
	for (index = 0; index < 3; index++)
		require(run->uses[index] > 1, "encoder-A-rotation");
	printf("ABC_%s_PASS binder_fd_identity=pass independent_A_B=pass\n", run->yuyv ? "PASSTHROUGH" : "ENCODER");
	fflush(NULL);
	_exit(0);
}

static void run_case(unsigned width, unsigned height, bool yuyv)
{
	struct run source = { .width = width, .height = height, .session = width + height + (yuyv ? 1000 : 0),
		.yuyv = yuyv, .lock = PTHREAD_MUTEX_INITIALIZER, .condition = PTHREAD_COND_INITIALIZER };
	struct run receiver = { .width = width, .height = height, .session = source.session,
		.yuyv = yuyv, .lock = PTHREAD_MUTEX_INITIALIZER, .condition = PTHREAD_COND_INITIALIZER,
		.minimum = { INFINITY, INFINITY, INFINITY } };
	struct media_capture_channel *first = media_capture_channel_create();
	struct media_capture_channel *second = media_capture_channel_create();
	struct media_capture_service *service;
	pthread_t rx;
	size_t capacity;
	unsigned index, iteration;
	int tx_ready[2], encoder_ready[2];
	char ready = 1;

	require(first && second, "binder-channels");
	require(!pipe2(tx_ready, O_CLOEXEC) && !pipe2(encoder_ready, O_CLOEXEC), "startup-pipes");
	fflush(NULL);
	children[0] = fork();
	require(children[0] >= 0, "TX-fork");
	if (!children[0]) {
		close(tx_ready[1]);
		close(encoder_ready[0]);
		close(encoder_ready[1]);
		require(read(tx_ready[0], &ready, 1) == 1, "TX-service-wait");
		close(tx_ready[0]);
		transmit_process(&source, media_capture_channel_path(second));
	}
	children[1] = fork();
	require(children[1] >= 0, "encoder-fork");
	if (!children[1]) {
		children[0] = 0;
		close(tx_ready[0]);
		close(encoder_ready[1]);
		require(read(encoder_ready[0], &ready, 1) == 1, "encoder-service-wait");
		close(encoder_ready[0]);
		source.service_ready = tx_ready[1];
		encode_process(&source, media_capture_channel_path(first), media_capture_channel_path(second));
	}
	close(tx_ready[0]);
	close(tx_ready[1]);
	close(encoder_ready[0]);
	require(!pthread_create(&rx, NULL, receive_images, &receiver), "rx-thread");
	pthread_mutex_lock(&receiver.lock);
	while (!receiver.ready)
		pthread_cond_wait(&receiver.condition, &receiver.lock);
	pthread_mutex_unlock(&receiver.lock);
	service = media_capture_service_open(media_capture_channel_path(first));
	require(service != NULL, "source-service");
	require(write(encoder_ready[1], &ready, 1) == 1, "encoder-service-ready");
	close(encoder_ready[1]);
	require(!media_capture_service_wait_callback(service), "source-encoder-ready");
	source.video = discover("source");
	capacity = format(&source, OUTPUT, yuyv ? V4L2_PIX_FMT_YUYV : V4L2_PIX_FMT_NV12, true);
	request_buffers(source.video, OUTPUT);
	allocate_pool(&source, capacity, "A");
	for (index = 0; index < 3; index++) {
		unsigned other;

		for (other = 0; other < 3; other++)
			require(source.identities[index].st_ino != receiver.identities[other].st_ino ||
				source.identities[index].st_dev != receiver.identities[other].st_dev,
				"independent-A-C-pools");
	}
	for (index = 0; index < 3; index++)
		enqueue(source.video, OUTPUT, index, &source.buffers[index], 0, 0);
	streaming(source.video, OUTPUT, true);
	for (iteration = 0; iteration < FRAME_COUNT; iteration++) {
		struct completed done = dequeue(source.video, OUTPUT);
		struct pool_buffer *buffer = &source.buffers[done.index];
		struct abc_identity identity;
		struct frame_info frame;

		cpu_sync(buffer, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
		identity = image_identity(&source, buffer, done.used);
		require(identity.session == source.session && identity.frame == iteration, "source-pixel-sequence");
		cpu_sync(buffer, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
		pthread_mutex_lock(&receiver.lock);
		receiver.recorded[identity.frame] = true;
		receiver.timestamps[identity.frame] = done.timestamp;
		pthread_mutex_unlock(&receiver.lock);
		frame = (struct frame_info) { .sequence = identity.frame, .buffer_index = done.index,
			.width = width, .height = height, .fourcc = yuyv ? MEDIA_PIX_FMT_YUYV : MEDIA_PIX_FMT_NV12,
			.bytesused = done.used, .sizeimage = capacity, .session = source.session,
			.timestamp = done.timestamp, .dmabuf_fd = buffer->fd };
		require(!media_capture_deliver_frame(service, &frame), "A-encoder-Binder");
		source.uses[done.index]++;
		if (iteration + 3 < FRAME_COUNT)
			enqueue(source.video, OUTPUT, done.index, buffer, 0, 0);
	}
	streaming(source.video, OUTPUT, false);
	require(!media_capture_service_finish(service), "encoder-finish");
	media_capture_service_close(service);
	require(!pthread_join(rx, NULL), "RX-join");
	for (index = 0; index < 2; index++) {
		int status;

		require(waitpid(children[index], &status, 0) == children[index] &&
			WIFEXITED(status) && !WEXITSTATUS(status), "pipeline-child-result");
		children[index] = 0;
	}
	streaming(receiver.video, OUTPUT, false);
	close(receiver.video);
	close(source.video);
	for (index = 0; index < 3; index++)
		require(source.uses[index] > 1 && receiver.uses[index] > 1, "A-C-pool-rotation");
	for (index = 0; index < FRAME_COUNT; index++)
		require(receiver.recorded[index] && receiver.seen[index], "all-submitted-images");
	release_pool(&receiver);
	release_pool(&source);
	require(!media_capture_channel_destroy(first) && !media_capture_channel_destroy(second), "binder-cleanup");
	pthread_mutex_destroy(&source.lock);
	pthread_cond_destroy(&source.condition);
	pthread_mutex_destroy(&receiver.lock);
	pthread_cond_destroy(&receiver.condition);
	printf("ABC_LINUX_CASE_PASS format=%s width=%u height=%u frames=%u pools=3+3+3 processes=3 binder_hops=2 "
		"pixel_id=pass PSNR_Y=%.3f PSNR_U=%.3f PSNR_V=%.3f submitted=%u received=%u\n",
		yuyv ? "YUYV" : "VP8", width, height, FRAME_COUNT, receiver.minimum[0], receiver.minimum[1], receiver.minimum[2], FRAME_COUNT, FRAME_COUNT);
}

static bool try_dequeue(int fd, enum v4l2_buf_type type, struct completed *done,
			unsigned *flags, unsigned timeout)
{
	uint64_t until = milliseconds() + timeout;
	struct v4l2_plane plane = { 0 };
	struct v4l2_buffer buffer = { .type = type, .memory = V4L2_MEMORY_DMABUF,
		.m.planes = &plane, .length = 1 };

	do {
		if (!ioctl(fd, VIDIOC_DQBUF, &buffer)) {
			*done = (struct completed) { .index = buffer.index, .used = plane.bytesused,
				.timestamp = (uint64_t)buffer.timestamp.tv_sec * 1000000000 + buffer.timestamp.tv_usec * 1000 };
			*flags = buffer.flags;
			return true;
		}
		require(errno == EAGAIN || errno == EINTR, "fault-DQBUF");
		usleep(1000);
	} while (milliseconds() < until);
	return false;
}

static void identity_of_device(int fd, char identity[32])
{
	struct v4l2_capability cap;

	checked_ioctl(fd, VIDIOC_QUERYCAP, &cap, "fault-QUERYCAP");
	require(!strncmp((char *)cap.bus_info, "virtio:", 7), "fault-bus-identity");
	snprintf(identity, 32, "%.24s", cap.bus_info + 7);
}

static void bind_device(const char *identity, bool bind)
{
	char path[128];
	int fd;

	snprintf(path, sizeof(path), "/sys/bus/virtio/drivers/virtio_video_v10/%s", bind ? "bind" : "unbind");
	fd = open(path, O_WRONLY | O_CLOEXEC);
	require(fd >= 0 && write(fd, identity, strlen(identity)) == (ssize_t)strlen(identity),
		bind ? "fault-bind" : "fault-unbind");
	close(fd);
}

static void fault_receiver(struct run *receiver, unsigned fourcc)
{
	size_t capacity;

	receiver->video = discover("loopback-rx");
	capacity = format(receiver, OUTPUT, fourcc, true);
	request_buffers(receiver->video, OUTPUT);
	allocate_pool(receiver, capacity, "C-fault");
	enqueue(receiver->video, OUTPUT, 0, &receiver->buffers[0], 0, 0);
	streaming(receiver->video, OUTPUT, true);
	usleep(30000);
}

static void fault_transmitter(struct run *transmitter, unsigned fourcc)
{
	size_t capacity;

	transmitter->video = discover("tx");
	capacity = format(transmitter, INPUT, fourcc, true);
	request_buffers(transmitter->video, INPUT);
	allocate_pool(transmitter, capacity, "B-fault");
	streaming(transmitter->video, INPUT, true);
}

static void fault_cancel_unbind(void)
{
	struct run receiver = { .width = 320, .height = 240, .session = 7001 };
	uint64_t start;
	char identity[32];
	struct pollfd waiting;

	fault_receiver(&receiver, V4L2_PIX_FMT_NV12);
	start = milliseconds();
	streaming(receiver.video, OUTPUT, false);
	require(milliseconds() - start < 2000, "cancel-bounded");
	close(receiver.video);
	release_pool(&receiver);
	puts("ABC_FAULT_PASS case=pending-RX-cancel bounded_ms=2000");
	fault_receiver(&receiver, V4L2_PIX_FMT_NV12);
	identity_of_device(receiver.video, identity);
	start = milliseconds();
	bind_device(identity, false);
	waiting = (struct pollfd) { .fd = receiver.video, .events = POLLIN };
	require(poll(&waiting, 1, 2000) > 0 && waiting.revents & (POLLERR | POLLHUP), "unbind-wakes-poll");
	close(receiver.video);
	release_pool(&receiver);
	bind_device(identity, true);
	require(milliseconds() - start < 2000, "unbind-bounded");
	puts("ABC_FAULT_PASS case=RX-unbind-pending rebind=pass bounded_ms=2000");
}

static void fault_session(bool decode_failure)
{
	struct run receiver = { .width = 320, .height = 240, .session = 7002 };
	struct run transmitter = { .width = 320, .height = 240, .session = 7002 };
	char rx_identity[32], tx_identity[32];
	struct completed done;
	unsigned flags;
	uint64_t start;

	receiver.yuyv = transmitter.yuyv = !decode_failure;
	fault_receiver(&receiver, decode_failure ? V4L2_PIX_FMT_NV12 : V4L2_PIX_FMT_YUYV);
	fault_transmitter(&transmitter, decode_failure ? V4L2_PIX_FMT_VP8 : V4L2_PIX_FMT_YUYV);
	identity_of_device(receiver.video, rx_identity);
	identity_of_device(transmitter.video, tx_identity);
	if (decode_failure) {
		cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
		memset(transmitter.buffers[0].data, 0xff, 64);
		cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
		enqueue(transmitter.video, INPUT, 0, &transmitter.buffers[0], 64, 0);
		done = dequeue(transmitter.video, INPUT);
		require(done.used == 64, "corrupt-packet-TX-handoff");
	} else {
		uint8_t *reference = reference_yuyv(&transmitter, 0);
		size_t size = (size_t)transmitter.width * transmitter.height * 2;

		cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
		memcpy(transmitter.buffers[0].data, reference, size);
		cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
		free(reference);
		enqueue(transmitter.video, INPUT, 0, &transmitter.buffers[0], size, 0);
		dequeue(transmitter.video, INPUT);
		dequeue(receiver.video, OUTPUT);
		enqueue(receiver.video, OUTPUT, 0, &receiver.buffers[0], 0, 0);
		usleep(30000);
		bind_device(tx_identity, false);
	}
	start = milliseconds();
	require(try_dequeue(receiver.video, OUTPUT, &done, &flags, 2000) &&
		flags & V4L2_BUF_FLAG_ERROR, "session-abort-visible-RX-error");
	streaming(receiver.video, OUTPUT, false);
	close(receiver.video);
	if (decode_failure)
		streaming(transmitter.video, INPUT, false);
	close(transmitter.video);
	release_pool(&receiver);
	release_pool(&transmitter);
	bind_device(rx_identity, false);
	bind_device(rx_identity, true);
	if (decode_failure)
		bind_device(tx_identity, false);
	bind_device(tx_identity, true);
	require(milliseconds() - start < 2000, "session-abort-bounded");
	printf("ABC_FAULT_PASS case=%s RX_error=visible rebind=pass\n",
		decode_failure ? "decode-failure" : "TX-reset");
}

static void fault_backpressure(void)
{
	struct run receiver = { .width = 320, .height = 240, .session = 7003, .yuyv = true };
	struct run transmitter = { .width = 320, .height = 240, .session = 7003, .yuyv = true };
	unsigned submitted, flags, frame;
	struct completed done;
	bool blocked = false;
	size_t size = (size_t)receiver.width * receiver.height * 2;

	fault_receiver(&receiver, V4L2_PIX_FMT_YUYV);
	fault_transmitter(&transmitter, V4L2_PIX_FMT_YUYV);
	for (submitted = 0; submitted < 12; submitted++) {
		unsigned index = submitted % 3;
		uint8_t *reference = reference_yuyv(&transmitter, submitted);

		cpu_sync(&transmitter.buffers[index], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
		memcpy(transmitter.buffers[index].data, reference, size);
		cpu_sync(&transmitter.buffers[index], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
		free(reference);
		enqueue(transmitter.video, INPUT, index, &transmitter.buffers[index], size, submitted * 33333000ULL);
		if (!try_dequeue(transmitter.video, INPUT, &done, &flags, 150)) {
			blocked = true;
			break;
		}
		require(!(flags & V4L2_BUF_FLAG_ERROR), "backpressure-TX-state");
	}
	require(blocked && submitted >= 4 && submitted <= 8, "bounded-loop-backpressure");
	for (frame = 0; frame <= submitted; frame++) {
		uint8_t *reference = reference_yuyv(&receiver, frame);

		done = dequeue(receiver.video, OUTPUT);
		cpu_sync(&receiver.buffers[0], DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
		require(!abc_validate_yuyv(receiver.buffers[0].data, done.used, reference, size), "backpressure-pixels");
		cpu_sync(&receiver.buffers[0], DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
		free(reference);
		if (frame < submitted)
			enqueue(receiver.video, OUTPUT, 0, &receiver.buffers[0], 0, 0);
	}
	done = dequeue(transmitter.video, INPUT);
	require(done.used == size, "backpressure-resume-TX");
	streaming(transmitter.video, INPUT, false);
	streaming(receiver.video, OUTPUT, false);
	close(transmitter.video);
	close(receiver.video);
	release_pool(&transmitter);
	release_pool(&receiver);
	printf("ABC_FAULT_PASS case=RX-no-buffer TX_backpressure=pass accepted_before_block=%u images=%u\n",
		submitted, submitted + 1);
}

static void fault_encoder(void)
{
	struct run encoder = { .width = 320, .height = 240, .session = 7004 };
	struct completed done;
	unsigned index, flags;
	size_t capacity;
	uint64_t start;

	encoder.video = discover("virtio-video-v10-encoder");
	capacity = format(&encoder, INPUT, V4L2_PIX_FMT_NV12, false);
	format(&encoder, OUTPUT, V4L2_PIX_FMT_VP8, false);
	request_buffers(encoder.video, INPUT);
	request_buffers(encoder.video, OUTPUT);
	allocate_pool(&encoder, capacity, "A-fault");
	for (index = 0; index < 3; index++) {
		cpu_sync(&encoder.buffers[index], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
		require(!abc_reference_nv12(encoder.buffers[index].data, capacity, 320, 240,
			(struct abc_identity) { 7004, index }), "encoder-fault-pattern");
		cpu_sync(&encoder.buffers[index], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
	}
	enqueue(encoder.video, INPUT, 0, &encoder.buffers[0], 320 * 240 * 3 / 2, 0);
	streaming(encoder.video, INPUT, true);
	dequeue(encoder.video, INPUT);
	for (index = 1; index < 3; index++)
		enqueue(encoder.video, INPUT, index, &encoder.buffers[index], 320 * 240 * 3 / 2, index * 33333000ULL);
	require(!try_dequeue(encoder.video, INPUT, &done, &flags, 100), "encoder-no-B-backpressure");
	start = milliseconds();
	streaming(encoder.video, INPUT, false);
	close(encoder.video);
	require(milliseconds() - start < 2000, "encoder-cancel-bounded");
	release_pool(&encoder);
	puts("ABC_FAULT_PASS case=encoder-backpressure pending_input=cancelled bounded_ms=2000");
}

static int exit_callback(void *opaque)
{
	struct media_frame_event *event = opaque;
	struct run *consumer = event->user_data;
	struct stat identity;

	require(!fstat(event->frame.dmabuf_fd, &identity), "exit-imported-FD");
	if (consumer) {
		struct pool_buffer borrowed = { .fd = event->frame.dmabuf_fd,
			.capacity = event->frame.sizeimage };

		enqueue(consumer->video, INPUT, event->frame.buffer_index, &borrowed,
			event->frame.bytesused, event->frame.timestamp);
		dequeue(consumer->video, INPUT);
	}
	puts("ABC_PEER_EXIT_TRIGGERED imported_fd=valid callback_reply=withheld");
	fflush(NULL);
	_exit(0);
}

static void fault_binder_exit(void)
{
	unsigned hop;

	for (hop = 0; hop < 2; hop++) {
		struct media_capture_channel *channel = media_capture_channel_create();
		struct media_capture_service *service;
		struct run producer = { .width = 320, .height = 240, .session = 7005 };
		struct frame_info frame;
		pid_t child;
		int status;
		uint64_t start;

		require(channel != NULL, "exit-channel");
		service = media_capture_service_open(media_capture_channel_path(channel));
		require(service != NULL, "exit-service");
		allocate_pool(&producer, 320 * 240 * 3 / 2 + 4096, "exit-fixture");
		child = fork();
		require(child >= 0, "exit-fork");
		if (!child) {
			struct media_capture_client *client;
			struct run consumer = { .width = 320, .height = 240 };

			media_capture_service_close(service);
			if (!hop) {
				consumer.video = discover("virtio-video-v10-encoder");
				format(&consumer, INPUT, V4L2_PIX_FMT_NV12, false);
				format(&consumer, OUTPUT, V4L2_PIX_FMT_VP8, false);
				request_buffers(consumer.video, INPUT);
				request_buffers(consumer.video, OUTPUT);
				streaming(consumer.video, INPUT, true);
			}
			client = media_capture_client_open(media_capture_channel_path(channel));
			require(client && !media_capture_register_callback(client, exit_callback, hop ? NULL : &consumer), "exit-register");
			media_capture_dispatch_callbacks(client);
			_exit(1);
		}
		require(!media_capture_service_wait_callback(service), "exit-service-ready");
		frame = (struct frame_info) { .width = 320, .height = 240,
			.fourcc = hop ? MEDIA_PIX_FMT_VP8 : MEDIA_PIX_FMT_NV12,
			.bytesused = hop ? 64 : 320 * 240 * 3 / 2,
			.sizeimage = producer.buffers[0].capacity, .session = 7005,
			.dmabuf_fd = producer.buffers[0].fd };
		start = milliseconds();
		require(media_capture_deliver_frame(service, &frame) == -EPIPE, "binder-peer-death");
		require(milliseconds() - start < 2000 && waitpid(child, &status, 0) == child &&
			WIFEXITED(status) && !WEXITSTATUS(status), "binder-exit-bounded");
		media_capture_service_close(service);
		release_pool(&producer);
		require(!media_capture_channel_destroy(channel), "exit-channel-cleanup");
		printf("ABC_FAULT_PASS case=%s Binder_dead_reply=pass bounded_ms=2000\n", hop ? "sender-exit" : "encoder-exit");
	}
}

static void fault_capture(void)
{
	struct run source = { .width = 320, .height = 240, .session = 7010 };
	size_t capacity;
	unsigned iteration;
	char identity[32];
	struct v4l2_requestbuffers release = { .type = OUTPUT, .memory = V4L2_MEMORY_DMABUF };

	source.video = discover("source");
	capacity = format(&source, OUTPUT, V4L2_PIX_FMT_NV12, true);
	allocate_pool(&source, capacity, "A-restart");
	for (iteration = 0; iteration < 2; iteration++) {
		struct completed done;
		struct abc_identity pixels;

		format(&source, OUTPUT, V4L2_PIX_FMT_NV12, true);
		request_buffers(source.video, OUTPUT);
		enqueue(source.video, OUTPUT, 0, &source.buffers[0], 0, 0);
		streaming(source.video, OUTPUT, true);
		done = dequeue(source.video, OUTPUT);
		cpu_sync(&source.buffers[0], DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
		pixels = image_identity(&source, &source.buffers[0], done.used);
		require(pixels.session == source.session && !pixels.frame, "capture-new-session-pixels");
		cpu_sync(&source.buffers[0], DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
		streaming(source.video, OUTPUT, false);
		checked_ioctl(source.video, VIDIOC_REQBUFS, &release, "capture-release-resources");
		source.session++;
	}
	puts("ABC_FAULT_PASS case=capture-restart same_DMA_BUFs=pass pixel_session=pass");
	format(&source, OUTPUT, V4L2_PIX_FMT_NV12, true);
	request_buffers(source.video, OUTPUT);
	enqueue(source.video, OUTPUT, 0, &source.buffers[0], 0, 0);
	streaming(source.video, OUTPUT, true);
	identity_of_device(source.video, identity);
	bind_device(identity, false);
	close(source.video);
	cpu_sync(&source.buffers[0], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
	memset(source.buffers[0].data, 0xa5, capacity);
	cpu_sync(&source.buffers[0], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
	usleep(30000);
	cpu_sync(&source.buffers[0], DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
	for (iteration = 0; iteration < capacity; iteration++)
		require(source.buffers[0].data[iteration] == 0xa5, "capture-unbind-stops-DMA");
	cpu_sync(&source.buffers[0], DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
	bind_device(identity, true);
	release_pool(&source);
	puts("ABC_FAULT_PASS case=capture-unbind no_late_DMA=pass rebind=pass");
}

static bool socket_fault_case(void)
{
	char command[4096], mode[32];
	FILE *file = fopen("/proc/cmdline", "r");
	char *option;
	struct run transmitter = { .width = 320, .height = 240, .session = 8001, .yuyv = true };
	struct completed done;
	unsigned flags;
	size_t size = 320 * 240 * 2;
	uint64_t start;
	uint8_t *reference;

	require(file && fgets(command, sizeof(command), file), "socket-cmdline");
	fclose(file);
	option = strstr(command, "abc.socket=");
	if (!option)
		return false;
	require(sscanf(option, "abc.socket=%31s", mode) == 1, "socket-mode");
	fault_transmitter(&transmitter, V4L2_PIX_FMT_YUYV);
	reference = reference_yuyv(&transmitter, 0);
	cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
	memcpy(transmitter.buffers[0].data, reference, size);
	cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
	free(reference);
	enqueue(transmitter.video, INPUT, 0, &transmitter.buffers[0], size, 0);
	start = milliseconds();
	if (!strcmp(mode, "pending-cancel")) {
		require(!try_dequeue(transmitter.video, INPUT, &done, &flags, 300), "pending-socket-not-completed");
		streaming(transmitter.video, INPUT, false);
		require(milliseconds() - start < 1000, "pending-socket-cancel-bounded");
		cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
		memset(transmitter.buffers[0].data, 0xa5, size);
		cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
	} else {
		require(try_dequeue(transmitter.video, INPUT, &done, &flags, 5000) &&
			flags & V4L2_BUF_FLAG_ERROR, "socket-error-propagation");
		streaming(transmitter.video, INPUT, false);
	}
	close(transmitter.video);
	release_pool(&transmitter);
	printf("ABC_SOCKET_FAULT_PASS mode=%s bounded_ms=%llu\n", mode,
		(unsigned long long)(milliseconds() - start));
	puts("ABC_LINUX_SUITE_PASS scope=socket-fault-only");
	return true;
}

static void fault_sender_exit(void)
{
	struct run receiver = { .width = 320, .height = 240, .session = 7013, .yuyv = true };
	struct completed done;
	char identity[32], ready;
	int pipefd[2], status;
	unsigned flags;
	pid_t child;
	uint64_t start;

	fault_receiver(&receiver, V4L2_PIX_FMT_YUYV);
	identity_of_device(receiver.video, identity);
	require(!pipe2(pipefd, O_CLOEXEC), "sender-exit-pipe");
	child = fork();
	require(child >= 0, "sender-exit-fork");
	if (!child) {
		struct run transmitter = { .width = 320, .height = 240, .session = 7013, .yuyv = true };
		uint8_t *reference;
		size_t size = 320 * 240 * 2;

		close(receiver.video);
		release_pool(&receiver);
		close(pipefd[0]);
		fault_transmitter(&transmitter, V4L2_PIX_FMT_YUYV);
		reference = reference_yuyv(&transmitter, 0);
		cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
		memcpy(transmitter.buffers[0].data, reference, size);
		cpu_sync(&transmitter.buffers[0], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
		free(reference);
		enqueue(transmitter.video, INPUT, 0, &transmitter.buffers[0], size, 0);
		dequeue(transmitter.video, INPUT);
		ready = 1;
		require(write(pipefd[1], &ready, 1) == 1, "sender-exit-ready");
		for (;;)
			pause();
	}
	close(pipefd[1]);
	require(read(pipefd[0], &ready, 1) == 1, "sender-exit-active");
	close(pipefd[0]);
	dequeue(receiver.video, OUTPUT);
	enqueue(receiver.video, OUTPUT, 0, &receiver.buffers[0], 0, 0);
	usleep(30000);
	start = milliseconds();
	require(!kill(child, SIGKILL) && waitpid(child, &status, 0) == child && WIFSIGNALED(status), "sender-kill");
	require(try_dequeue(receiver.video, OUTPUT, &done, &flags, 2000) &&
		flags & V4L2_BUF_FLAG_ERROR, "sender-exit-RX-error");
	streaming(receiver.video, OUTPUT, false);
	close(receiver.video);
	release_pool(&receiver);
	bind_device(identity, false);
	bind_device(identity, true);
	require(milliseconds() - start < 2000, "sender-exit-bounded");
	puts("ABC_FAULT_PASS case=sender-SIGKILL active_TX=closed RX_error=visible");
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	signal(SIGALRM, deadline);
	alarm(120);
	if (getpid() == 1) {
		mkdir("/dev", 0755);
		mkdir("/proc", 0755);
		mkdir("/sys", 0755);
		mkdir("/tmp", 01777);
		require(!mount("devtmpfs", "/dev", "devtmpfs", 0, NULL) || errno == EBUSY, "mount-dev");
		require(!mount("proc", "/proc", "proc", 0, NULL), "mount-proc");
		require(!mount("sysfs", "/sys", "sysfs", 0, NULL), "mount-sys");
	}
	if (socket_fault_case())
		finish(0);
	run_case(320, 240, false);
	run_case(640, 480, false);
	run_case(320, 240, true);
	run_case(640, 480, true);
	fault_cancel_unbind();
	fault_session(true);
	fault_session(false);
	fault_backpressure();
	fault_encoder();
	fault_binder_exit();
	fault_capture();
	fault_sender_exit();
	run_case(320, 240, false);
	puts("ABC_RESTART_PASS after=encoder-cancel,RX-unbind,TX-reset,decode-failure");
	puts("ABC_LINUX_SUITE_PASS codec=NV12-VP8-NV12,YUYV resolutions=2 frames=320");
	finish(0);
	return 0;
}
