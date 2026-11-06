#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

struct buffer {
	int fd;
	size_t capacity;
	uint8_t *data;
};

static void finish(int result)
{
	fflush(NULL);
	if (getpid() == 1) {
		sync();
		reboot(RB_POWER_OFF);
		for (;;)
			pause();
	}
	exit(result);
}

static void require(int okay, const char *operation)
{
	if (okay)
		return;
	fprintf(stderr, "V10_ENCODER_SMOKE_FAIL operation=%s errno=%d (%s)\n",
		operation, errno, strerror(errno));
	finish(1);
}

static void checked_ioctl(int fd, unsigned long request, void *argument, const char *name)
{
	int result;

	do {
		result = ioctl(fd, request, argument);
	} while (result < 0 && errno == EINTR);
	require(result == 0, name);
}

static int open_encoder(void)
{
	DIR *directory = opendir("/sys/class/video4linux");
	struct dirent *entry;
	int found = -1;

	require(directory != NULL, "video-discovery");
	while ((entry = readdir(directory))) {
		char path[512];
		struct v4l2_capability capability;
		int fd;

		if (strncmp(entry->d_name, "video", 5))
			continue;
		snprintf(path, sizeof(path), "/dev/%s", entry->d_name);
		fd = open(path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0)
			continue;
		if (!ioctl(fd, VIDIOC_QUERYCAP, &capability) &&
		    !strcmp((char *)capability.driver, "virtio-video") &&
		    (capability.device_caps & V4L2_CAP_VIDEO_M2M_MPLANE)) {
			printf("V10_ENCODER_DISCOVER card=%s bus=%s\n", capability.card,
			       capability.bus_info);
			found = fd;
			break;
		}
		close(fd);
	}
	closedir(directory);
	require(found >= 0, "encoder-not-found");
	return found;
}

static size_t format(int fd, enum v4l2_buf_type type, unsigned int width,
		     unsigned int height)
{
	struct v4l2_format format = { .type = type };

	format.fmt.pix_mp.width = width;
	format.fmt.pix_mp.height = height;
	format.fmt.pix_mp.pixelformat = type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE ?
		V4L2_PIX_FMT_NV12 : V4L2_PIX_FMT_VP8;
	checked_ioctl(fd, VIDIOC_S_FMT, &format, "S_FMT");
	require(format.fmt.pix_mp.width == width && format.fmt.pix_mp.height == height &&
		format.fmt.pix_mp.num_planes == 1, "negotiated-format");
	return format.fmt.pix_mp.plane_fmt[0].sizeimage;
}

static void allocate(int heap, struct buffer *buffer, size_t capacity)
{
	struct dma_heap_allocation_data allocation = {
		.len = capacity, .fd_flags = O_RDWR | O_CLOEXEC,
	};

	checked_ioctl(heap, DMA_HEAP_IOCTL_ALLOC, &allocation, "DMA_HEAP_ALLOC");
	buffer->fd = allocation.fd;
	buffer->capacity = capacity;
	buffer->data = mmap(NULL, capacity, PROT_READ | PROT_WRITE, MAP_SHARED, buffer->fd, 0);
	require(buffer->data != MAP_FAILED, "DMA_MMAP");
}

static void cpu_sync(struct buffer *buffer, uint64_t flags)
{
	struct dma_buf_sync sync = { .flags = flags };

	checked_ioctl(buffer->fd, DMA_BUF_IOCTL_SYNC, &sync, "DMA_CPU_SYNC");
}

static void enqueue(int fd, enum v4l2_buf_type type, unsigned int index,
		    struct buffer *buffer, size_t used, unsigned int frame)
{
	struct v4l2_plane plane = {
		.m.fd = buffer->fd, .length = buffer->capacity, .bytesused = used,
	};
	struct v4l2_buffer request = {
		.type = type, .memory = V4L2_MEMORY_DMABUF, .index = index,
		.m.planes = &plane, .length = 1,
		.timestamp = { .tv_sec = frame / 30, .tv_usec = (frame % 30) * 33333 },
	};

	checked_ioctl(fd, VIDIOC_QBUF, &request, "QBUF");
}

static size_t dequeue(int fd, enum v4l2_buf_type type, unsigned int index,
		      unsigned int frame)
{
	struct v4l2_plane plane;
	struct v4l2_buffer request = {
		.type = type, .memory = V4L2_MEMORY_DMABUF, .m.planes = &plane, .length = 1,
	};
	struct timeval start, now;
	int result;

	gettimeofday(&start, NULL);
	for (;;) {
		result = ioctl(fd, VIDIOC_DQBUF, &request);
		if (!result)
			break;
		require(errno == EAGAIN || errno == EINTR, "DQBUF");
		gettimeofday(&now, NULL);
		require(now.tv_sec - start.tv_sec < 15, "DQBUF-deadline");
		usleep(1000);
	}
	require(request.index == index && !(request.flags & V4L2_BUF_FLAG_ERROR), "DQBUF-identity");
	require(request.timestamp.tv_sec == frame / 30 &&
		request.timestamp.tv_usec == (frame % 30) * 33333, "DQBUF-timestamp");
	return plane.bytesused;
}

static void run(unsigned int width, unsigned int height)
{
	enum v4l2_buf_type input_type = V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE;
	enum v4l2_buf_type output_type = V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE;
	struct buffer inputs[3], outputs[3];
	int fd = open_encoder();
	int heap = open("/dev/dma_heap/default_cma_region", O_RDWR | O_CLOEXEC);
	size_t input_capacity, output_capacity, raw_size = (size_t)width * height * 3 / 2;
	unsigned int index, frame;
	uint64_t total = 0;

	if (heap < 0)
		heap = open("/dev/dma_heap/system", O_RDWR | O_CLOEXEC);
	require(heap >= 0, "DMA_HEAP_OPEN");
	input_capacity = format(fd, input_type, width, height);
	output_capacity = format(fd, output_type, width, height);
	for (index = 0; index < 2; index++) {
		struct v4l2_requestbuffers request = {
			.type = index ? output_type : input_type, .memory = V4L2_MEMORY_DMABUF, .count = 3,
		};

		checked_ioctl(fd, VIDIOC_REQBUFS, &request, "REQBUFS");
		require(request.count == 3, "three-buffers");
	}
	for (index = 0; index < 3; index++) {
		allocate(heap, &inputs[index], input_capacity);
		allocate(heap, &outputs[index], output_capacity);
	}
	for (frame = 0; frame < 64; frame++) {
		size_t used;

		index = frame % 3;
		cpu_sync(&inputs[index], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
		memset(inputs[index].data, 64 + frame % 128, (size_t)width * height);
		memset(inputs[index].data + (size_t)width * height, 128, raw_size / 3);
		cpu_sync(&inputs[index], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
		enqueue(fd, input_type, index, &inputs[index], raw_size, frame);
		if (!frame)
			checked_ioctl(fd, VIDIOC_STREAMON, &input_type, "INPUT_STREAMON");
		require(dequeue(fd, input_type, index, frame) == raw_size, "early-input-return");
		cpu_sync(&inputs[index], DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
		memset(inputs[index].data, 0xa5, raw_size);
		cpu_sync(&inputs[index], DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
		enqueue(fd, output_type, index, &outputs[index], 0, frame);
		if (!frame)
			checked_ioctl(fd, VIDIOC_STREAMON, &output_type, "OUTPUT_STREAMON");
		used = dequeue(fd, output_type, index, frame);
		require(used >= 3 && used <= output_capacity, "VP8-packet-length");
		cpu_sync(&outputs[index], DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
		if (!frame) {
			uint8_t *packet = outputs[index].data;

			require(used >= 10 && !(packet[0] & 1) && packet[3] == 0x9d &&
				packet[4] == 1 && packet[5] == 0x2a &&
				((packet[6] | packet[7] << 8) & 0x3fff) == width &&
				((packet[8] | packet[9] << 8) & 0x3fff) == height, "VP8-keyframe");
		}
		cpu_sync(&outputs[index], DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
		total += used;
	}
	{
		struct v4l2_encoder_cmd command = { .cmd = V4L2_ENC_CMD_STOP };

		checked_ioctl(fd, VIDIOC_ENCODER_CMD, &command, "ENCODER_DRAIN");
	}
	checked_ioctl(fd, VIDIOC_STREAMOFF, &input_type, "INPUT_STREAMOFF");
	checked_ioctl(fd, VIDIOC_STREAMOFF, &output_type, "OUTPUT_STREAMOFF");
	close(fd);
	for (index = 0; index < 3; index++) {
		munmap(inputs[index].data, inputs[index].capacity);
		munmap(outputs[index].data, outputs[index].capacity);
		close(inputs[index].fd);
		close(outputs[index].fd);
	}
	close(heap);
	printf("V10_LINUX_ENCODER_SMOKE_PASS width=%u height=%u frames=64 pools=3+3 bytes=%llu early_a=pass\n",
		width, height, (unsigned long long)total);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	if (getpid() == 1) {
		mkdir("/dev", 0755);
		mkdir("/proc", 0755);
		mkdir("/sys", 0755);
		require(!mount("devtmpfs", "/dev", "devtmpfs", 0, NULL), "mount-devtmpfs");
		require(!mount("proc", "/proc", "proc", 0, NULL), "mount-proc");
		require(!mount("sysfs", "/sys", "sysfs", 0, NULL), "mount-sysfs");
	}
	run(320, 240);
	run(640, 480);
	puts("V10_ENCODER_SMOKE_SUITE_PASS note=not-ABC-image-acceptance");
	finish(0);
	return 0;
}
