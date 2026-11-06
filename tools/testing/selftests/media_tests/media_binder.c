// SPDX-License-Identifier: GPL-2.0
/* Private raw-Binder transport behind media_capture_register_callback(). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <linux/android/binderfs.h>
#include <linux/dma-heap.h>
#include <poll.h>
#include <sched.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "media_pipeline.h"

#define MAP_SIZE (1024U * 1024U)
enum { REGISTER = 1, FRAME, FINISH, STOP };
struct endpoint { int fd; void *map; unsigned char bytes[4096]; size_t used, size; };
struct event { uint32_t command; struct binder_transaction_data transaction; };
struct wire_frame {
	uint32_t version, sequence, width, height, fourcc, bytesused;
	uint32_t buffer_index, reserved;
	uint32_t sizeimage, session;
	uint64_t timestamp;
	uint64_t inode, device;
	struct binder_fd_object fd;
};
struct wire_reply {
	int32_t status;
	uint32_t sequence, session, reserved;
	uint64_t timestamp;
};
struct callback_registration { struct flat_binder_object binder; };
struct media_capture_channel { char directory[64]; char device[128]; };
struct media_capture_service { struct endpoint ep; uint32_t handle; };
struct media_capture_client {
	struct endpoint ep;
	uint32_t binder_handle;
	uint64_t user_data;
	media_frame_callback callback;
	bool registered;
};

static int put_command(struct endpoint *ep, uint32_t command, const void *payload)
{
	unsigned char buffer[4 + sizeof(struct binder_transaction_data)];
	struct binder_write_read wr = { 0 };
	int ret;
	size_t len = 4 + _IOC_SIZE(command);

	if (len > sizeof(buffer))
		return -E2BIG;
	memcpy(buffer, &command, 4);
	if (_IOC_SIZE(command))
		memcpy(buffer + 4, payload, _IOC_SIZE(command));
	wr.write_size = len;
	wr.write_buffer = (uintptr_t)buffer;
	do { ret = ioctl(ep->fd, BINDER_WRITE_READ, &wr); } while (ret < 0 && errno == EINTR);
	if (ret < 0 || wr.write_consumed != len)
		return ret < 0 ? -errno : -EIO;
	return 0;
}

static int endpoint_open(struct endpoint *ep, const char *path)
{
	memset(ep, 0, sizeof(*ep));
	ep->fd = open(path, O_RDWR | O_CLOEXEC | O_NONBLOCK);
	if (ep->fd < 0)
		return -errno;
	ep->map = mmap(NULL, MAP_SIZE, PROT_READ, MAP_PRIVATE, ep->fd, 0);
	if (ep->map == MAP_FAILED) {
		int error = errno;

		close(ep->fd);
		return -error;
	}
	{
		int ret = put_command(ep, BC_ENTER_LOOPER, NULL);

		if (ret) {
			munmap(ep->map, MAP_SIZE);
			close(ep->fd);
			return ret;
		}
	}
	return 0;
}

static int64_t clock_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return -1;
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int receive(struct endpoint *ep, struct event *event, int timeout_ms)
{
	int64_t deadline = clock_ms() + timeout_ms;

	for (;;) {
		uint32_t cmd;
		size_t size;
		const void *payload;

		while (ep->used == ep->size) {
			struct binder_write_read wr = { .read_size = sizeof(ep->bytes), .read_buffer = (uintptr_t)ep->bytes };
			struct pollfd pfd = { .fd = ep->fd, .events = POLLIN };
			int remaining = deadline - clock_ms();
			int ret;

			if (remaining <= 0)
				return -ETIMEDOUT;
			ret = poll(&pfd, 1, remaining);
			if (ret < 0 && errno == EINTR)
				continue;
			if (ret <= 0)
				return ret ? -errno : -ETIMEDOUT;
			if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))
				return -ENODEV;
			ret = ioctl(ep->fd, BINDER_WRITE_READ, &wr);
			if (ret < 0 && (errno == EINTR || errno == EAGAIN))
				continue;
			if (ret < 0 || !wr.read_consumed || wr.read_consumed > sizeof(ep->bytes))
				return -EIO;
			ep->used = 0;
			ep->size = wr.read_consumed;
		}
		if (ep->size - ep->used < 4)
			return -EPROTO;
		memcpy(&cmd, ep->bytes + ep->used, 4);
		size = 4 + _IOC_SIZE(cmd);
		if (size > ep->size - ep->used)
			return -EPROTO;
		payload = ep->bytes + ep->used + 4;
		ep->used += size;
		if (cmd == BR_INCREFS || cmd == BR_ACQUIRE) {
			struct binder_ptr_cookie object;

			memcpy(&object, payload, sizeof(object));
			if (put_command(ep, cmd == BR_INCREFS ? BC_INCREFS_DONE : BC_ACQUIRE_DONE, &object))
				return -EIO;
			continue;
		}
		if (cmd == BR_NOOP || cmd == BR_TRANSACTION_COMPLETE ||
		    cmd == BR_SPAWN_LOOPER || cmd == BR_RELEASE || cmd == BR_DECREFS)
			continue;
		*event = (struct event){ .command = cmd };
		if (cmd == BR_TRANSACTION || cmd == BR_REPLY)
			memcpy(&event->transaction, payload, sizeof(event->transaction));
		if (cmd == BR_NOOP || cmd == BR_TRANSACTION_COMPLETE || cmd == BR_SPAWN_LOOPER ||
		    cmd == BR_RELEASE || cmd == BR_DECREFS)
			continue;
		if (cmd == BR_DEAD_REPLY || cmd == BR_FAILED_REPLY || cmd == BR_TRANSACTION || cmd == BR_REPLY)
			return 0;
		return -EPROTO;
	}
}

static void *transaction_data(struct endpoint *ep, struct event *event, size_t size, size_t offsets)
{
	uintptr_t start = (uintptr_t)ep->map, data = event->transaction.data.ptr.buffer;
	uintptr_t off = event->transaction.data.ptr.offsets;

	if (event->transaction.data_size != size || event->transaction.offsets_size != offsets ||
	    data < start || size > MAP_SIZE || data - start > MAP_SIZE - size)
		return NULL;
	if (offsets && (off < start || offsets > MAP_SIZE || off - start > MAP_SIZE - offsets))
		return NULL;
	return (void *)data;
}

static int free_buffer(struct endpoint *ep, struct event *event)
{
	binder_uintptr_t address = event->transaction.data.ptr.buffer;

	return put_command(ep, BC_FREE_BUFFER, &address);
}

static int transaction(struct endpoint *ep, uint32_t command, uint32_t handle,
		uint32_t code, void *data, size_t size, binder_size_t *offsets, size_t offsets_size)
{
	struct binder_transaction_data tx = { .target.handle = handle, .code = code,
		.data_size = size, .offsets_size = offsets_size,
		.data.ptr.buffer = (uintptr_t)data, .data.ptr.offsets = (uintptr_t)offsets };
	return put_command(ep, command, &tx);
}

struct media_capture_channel *media_capture_channel_create(void)
{
	struct media_capture_channel *channel = calloc(1, sizeof(*channel));
	struct binderfs_device device = { .name = "media" };
	int fd, ret;

	if (!channel) {
		errno = ENOMEM;
		return NULL;
	}
	snprintf(channel->directory, sizeof(channel->directory),
		 "/tmp/media-binder.XXXXXX");
	if (!mkdtemp(channel->directory) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) ||
	    mount(NULL, channel->directory, "binder", 0, NULL))
		goto fail;
	snprintf(channel->device, sizeof(channel->device), "%s/binder-control", channel->directory);
	fd = open(channel->device, O_RDWR | O_CLOEXEC);
	if (fd < 0)
		goto fail_mount;
	ret = ioctl(fd, BINDER_CTL_ADD, &device);
	close(fd);
	if (ret)
		goto fail_mount;
	snprintf(channel->device, sizeof(channel->device), "%s/media", channel->directory);
	return channel;
fail_mount:
	umount(channel->directory);
fail:
	free(channel);
	return NULL;
}

const char *media_capture_channel_path(const struct media_capture_channel *channel)
{
	return channel ? channel->device : NULL;
}

int media_capture_channel_destroy(struct media_capture_channel *channel)
{
	int ret = 0;

	if (!channel)
		return -EINVAL;
	if (umount(channel->directory))
		ret = -errno;
	if (!ret && rmdir(channel->directory))
		ret = -errno;
	free(channel);
	return ret;
}

struct media_capture_service *media_capture_service_open(const char *path)
{
	struct media_capture_service *service = calloc(1, sizeof(*service));
	struct flat_binder_object manager = { .hdr.type = BINDER_TYPE_BINDER,
		.flags = FLAT_BINDER_FLAG_ACCEPTS_FDS };
	if (!service) {
		errno = ENOMEM;
		return NULL;
	}
	if (endpoint_open(&service->ep, path))
		goto fail;
	if (ioctl(service->ep.fd, BINDER_SET_CONTEXT_MGR_EXT, &manager))
		goto fail_ep;
	return service;
fail_ep:
	munmap(service->ep.map, MAP_SIZE); close(service->ep.fd);
fail:
	free(service); return NULL;
}

int media_capture_service_wait_callback(struct media_capture_service *service)
{
	struct event event;
	struct flat_binder_object object;
	int ret = receive(&service->ep, &event, 30000);

	if (ret)
		return ret;
	if (event.command != BR_TRANSACTION || event.transaction.code != REGISTER)
		return -EPROTO;
	if (!transaction_data(&service->ep, &event, sizeof(object), sizeof(binder_size_t)))
		return -EPROTO;
	memcpy(&object, (void *)(uintptr_t)event.transaction.data.ptr.buffer, sizeof(object));
	if (object.hdr.type != BINDER_TYPE_HANDLE || !object.handle)
		return -EPROTO;
	service->handle = object.handle;
	ret = put_command(&service->ep, BC_INCREFS, &service->handle);
	if (ret)
		return ret;
	ret = put_command(&service->ep, BC_ACQUIRE, &service->handle);
	if (ret)
		return ret;
	ret = transaction(&service->ep, BC_REPLY, 0, 0, NULL, 0, NULL, 0);
	if (ret)
		return ret;
	return free_buffer(&service->ep, &event);
}

int media_capture_deliver_frame(struct media_capture_service *service,
			       const struct frame_info *frame)
{
	struct wire_frame wire;
	struct stat identity;
	struct event event;
	struct wire_reply reply;
	binder_size_t offset = offsetof(struct wire_frame, fd);
	int ret;

	if (!service || media_frame_validate(frame))
		return -EINVAL;
	wire = (struct wire_frame){ .version = 3, .sequence = frame->sequence,
		.buffer_index = frame->buffer_index,
		.width = frame->width, .height = frame->height, .fourcc = frame->fourcc,
		.bytesused = frame->bytesused, .sizeimage = frame->sizeimage,
		.session = frame->session, .timestamp = frame->timestamp };
	if (fstat(frame->dmabuf_fd, &identity))
		return -errno;
	wire.inode = identity.st_ino; wire.device = identity.st_dev;
	wire.fd.hdr.type = BINDER_TYPE_FD; wire.fd.fd = frame->dmabuf_fd;
	ret = transaction(&service->ep, BC_TRANSACTION, service->handle, FRAME,
			&wire, sizeof(wire), &offset, sizeof(offset));
	if (ret)
		return ret;
	ret = receive(&service->ep, &event, 40000);
	if (ret)
		return ret;
	if (event.command == BR_DEAD_REPLY)
		return -EPIPE;
	if (event.command != BR_REPLY ||
	    !transaction_data(&service->ep, &event, sizeof(reply), 0))
		return -EPROTO;
	memcpy(&reply, (void *)(uintptr_t)event.transaction.data.ptr.buffer, sizeof(reply));
	ret = free_buffer(&service->ep, &event);
	if (ret)
		return ret;
	return reply.sequence == frame->sequence && reply.session == frame->session &&
	       reply.timestamp == frame->timestamp && !reply.reserved && reply.status <= 0 &&
	       reply.status >= -4095 ? reply.status : -EPROTO;
}

int media_capture_service_finish(struct media_capture_service *service)
{
	struct event event;
	int ret;

	ret = transaction(&service->ep, BC_TRANSACTION, service->handle, STOP, NULL, 0, NULL, 0);
	if (ret)
		return ret;
	ret = receive(&service->ep, &event, 10000);
	if (ret)
		return ret;
	if (event.command != BR_REPLY)
		return -EPIPE;
	return free_buffer(&service->ep, &event);
}

void media_capture_service_close(struct media_capture_service *service)
{
	if (!service)
		return;
	if (service->handle) {
		put_command(&service->ep, BC_RELEASE, &service->handle);
		put_command(&service->ep, BC_DECREFS, &service->handle);
	}
	munmap(service->ep.map, MAP_SIZE); close(service->ep.fd); free(service);
}

struct media_capture_client *media_capture_client_open(const char *path)
{
	struct media_capture_client *client = calloc(1, sizeof(*client));

	if (!client) {
		errno = ENOMEM;
		return NULL;
	}
	if (endpoint_open(&client->ep, path)) {
		int error = errno; free(client); errno = error; return NULL;
	}
	return client;
}

int media_capture_register_callback(struct media_capture_client *client,
				    media_frame_callback callback, void *user_data)
{
	struct callback_registration registration = {
		.binder = { .hdr.type = BINDER_TYPE_BINDER,
			.flags = FLAT_BINDER_FLAG_ACCEPTS_FDS,
			.binder = 0x12345000, .cookie = 0x12345678 },
	};
	struct event event;
	binder_size_t offset = offsetof(struct callback_registration, binder);
	int ret;

	if (!client || !callback || client->registered)
		return -EINVAL;
	ret = transaction(&client->ep, BC_TRANSACTION, 0, REGISTER, &registration,
			sizeof(registration), &offset, sizeof(offset));
	if (ret)
		return ret;
	ret = receive(&client->ep, &event, 10000);
	if (ret)
		return ret;
	if (event.command != BR_REPLY)
		return -EPROTO;
	ret = free_buffer(&client->ep, &event);
	if (ret)
		return ret;
	client->callback = callback;
	client->user_data = (uintptr_t)user_data;
	client->registered = true;
	return 0;
}

int media_capture_dispatch_callbacks(struct media_capture_client *client)
{
	struct event event;
	int ret;

	if (!client || !client->registered)
		return -EINVAL;
	for (;;) {
		struct wire_frame wire;
		struct media_frame_event local;
		struct wire_reply reply;
		binder_size_t offset = 0;

		ret = receive(&client->ep, &event, 90000);
		if (ret)
			return ret;
		if (event.command != BR_TRANSACTION)
			return -EPROTO;
		if (event.transaction.code == STOP) {
			ret = transaction(&client->ep, BC_REPLY, 0, 0, NULL, 0, NULL, 0);
			if (ret)
				return ret;
			return free_buffer(&client->ep, &event);
		}
		if (event.transaction.code != FRAME ||
		    !transaction_data(&client->ep, &event, sizeof(wire), sizeof(offset)))
			return -EPROTO;
		memcpy(&wire, (void *)(uintptr_t)event.transaction.data.ptr.buffer, sizeof(wire));
		memcpy(&offset, (void *)(uintptr_t)event.transaction.data.ptr.offsets, sizeof(offset));
		if (offset != offsetof(struct wire_frame, fd) ||
		    wire.fd.hdr.type != BINDER_TYPE_FD) {
			if (offset <= sizeof(wire) - sizeof(struct binder_fd_object)) {
				struct binder_fd_object imported;

				memcpy(&imported, (const char *)&wire + offset, sizeof(imported));
				if (imported.hdr.type == BINDER_TYPE_FD)
					close(imported.fd);
			}
			free_buffer(&client->ep, &event);
			return -EPROTO;
		}
		{
			struct stat identity;

			if (fstat(wire.fd.fd, &identity) ||
			    wire.inode != identity.st_ino || wire.device != identity.st_dev) {
				close(wire.fd.fd);
				free_buffer(&client->ep, &event);
				return -EPROTO;
			}
		}
		local = (struct media_frame_event){
			.frame = { .sequence = wire.sequence, .buffer_index = wire.buffer_index,
				.width = wire.width,
				.height = wire.height, .fourcc = wire.fourcc,
				.bytesused = wire.bytesused, .sizeimage = wire.sizeimage,
				.session = wire.session, .timestamp = wire.timestamp,
				.dmabuf_fd = wire.fd.fd },
			.producer_pid = event.transaction.sender_pid,
			.user_data = client->user_data ? (void *)(uintptr_t)client->user_data : NULL,
		};
		if (wire.version != 3 || wire.reserved || media_frame_validate(&local.frame)) {
			close(wire.fd.fd);
			free_buffer(&client->ep, &event);
			return -EPROTO;
		}
		reply = (struct wire_reply){ .sequence = wire.sequence,
			.session = wire.session, .timestamp = wire.timestamp,
			.status = client->callback(&local) };
		ret = transaction(&client->ep, BC_REPLY, 0, 0, &reply, sizeof(reply), NULL, 0);
		close(local.frame.dmabuf_fd);
		if (ret)
			return ret;
		ret = free_buffer(&client->ep, &event);
		if (ret)
			return ret;
	}
}

void media_capture_client_close(struct media_capture_client *client)
{
	if (!client)
		return;
	munmap(client->ep.map, MAP_SIZE); close(client->ep.fd); free(client);
}
