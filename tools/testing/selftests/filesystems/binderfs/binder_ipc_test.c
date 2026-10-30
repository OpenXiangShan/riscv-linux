// SPDX-License-Identifier: GPL-2.0
/* Binder IPC tests using only the kernel UAPI, without Android libraries. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/android/binder.h>
#include <linux/android/binderfs.h>

#include "../../kselftest_harness.h"

#define MAP_SIZE (1024 * 1024)
#define IO_TIMEOUT_MS 10000
#define TEST_TIMEOUT_SEC 120
#define ONEWAY_COUNT 64
#define CLIENT_COUNT 4
#define CLIENT_REPEAT 64
#define OBJECT_PTR ((binder_uintptr_t)0x12345000)
#define OBJECT_COOKIE ((binder_uintptr_t)0x12345678)
#define DEATH_COOKIE ((binder_uintptr_t)0x87654321)

enum operation {
	OP_ECHO = 1,
	OP_ONEWAY,
	OP_FD,
	OP_EXPORT,
	OP_STOP,
};

struct endpoint {
	int fd;
	void *map;
	unsigned char input[4096];
	size_t used;
	size_t size;
};

struct event {
	uint32_t command;
	struct binder_transaction_data transaction;
	binder_uintptr_t cookie;
};

FIXTURE(binder_ipc) {
	char directory[64];
	char device[PATH_MAX];
	char other_device[PATH_MAX];
	bool mounted;
	pid_t server;
	pid_t clients[CLIENT_COUNT];
	int server_events;
	struct endpoint client;
};

static void endpoint_close(struct endpoint *ep)
{
	if (ep->map && ep->map != MAP_FAILED)
		munmap(ep->map, MAP_SIZE);
	if (ep->fd >= 0)
		close(ep->fd);
	ep->map = NULL;
	ep->fd = -1;
}

/* Commands have a four-byte opcode with no padding before their payload. */
static void command_write(struct __test_metadata *_metadata,
			  struct endpoint *ep, uint32_t command,
			  const void *payload)
{
	unsigned char bytes[4 + sizeof(struct binder_transaction_data)];
	size_t size = sizeof(command) + _IOC_SIZE(command);
	struct binder_write_read wr = { 0 };
	int ret;

	ASSERT_LE(size, sizeof(bytes));
	memcpy(bytes, &command, sizeof(command));
	if (_IOC_SIZE(command))
		memcpy(bytes + sizeof(command), payload, _IOC_SIZE(command));
	wr.write_size = size;
	wr.write_buffer = (uintptr_t)bytes;
	do {
		ret = ioctl(ep->fd, BINDER_WRITE_READ, &wr);
	} while (ret < 0 && errno == EINTR);
	ASSERT_EQ(ret, 0) TH_LOG("Binder write opcode=%#x: %s", command, strerror(errno));
	ASSERT_EQ(wr.write_consumed, size);
}

static void endpoint_open(struct __test_metadata *_metadata,
			  struct endpoint *ep, const char *device)
{
	*ep = (struct endpoint){ .fd = -1 };
	ep->fd = open(device, O_RDWR | O_CLOEXEC | O_NONBLOCK);
	ASSERT_GE(ep->fd, 0) TH_LOG("open %s: %s", device, strerror(errno));
	ep->map = mmap(NULL, MAP_SIZE, PROT_READ, MAP_PRIVATE, ep->fd, 0);
	ASSERT_NE(ep->map, MAP_FAILED) TH_LOG("mmap: %s", strerror(errno));
	command_write(_metadata, ep, BC_ENTER_LOOPER, NULL);
}

static int64_t monotonic_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return -1;
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void event_read(struct __test_metadata *_metadata,
		       struct endpoint *ep, struct event *event)
{
	int64_t deadline = monotonic_ms() + IO_TIMEOUT_MS;

	for (;;) {
		uint32_t command;
		size_t size;
		const void *payload;

		while (ep->used == ep->size) {
			struct binder_write_read wr = {
				.read_size = sizeof(ep->input),
				.read_buffer = (uintptr_t)ep->input,
			};
			struct pollfd pfd = { .fd = ep->fd, .events = POLLIN };
			int remaining, ret;

			remaining = deadline - monotonic_ms();
			ASSERT_GT(remaining, 0) TH_LOG("Binder read timed out");
			ret = poll(&pfd, 1, remaining);
			if (ret < 0 && errno == EINTR)
				continue;
			ASSERT_GT(ret, 0) TH_LOG("Binder poll: %s", ret ? strerror(errno) : "timeout");
			ASSERT_EQ(pfd.revents & (POLLERR | POLLHUP | POLLNVAL), 0);
			ret = ioctl(ep->fd, BINDER_WRITE_READ, &wr);
			if (ret < 0 && (errno == EINTR || errno == EAGAIN))
				continue;
			ASSERT_EQ(ret, 0) TH_LOG("Binder read: %s", strerror(errno));
			ASSERT_GT(wr.read_consumed, 0);
			ASSERT_LE(wr.read_consumed, sizeof(ep->input));
			ep->used = 0;
			ep->size = wr.read_consumed;
		}

		ASSERT_GE(ep->size - ep->used, sizeof(command));
		memcpy(&command, ep->input + ep->used, sizeof(command));
		size = sizeof(command) + _IOC_SIZE(command);
		ASSERT_LE(size, ep->size - ep->used);
		payload = ep->input + ep->used + sizeof(command);
		ep->used += size;
		*event = (struct event){ .command = command };

		switch (command) {
		case BR_NOOP:
		case BR_TRANSACTION_COMPLETE:
		case BR_SPAWN_LOOPER:
		case BR_RELEASE:
		case BR_DECREFS:
			continue;
		case BR_INCREFS:
		case BR_ACQUIRE: {
			struct binder_ptr_cookie object;

			memcpy(&object, payload, sizeof(object));
			command_write(_metadata, ep, command == BR_INCREFS ?
				      BC_INCREFS_DONE : BC_ACQUIRE_DONE, &object);
			continue;
		}
		case BR_TRANSACTION:
		case BR_REPLY:
			memcpy(&event->transaction, payload, sizeof(event->transaction));
			break;
		case BR_DEAD_BINDER:
		case BR_CLEAR_DEATH_NOTIFICATION_DONE:
			memcpy(&event->cookie, payload, sizeof(event->cookie));
			break;
		case BR_DEAD_REPLY:
		case BR_FAILED_REPLY:
			break;
		default:
			ASSERT_EQ(command, BR_REPLY) TH_LOG("Unexpected Binder opcode %#x", command);
		}
		return;
	}
}

static void *transaction_data(struct __test_metadata *_metadata,
			      const struct endpoint *ep,
			      const struct binder_transaction_data *tx)
{
	uintptr_t start = (uintptr_t)ep->map;
	uintptr_t buffer = tx->data.ptr.buffer;

	ASSERT_GE(buffer, start);
	ASSERT_LE(tx->data_size, MAP_SIZE);
	ASSERT_LE(buffer - start, MAP_SIZE - tx->data_size);
	if (tx->offsets_size) {
		uintptr_t offsets = tx->data.ptr.offsets;

		ASSERT_GE(offsets, start);
		ASSERT_LE(tx->offsets_size, MAP_SIZE);
		ASSERT_LE(offsets - start, MAP_SIZE - tx->offsets_size);
	}
	return (void *)buffer;
}

static void buffer_free(struct __test_metadata *_metadata,
			struct endpoint *ep, const struct binder_transaction_data *tx)
{
	binder_uintptr_t buffer = tx->data.ptr.buffer;

	command_write(_metadata, ep, BC_FREE_BUFFER, &buffer);
}

static void transaction_send(struct __test_metadata *_metadata,
			     struct endpoint *ep, uint32_t command,
			     uint32_t handle, uint32_t operation, uint32_t flags,
			     const void *data, size_t size,
			     const binder_size_t *offsets, size_t offsets_size)
{
	struct binder_transaction_data tx = {
		.target.handle = handle,
		.code = operation,
		.flags = flags,
		.data_size = size,
		.offsets_size = offsets_size,
		.data.ptr.buffer = (uintptr_t)data,
		.data.ptr.offsets = (uintptr_t)offsets,
	};

	command_write(_metadata, ep, command, &tx);
}

static void call_echo(struct __test_metadata *_metadata, struct endpoint *ep,
		      uint32_t handle, const void *data, size_t size)
{
	struct event event;
	void *reply;

	transaction_send(_metadata, ep, BC_TRANSACTION, handle, OP_ECHO, 0,
			 data, size, NULL, 0);
	event_read(_metadata, ep, &event);
	ASSERT_EQ(event.command, BR_REPLY);
	ASSERT_EQ(event.transaction.data_size, size);
	ASSERT_EQ(event.transaction.offsets_size, 0);
	reply = transaction_data(_metadata, ep, &event.transaction);
	if (size)
		ASSERT_EQ(memcmp(reply, data, size), 0);
	buffer_free(_metadata, ep, &event.transaction);
}

static const char fd_input[] = "binder-fd-input";
static const char fd_output[] = "binder-fd-output";

static void serve(struct __test_metadata *_metadata, struct endpoint *ep,
		  int events)
{
	unsigned int oneway = 0;

	for (;;) {
		struct event event;
		struct binder_transaction_data *tx = &event.transaction;
		void *data;

		event_read(_metadata, ep, &event);
		ASSERT_EQ(event.command, BR_TRANSACTION);
		data = transaction_data(_metadata, ep, tx);

		switch (tx->code) {
		case OP_ECHO:
			ASSERT_EQ(tx->flags & TF_ONE_WAY, 0);
			ASSERT_GT(tx->sender_pid, 0);
			ASSERT_EQ(tx->sender_euid, geteuid());
			transaction_send(_metadata, ep, BC_REPLY, 0, 0, 0,
					 data, tx->data_size, NULL, 0);
			break;
		case OP_ONEWAY: {
			uint32_t sequence;

			ASSERT_NE(tx->flags & TF_ONE_WAY, 0);
			ASSERT_EQ(tx->data_size, sizeof(sequence));
			memcpy(&sequence, data, sizeof(sequence));
			ASSERT_EQ(sequence, oneway);
			oneway++;
			if (oneway == ONEWAY_COUNT)
				ASSERT_EQ(write(events, "D", 1), 1);
			break;
		}
		case OP_FD: {
			struct binder_fd_object object;
			binder_size_t offset;
			char contents[sizeof(fd_input)];

			ASSERT_EQ(tx->data_size, sizeof(object));
			ASSERT_EQ(tx->offsets_size, sizeof(offset));
			memcpy(&offset, (void *)(uintptr_t)tx->data.ptr.offsets, sizeof(offset));
			ASSERT_EQ(offset, 0);
			memcpy(&object, data, sizeof(object));
			ASSERT_EQ(object.hdr.type, BINDER_TYPE_FD);
			ASSERT_EQ(pread(object.fd, contents, sizeof(contents), 0), sizeof(contents));
			ASSERT_EQ(memcmp(contents, fd_input, sizeof(contents)), 0);
			ASSERT_EQ(pwrite(object.fd, fd_output, sizeof(fd_output), 0), sizeof(fd_output));
			transaction_send(_metadata, ep, BC_REPLY, 0, 0, 0,
					 &object, sizeof(object), &offset, sizeof(offset));
			ASSERT_EQ(close(object.fd), 0);
			break;
		}
		case OP_EXPORT: {
			struct flat_binder_object object = {
				.hdr.type = BINDER_TYPE_BINDER,
				.flags = FLAT_BINDER_FLAG_ACCEPTS_FDS,
				.binder = OBJECT_PTR,
				.cookie = OBJECT_COOKIE,
			};
			binder_size_t offset = 0;

			transaction_send(_metadata, ep, BC_REPLY, 0, 0, 0,
					 &object, sizeof(object), &offset, sizeof(offset));
			break;
		}
		case OP_STOP:
			transaction_send(_metadata, ep, BC_REPLY, 0, 0, 0,
					 NULL, 0, NULL, 0);
			buffer_free(_metadata, ep, tx);
			return;
		default:
			ASSERT_EQ(tx->code, OP_ECHO);
		}
		buffer_free(_metadata, ep, tx);
	}
}

static void context_manager(struct __test_metadata *_metadata, struct endpoint *ep)
{
	struct flat_binder_object object = {
		.flags = FLAT_BINDER_FLAG_ACCEPTS_FDS,
	};

	ASSERT_EQ(ioctl(ep->fd, BINDER_SET_CONTEXT_MGR_EXT, &object), 0);
}

static void server_start(struct __test_metadata *_metadata,
			 FIXTURE_DATA(binder_ipc) *self)
{
	int events[2];
	char ready;
	pid_t parent = getpid();

	ASSERT_EQ(pipe2(events, O_CLOEXEC), 0);
	self->server = fork();
	ASSERT_GE(self->server, 0);
	if (!self->server) {
		struct endpoint ep;

		close(events[0]);
		ASSERT_EQ(prctl(PR_SET_PDEATHSIG, SIGKILL), 0);
		ASSERT_EQ(getppid(), parent);
		endpoint_open(_metadata, &ep, self->device);
		context_manager(_metadata, &ep);
		ASSERT_EQ(write(events[1], "R", 1), 1);
		serve(_metadata, &ep, events[1]);
		endpoint_close(&ep);
		close(events[1]);
		_exit(0);
	}
	close(events[1]);
	self->server_events = events[0];
	ASSERT_EQ(read(events[0], &ready, 1), 1);
	ASSERT_EQ(ready, 'R');
}

static void child_wait(struct __test_metadata *_metadata, pid_t child)
{
	int status;
	pid_t ret;

	do {
		ret = waitpid(child, &status, 0);
	} while (ret < 0 && errno == EINTR);
	ASSERT_EQ(ret, child);
	ASSERT_TRUE(WIFEXITED(status)) TH_LOG("Child %d status=%#x", child, status);
	ASSERT_EQ(WEXITSTATUS(status), 0);
}

static void server_stop(struct __test_metadata *_metadata,
			FIXTURE_DATA(binder_ipc) *self)
{
	struct event event;

	transaction_send(_metadata, &self->client, BC_TRANSACTION, 0, OP_STOP,
			 0, NULL, 0, NULL, 0);
	event_read(_metadata, &self->client, &event);
	ASSERT_EQ(event.command, BR_REPLY);
	buffer_free(_metadata, &self->client, &event.transaction);
	child_wait(_metadata, self->server);
	self->server = 0;
}

static void device_create(struct __test_metadata *_metadata,
			  const char *directory, const char *name)
{
	char control[PATH_MAX];
	struct binderfs_device device = { 0 };
	int fd;

	snprintf(control, sizeof(control), "%s/binder-control", directory);
	fd = open(control, O_RDONLY | O_CLOEXEC);
	ASSERT_GE(fd, 0);
	snprintf(device.name, sizeof(device.name), "%s", name);
	ASSERT_EQ(ioctl(fd, BINDER_CTL_ADD, &device), 0);
	ASSERT_EQ(close(fd), 0);
}

FIXTURE_SETUP(binder_ipc)
{
	self->client.fd = -1;
	self->server_events = -1;
	ASSERT_EQ(unshare(CLONE_NEWNS), 0);
	ASSERT_EQ(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL), 0);
	snprintf(self->directory, sizeof(self->directory), "/tmp/binder-ipc-XXXXXX");
	ASSERT_NE(mkdtemp(self->directory), NULL);
	ASSERT_EQ(mount(NULL, self->directory, "binder", 0, NULL), 0);
	self->mounted = true;
	device_create(_metadata, self->directory, "ipc-test");
	device_create(_metadata, self->directory, "isolated-test");
	snprintf(self->device, sizeof(self->device), "%s/ipc-test", self->directory);
	snprintf(self->other_device, sizeof(self->other_device), "%s/isolated-test", self->directory);
}

static void child_cleanup(pid_t child)
{
	if (child > 0) {
		kill(child, SIGKILL);
		while (waitpid(child, NULL, 0) < 0 && errno == EINTR)
			;
	}
}

FIXTURE_TEARDOWN(binder_ipc)
{
	int i;

	for (i = 0; i < CLIENT_COUNT; i++)
		child_cleanup(self->clients[i]);
	child_cleanup(self->server);
	endpoint_close(&self->client);
	if (self->server_events >= 0)
		close(self->server_events);
	if (self->mounted)
		EXPECT_EQ(umount2(self->directory, MNT_DETACH), 0);
	if (self->directory[0])
		EXPECT_EQ(rmdir(self->directory), 0);
}

TEST_F_TIMEOUT(binder_ipc, version_and_invalid_ioctl, TEST_TIMEOUT_SEC)
{
	struct binder_version version = { 0 };

	endpoint_open(_metadata, &self->client, self->device);
	ASSERT_EQ(ioctl(self->client.fd, BINDER_VERSION, &version), 0);
	ASSERT_EQ(version.protocol_version, BINDER_CURRENT_PROTOCOL_VERSION);
	errno = 0;
	ASSERT_EQ(ioctl(self->client.fd, _IO('b', 127), NULL), -1);
	ASSERT_EQ(errno, EINVAL);
}

TEST_F_TIMEOUT(binder_ipc, context_manager_isolation, TEST_TIMEOUT_SEC)
{
	struct flat_binder_object object = { 0 };
	struct endpoint other = { .fd = -1 };
	static const char data[] = "independent-contexts";

	server_start(_metadata, self);
	endpoint_open(_metadata, &self->client, self->device);
	errno = 0;
	ASSERT_EQ(ioctl(self->client.fd, BINDER_SET_CONTEXT_MGR_EXT, &object), -1);
	ASSERT_EQ(errno, EBUSY);
	endpoint_open(_metadata, &other, self->other_device);
	context_manager(_metadata, &other);
	call_echo(_metadata, &self->client, 0, data, sizeof(data));
	endpoint_close(&other);
	server_stop(_metadata, self);
}

TEST_F_TIMEOUT(binder_ipc, synchronous_payload_boundaries, TEST_TIMEOUT_SEC)
{
	static const size_t sizes[] = { 0, 1, 4095, 4096, 4097, 65536 };
	unsigned char *data = malloc(sizes[ARRAY_SIZE(sizes) - 1]);
	size_t i, j, repeat;

	ASSERT_NE(data, NULL);
	server_start(_metadata, self);
	endpoint_open(_metadata, &self->client, self->device);
	for (repeat = 0; repeat < 8; repeat++) {
		for (i = 0; i < ARRAY_SIZE(sizes); i++) {
			for (j = 0; j < sizes[i]; j++)
				data[j] = (j * 37 + repeat * 13 + i) & 0xff;
			call_echo(_metadata, &self->client, 0, data, sizes[i]);
		}
	}
	free(data);
	server_stop(_metadata, self);
}

TEST_F_TIMEOUT(binder_ipc, oneway_ordering, TEST_TIMEOUT_SEC)
{
	uint32_t sequence;
	char done;
	static const char data[] = "after-oneway";

	server_start(_metadata, self);
	endpoint_open(_metadata, &self->client, self->device);
	for (sequence = 0; sequence < ONEWAY_COUNT; sequence++)
		transaction_send(_metadata, &self->client, BC_TRANSACTION, 0,
				 OP_ONEWAY, TF_ONE_WAY, &sequence, sizeof(sequence), NULL, 0);
	ASSERT_EQ(read(self->server_events, &done, 1), 1);
	ASSERT_EQ(done, 'D');
	call_echo(_metadata, &self->client, 0, data, sizeof(data));
	server_stop(_metadata, self);
}

TEST_F_TIMEOUT(binder_ipc, file_descriptor_transfer, TEST_TIMEOUT_SEC)
{
	struct binder_fd_object object = { .hdr.type = BINDER_TYPE_FD };
	binder_size_t offset = 0;
	struct event event;
	char contents[sizeof(fd_output)];
	struct stat original, received;
	int fd;

	server_start(_metadata, self);
	endpoint_open(_metadata, &self->client, self->device);
	/* Create after fork so that the server cannot inherit this descriptor. */
	fd = memfd_create("binder-ipc-test", MFD_CLOEXEC);
	ASSERT_GE(fd, 0);
	ASSERT_EQ(write(fd, fd_input, sizeof(fd_input)), sizeof(fd_input));
	object.fd = fd;
	transaction_send(_metadata, &self->client, BC_TRANSACTION, 0, OP_FD,
			 TF_ACCEPT_FDS, &object, sizeof(object), &offset, sizeof(offset));
	event_read(_metadata, &self->client, &event);
	ASSERT_EQ(event.command, BR_REPLY);
	ASSERT_EQ(event.transaction.data_size, sizeof(object));
	ASSERT_EQ(event.transaction.offsets_size, sizeof(offset));
	memcpy(&object, transaction_data(_metadata, &self->client, &event.transaction), sizeof(object));
	memcpy(&offset, (void *)(uintptr_t)event.transaction.data.ptr.offsets, sizeof(offset));
	ASSERT_EQ(offset, 0);
	ASSERT_EQ(object.hdr.type, BINDER_TYPE_FD);
	ASSERT_NE(object.fd, fd);
	ASSERT_EQ(fcntl(object.fd, F_GETFD), FD_CLOEXEC);
	ASSERT_EQ(fstat(fd, &original), 0);
	ASSERT_EQ(fstat(object.fd, &received), 0);
	ASSERT_EQ(original.st_dev, received.st_dev);
	ASSERT_EQ(original.st_ino, received.st_ino);
	ASSERT_EQ(pread(object.fd, contents, sizeof(contents), 0), sizeof(contents));
	ASSERT_EQ(memcmp(contents, fd_output, sizeof(contents)), 0);
	ASSERT_EQ(pread(fd, contents, sizeof(contents), 0), sizeof(contents));
	ASSERT_EQ(memcmp(contents, fd_output, sizeof(contents)), 0);
	buffer_free(_metadata, &self->client, &event.transaction);
	ASSERT_EQ(close(object.fd), 0);
	ASSERT_EQ(close(fd), 0);
	server_stop(_metadata, self);
}

TEST_F_TIMEOUT(binder_ipc, object_handle_and_death_notification, TEST_TIMEOUT_SEC)
{
	struct flat_binder_object object;
	struct binder_handle_cookie notification;
	struct event event;
	uint32_t handle;
	binder_size_t offset;
	int status;
	static const char data[] = "call-exported-object";

	server_start(_metadata, self);
	endpoint_open(_metadata, &self->client, self->device);
	transaction_send(_metadata, &self->client, BC_TRANSACTION, 0, OP_EXPORT,
			 0, NULL, 0, NULL, 0);
	event_read(_metadata, &self->client, &event);
	ASSERT_EQ(event.command, BR_REPLY);
	ASSERT_EQ(event.transaction.data_size, sizeof(object));
	ASSERT_EQ(event.transaction.offsets_size, sizeof(offset));
	memcpy(&object, transaction_data(_metadata, &self->client, &event.transaction), sizeof(object));
	memcpy(&offset, (void *)(uintptr_t)event.transaction.data.ptr.offsets, sizeof(offset));
	ASSERT_EQ(offset, 0);
	ASSERT_EQ(object.hdr.type, BINDER_TYPE_HANDLE);
	handle = object.handle;
	ASSERT_NE(handle, 0);
	command_write(_metadata, &self->client, BC_INCREFS, &handle);
	command_write(_metadata, &self->client, BC_ACQUIRE, &handle);
	buffer_free(_metadata, &self->client, &event.transaction);
	call_echo(_metadata, &self->client, handle, data, sizeof(data));

	notification.handle = handle;
	notification.cookie = DEATH_COOKIE;
	command_write(_metadata, &self->client, BC_REQUEST_DEATH_NOTIFICATION, &notification);
	ASSERT_EQ(kill(self->server, SIGTERM), 0);
	ASSERT_EQ(waitpid(self->server, &status, 0), self->server);
	self->server = 0;
	ASSERT_TRUE(WIFSIGNALED(status));
	ASSERT_EQ(WTERMSIG(status), SIGTERM);
	event_read(_metadata, &self->client, &event);
	ASSERT_EQ(event.command, BR_DEAD_BINDER);
	ASSERT_EQ(event.cookie, DEATH_COOKIE);
	command_write(_metadata, &self->client, BC_DEAD_BINDER_DONE, &event.cookie);

	transaction_send(_metadata, &self->client, BC_TRANSACTION, handle, OP_ECHO,
			 0, data, sizeof(data), NULL, 0);
	event_read(_metadata, &self->client, &event);
	ASSERT_EQ(event.command, BR_DEAD_REPLY);
	command_write(_metadata, &self->client, BC_CLEAR_DEATH_NOTIFICATION, &notification);
	event_read(_metadata, &self->client, &event);
	ASSERT_EQ(event.command, BR_CLEAR_DEATH_NOTIFICATION_DONE);
	ASSERT_EQ(event.cookie, DEATH_COOKIE);
	command_write(_metadata, &self->client, BC_RELEASE, &handle);
	command_write(_metadata, &self->client, BC_DECREFS, &handle);
}

TEST_F_TIMEOUT(binder_ipc, malformed_transactions_and_recovery, TEST_TIMEOUT_SEC)
{
	struct flat_binder_object object = { .hdr.type = BINDER_TYPE_BINDER };
	struct binder_extended_error error;
	struct event event;
	binder_size_t offset = 0;
	static const char data[] = "healthy-after-rejection";
	unsigned int i;

	server_start(_metadata, self);
	endpoint_open(_metadata, &self->client, self->device);
	for (i = 0; i < 3; i++) {
		offset = i == 2 ? 4096 : 0;
		transaction_send(_metadata, &self->client, BC_TRANSACTION,
				 i == 0 ? UINT32_MAX : 0, OP_ECHO, 0,
				 &object, sizeof(object), &offset,
				 i == 1 ? 1 : sizeof(offset));
		event_read(_metadata, &self->client, &event);
		ASSERT_EQ(event.command, BR_FAILED_REPLY);
		memset(&error, 0, sizeof(error));
		ASSERT_EQ(ioctl(self->client.fd, BINDER_GET_EXTENDED_ERROR, &error), 0);
		ASSERT_EQ(error.command, BR_FAILED_REPLY);
		ASSERT_LT(error.param, 0);
		if (i < 2)
			ASSERT_EQ(error.param, -EINVAL);
		call_echo(_metadata, &self->client, 0, data, sizeof(data));
	}
	server_stop(_metadata, self);
}

TEST_F_TIMEOUT(binder_ipc, concurrent_clients, TEST_TIMEOUT_SEC)
{
	unsigned int client, repeat;
	pid_t parent = getpid();

	server_start(_metadata, self);
	for (client = 0; client < CLIENT_COUNT; client++) {
		self->clients[client] = fork();
		ASSERT_GE(self->clients[client], 0);
		if (!self->clients[client]) {
			struct endpoint ep;
			struct {
				uint32_t client;
				uint32_t sequence;
				uint64_t pattern;
				unsigned char bytes[48];
			} data;

			ASSERT_EQ(prctl(PR_SET_PDEATHSIG, SIGKILL), 0);
			ASSERT_EQ(getppid(), parent);
			close(self->server_events);
			endpoint_open(_metadata, &ep, self->device);
			for (repeat = 0; repeat < CLIENT_REPEAT; repeat++) {
				memset(&data, (client * 17 + repeat) & 0xff, sizeof(data));
				data.client = client;
				data.sequence = repeat;
				data.pattern = UINT64_C(0xdeadbeef12345678) ^ getpid();
				call_echo(_metadata, &ep, 0, &data, sizeof(data));
			}
			endpoint_close(&ep);
			_exit(0);
		}
	}
	for (client = 0; client < CLIENT_COUNT; client++) {
		child_wait(_metadata, self->clients[client]);
		self->clients[client] = 0;
	}
	endpoint_open(_metadata, &self->client, self->device);
	server_stop(_metadata, self);
}

TEST_HARNESS_MAIN
