// SPDX-License-Identifier: GPL-2.0
/* CPU-only dma-buf sharing tests; no device DMA or hardware cache model. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>
#include <linux/udmabuf.h>
#include "../kselftest.h"

#define WORKERS 4
#define CHECK(x) do { \
	if (!(x)) { \
		fprintf(stderr, "FAIL %s:%d: %s errno=%d (%s)\n", \
			__func__, __LINE__, #x, errno, strerror(errno)); \
		_exit(1); \
	} \
} while (0)

static int cpus[WORKERS];
static unsigned int rounds = 1024;
static unsigned int seed = 7;
static size_t page_size;
static const char * const backends[] = { "system", "cma", "udmabuf" };
static const char * const scenarios[] = {
	"alias_visibility", "producer_consumer", "four_cpu_relay",
	"parallel_regions", "same_cacheline_words", "atomic_contention",
	"fd_lifetime", "mapping_tlb",
};

struct buffer {
	int fd;
	size_t size;
};

static int64_t now_ms(void)
{
	struct timespec ts;

	CHECK(!clock_gettime(CLOCK_MONOTONIC, &ts));
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void bind_cpu(unsigned int id)
{
	cpu_set_t mask;

	CPU_ZERO(&mask);
	CPU_SET(cpus[id], &mask);
	CHECK(!sched_setaffinity(0, sizeof(mask), &mask));
	CHECK(sched_getcpu() == cpus[id]);
}

static void sync_buffer(int fd, unsigned int flags)
{
	struct dma_buf_sync sync = { .flags = flags };
	int ret;

	do {
		ret = ioctl(fd, DMA_BUF_IOCTL_SYNC, &sync);
	} while (ret < 0 && (errno == EINTR || errno == EAGAIN));
	CHECK(!ret);
}

static unsigned char pattern(unsigned int generation, size_t offset)
{
	return (generation * 13 + offset * 37 + (offset >> 8) + seed) & 0xff;
}

static void fill(unsigned char *p, size_t size, unsigned int generation)
{
	size_t i;

	for (i = 0; i < size; i++)
		p[i] = pattern(generation, i);
}

static void verify(const unsigned char *p, size_t size, unsigned int generation)
{
	size_t i;

	for (i = 0; i < size; i++) {
		if (p[i] != pattern(generation, i)) {
			fprintf(stderr, "generation=%u offset=%zu expected=%02x actual=%02x\n",
				generation, i, pattern(generation, i), p[i]);
			_exit(1);
		}
	}
}

static void *map_buffer(struct buffer buffer)
{
	void *p = mmap(NULL, buffer.size, PROT_READ | PROT_WRITE,
		       MAP_SHARED, buffer.fd, 0);

	CHECK(p != MAP_FAILED);
	return p;
}

static struct buffer allocate(unsigned int backend, size_t size)
{
	struct buffer buffer = { .fd = -1, .size = size };
	int dev;

	if (backend < 2) {
		struct dma_heap_allocation_data request = {
			.len = size, .fd_flags = O_RDWR | O_CLOEXEC,
		};

		dev = open(backend ? "/dev/dma_heap/default_cma_region" :
			   "/dev/dma_heap/system", O_RDWR | O_CLOEXEC);
		CHECK(dev >= 0);
		CHECK(!ioctl(dev, DMA_HEAP_IOCTL_ALLOC, &request));
		buffer.fd = request.fd;
	} else {
		struct udmabuf_create request = { .size = size,
			.flags = UDMABUF_FLAGS_CLOEXEC };
		int mem = memfd_create("dmabuf-cpu", MFD_ALLOW_SEALING | MFD_CLOEXEC);

		CHECK(mem >= 0);
		CHECK(!ftruncate(mem, size));
		CHECK(!fcntl(mem, F_ADD_SEALS, F_SEAL_SHRINK));
		dev = open("/dev/udmabuf", O_RDWR | O_CLOEXEC);
		CHECK(dev >= 0);
		request.memfd = mem;
		buffer.fd = ioctl(dev, UDMABUF_CREATE, &request);
		CHECK(!close(mem));
	}
	CHECK(buffer.fd >= 0);
	CHECK(!close(dev));
	/* Establish udmabuf's SG table before concurrent CPU-access calls. */
	sync_buffer(buffer.fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
	sync_buffer(buffer.fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
	return buffer;
}

struct shared {
	struct buffer buffers[2];
	unsigned char *maps[WORKERS];
	unsigned char *fixed;
	pthread_barrier_t barrier;
	atomic_uint turn;
	unsigned int mode;
};

struct worker {
	struct shared *shared;
	unsigned int id;
	uint64_t completed;
};

static void barrier(struct shared *s)
{
	int ret = pthread_barrier_wait(&s->barrier);

	CHECK(!ret || ret == PTHREAD_BARRIER_SERIAL_THREAD);
}

static void wait_turn(atomic_uint *turn, unsigned int expected)
{
	int64_t deadline = now_ms() + 10000;
	unsigned int spins = 0;

	while (atomic_load_explicit(turn, memory_order_acquire) != expected) {
		if (!(++spins & 1023)) {
			CHECK(now_ms() < deadline);
			sched_yield();
		}
	}
}

static void *worker_run(void *arg)
{
	struct worker *worker = arg;
	struct shared *s = worker->shared;
	unsigned int id = worker->id, i;
	size_t size = s->buffers[0].size, quarter = size / WORKERS;
	unsigned char *p = s->maps[id];
	int fd = s->buffers[0].fd;

	bind_cpu(id);
	barrier(s);
	for (i = 0; i < rounds; i++) {
		switch (s->mode) {
		case 0: /* Four different virtual mappings of the same pages. */
			if (id == i % WORKERS)
				fill(p, size, i);
			barrier(s);
			verify(p, size, i);
			barrier(s);
			break;
		case 1:
			if (id < 2) {
				wait_turn(&s->turn, 2 * i + id);
				sync_buffer(fd, DMA_BUF_SYNC_START | (id ? DMA_BUF_SYNC_READ : DMA_BUF_SYNC_WRITE));
				if (!id)
					fill(p, size, i);
				else
					verify(p, size, i);
				sync_buffer(fd, DMA_BUF_SYNC_END | (id ? DMA_BUF_SYNC_READ : DMA_BUF_SYNC_WRITE));
				atomic_store_explicit(&s->turn, 2 * i + id + 1, memory_order_release);
			}
			break;
		case 2:
			wait_turn(&s->turn, WORKERS * i + id);
			sync_buffer(fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
			if (id || i)
				verify(p, size, WORKERS * i + id - 1);
			fill(p, size, WORKERS * i + id);
			sync_buffer(fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
			atomic_store_explicit(&s->turn, WORKERS * i + id + 1, memory_order_release);
			break;
		case 3: {
			size_t pos;

			/* First disjoint page regions, then disjoint bytes interleaved
			 * within cache lines. No two writers access the same byte.
			 */
			if (!(i & 1))
				fill(p + id * quarter, quarter, i * WORKERS + id);
			else
				for (pos = id; pos < size; pos += WORKERS)
					p[pos] = pattern(i, pos);
			barrier(s);
			if (!(i & 1)) {
				unsigned int owner;

				for (owner = 0; owner < WORKERS; owner++)
					verify(p + owner * quarter, quarter, i * WORKERS + owner);
			} else {
				verify(p, size, i);
			}
			barrier(s);
			break;
		}
		case 4:
			/* Four aligned words occupy bytes 0..31 of one 64-byte line. */
			atomic_fetch_add_explicit((_Atomic uint64_t *)p + id, 1, memory_order_relaxed);
			break;
		case 5: {
			_Atomic uint64_t *wide = (_Atomic uint64_t *)(p + 64);
			_Atomic uint32_t *narrow = (_Atomic uint32_t *)(p + 128);
			uint64_t expected = atomic_load_explicit(wide, memory_order_relaxed);

			while (!atomic_compare_exchange_weak_explicit(wide, &expected, expected + 1,
					memory_order_relaxed, memory_order_relaxed))
				;
			atomic_fetch_add_explicit(narrow, 1, memory_order_relaxed);
			break;
		}
		case 7:
			/* All previous readers have reached the end barrier before
			 * CPU0 replaces PTEs. Other threads are not unmapping users.
			 */
			if (!id) {
				void *map = mmap(s->fixed, size, PROT_READ | PROT_WRITE,
					MAP_SHARED | MAP_FIXED, s->buffers[i & 1].fd, 0);

				CHECK(map == s->fixed);
				CHECK(!mprotect(map, size, PROT_READ));
			}
			barrier(s);
			verify(s->fixed, size, i & 1);
			barrier(s);
			break;
		default:
			CHECK(false);
		}
		worker->completed++;
	}
	barrier(s);
	return NULL;
}

static void run_threads(unsigned int backend, unsigned int mode)
{
	struct shared s = { .mode = mode };
	struct worker workers[WORKERS];
	pthread_t threads[WORKERS];
	unsigned int id;
	size_t size = page_size * 4;

	s.buffers[0] = allocate(backend, size);
	sync_buffer(s.buffers[0].fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
	for (id = 0; id < WORKERS; id++)
		s.maps[id] = map_buffer(s.buffers[0]);
	memset(s.maps[0], 0xa5, size);
	if (mode == 4) {
		for (id = 0; id < WORKERS; id++)
			atomic_init((_Atomic uint64_t *)s.maps[0] + id, 0);
	}
	if (mode == 5) {
		atomic_init((_Atomic uint64_t *)(s.maps[0] + 64), 0);
		atomic_init((_Atomic uint32_t *)(s.maps[0] + 128), 0);
	}
	if (mode == 7) {
		s.buffers[1] = allocate(backend, size);
		sync_buffer(s.buffers[1].fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
		s.fixed = map_buffer(s.buffers[1]);
		fill(s.maps[0], size, 0);
		fill(s.fixed, size, 1);
	}
	/* Ownership handoffs use their own sync regions. */
	if (mode == 1 || mode == 2)
		sync_buffer(s.buffers[0].fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
	atomic_init(&s.turn, 0);
	CHECK(!pthread_barrier_init(&s.barrier, NULL, WORKERS));
	for (id = 0; id < WORKERS; id++) {
		workers[id] = (struct worker){ .shared = &s, .id = id };
		CHECK(!pthread_create(&threads[id], NULL, worker_run, &workers[id]));
	}
	for (id = 0; id < WORKERS; id++) {
		CHECK(!pthread_join(threads[id], NULL));
		CHECK(workers[id].completed == rounds);
		printf("DMABUF_CPU_WORK backend=%s scenario=%s worker=%u cpu=%d rounds=%llu\n",
			backends[backend], scenarios[mode], id, cpus[id],
			(unsigned long long)workers[id].completed);
	}
	if (mode == 4) {
		for (id = 0; id < WORKERS; id++)
			CHECK(atomic_load((_Atomic uint64_t *)s.maps[0] + id) == rounds);
		for (id = 32; id < size; id++)
			CHECK(s.maps[0][id] == 0xa5);
	}
	if (mode == 5) {
		CHECK(atomic_load((_Atomic uint64_t *)(s.maps[0] + 64)) == (uint64_t)WORKERS * rounds);
		CHECK(atomic_load((_Atomic uint32_t *)(s.maps[0] + 128)) == WORKERS * rounds);
	}
	if (mode != 1 && mode != 2)
		sync_buffer(s.buffers[0].fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
	for (id = 0; id < WORKERS; id++)
		CHECK(!munmap(s.maps[id], size));
	if (mode == 7) {
		sync_buffer(s.buffers[1].fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
		CHECK(!munmap(s.fixed, size));
		CHECK(!close(s.buffers[1].fd));
	}
	CHECK(!close(s.buffers[0].fd));
	CHECK(!pthread_barrier_destroy(&s.barrier));
}

static void send_fd(int socket, int fd)
{
	char control[CMSG_SPACE(sizeof(fd))] = { 0 };
	char byte = 'F';
	struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control) };
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);

	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(fd));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(fd));
	CHECK(sendmsg(socket, &msg, MSG_NOSIGNAL) == 1);
}

static int receive_fd(int socket)
{
	char control[CMSG_SPACE(sizeof(int))] = { 0 }, byte;
	struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control, .msg_controllen = sizeof(control) };
	struct cmsghdr *cmsg;
	int fd;

	CHECK(recvmsg(socket, &msg, MSG_CMSG_CLOEXEC) == 1);
	CHECK(!(msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC)));
	cmsg = CMSG_FIRSTHDR(&msg);
	CHECK(cmsg && cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS);
	CHECK(cmsg->cmsg_len == CMSG_LEN(sizeof(fd)));
	memcpy(&fd, CMSG_DATA(cmsg), sizeof(fd));
	return fd;
}

static void lifetime(unsigned int backend)
{
	int sockets[2], status;
	struct buffer buffer;
	unsigned char *p;
	char byte;
	pid_t parent = getpid(), child;

	CHECK(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets));
	child = fork();
	CHECK(child >= 0);
	if (!child) {
		bind_cpu(1);
		CHECK(!prctl(PR_SET_PDEATHSIG, SIGKILL));
		CHECK(getppid() == parent);
		close(sockets[0]);
		buffer = (struct buffer){ .fd = receive_fd(sockets[1]), .size = page_size * 4 };
		p = map_buffer(buffer);
		CHECK(read(sockets[1], &byte, 1) == 1 && byte == 'C');
		sync_buffer(buffer.fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
		verify(p, buffer.size, 0);
		fill(p, buffer.size, 1);
		sync_buffer(buffer.fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
		/* Keep using the transferred VMA after closing this process's FD. */
		CHECK(!close(buffer.fd));
		CHECK(write(sockets[1], "D", 1) == 1);
		CHECK(read(sockets[1], &byte, 1) == 1 && byte == 'V');
		verify(p, buffer.size, 1);
		CHECK(write(sockets[1], "A", 1) == 1);
		CHECK(!munmap(p, buffer.size));
		close(sockets[1]);
		_exit(0);
	}
	bind_cpu(0);
	close(sockets[1]);
	buffer = allocate(backend, page_size * 4);
	p = map_buffer(buffer);
	sync_buffer(buffer.fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_WRITE);
	fill(p, buffer.size, 0);
	sync_buffer(buffer.fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_WRITE);
	send_fd(sockets[0], buffer.fd);
	/* This copy synchronizes cache ownership until the final CPU read. */
	int syncfd = dup(buffer.fd);

	CHECK(syncfd >= 0);
	CHECK(!close(buffer.fd));
	CHECK(write(sockets[0], "C", 1) == 1);
	CHECK(read(sockets[0], &byte, 1) == 1 && byte == 'D');
	sync_buffer(syncfd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_READ);
	verify(p, buffer.size, 1);
	CHECK(write(sockets[0], "V", 1) == 1);
	CHECK(read(sockets[0], &byte, 1) == 1 && byte == 'A');
	sync_buffer(syncfd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_READ);
	CHECK(!close(syncfd));
	CHECK(!munmap(p, buffer.size));
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && !WEXITSTATUS(status));
	close(sockets[0]);
	printf("DMABUF_CPU_FD backend=%s cpus=%d,%d transferred=1 mapping_retained=1\n",
	       backends[backend], cpus[0], cpus[1]);
}

static void list_segments(void)
{
	struct {
		struct udmabuf_create_list head;
		struct udmabuf_create_item items[4];
	} request = { .head = { .flags = UDMABUF_FLAGS_CLOEXEC, .count = 4 } };
	int mem[2], dev, fd;
	unsigned char *original[2], *joined;
	unsigned int i, r;
	static const unsigned int owners[4] = { 1, 0, 1, 0 };
	static const unsigned int pages[4] = { 3, 1, 0, 2 };

	dev = open("/dev/udmabuf", O_RDWR | O_CLOEXEC);
	CHECK(dev >= 0);
	for (i = 0; i < 2; i++) {
		mem[i] = memfd_create("dmabuf-list", MFD_CLOEXEC | MFD_ALLOW_SEALING);
		CHECK(mem[i] >= 0);
		CHECK(!ftruncate(mem[i], 4 * page_size));
		CHECK(!fcntl(mem[i], F_ADD_SEALS, F_SEAL_SHRINK));
		original[i] = mmap(NULL, 4 * page_size, PROT_READ | PROT_WRITE,
				   MAP_SHARED, mem[i], 0);
		CHECK(original[i] != MAP_FAILED);
	}
	for (i = 0; i < 4; i++)
		request.items[i] = (struct udmabuf_create_item){
			.memfd = mem[owners[i]], .offset = pages[i] * page_size, .size = page_size };
	fd = ioctl(dev, UDMABUF_CREATE_LIST, &request);
	CHECK(fd >= 0);
	joined = map_buffer((struct buffer){ .fd = fd, .size = 4 * page_size });
	for (r = 0; r < rounds; r++) {
		for (i = 0; i < 4; i++) {
			bind_cpu(i);
			sync_buffer(fd, DMA_BUF_SYNC_START | DMA_BUF_SYNC_RW);
			fill(original[owners[i]] + pages[i] * page_size, page_size, r * 4 + i);
			verify(joined + i * page_size, page_size, r * 4 + i);
			fill(joined + i * page_size, page_size, r * 4 + i + 1);
			verify(original[owners[i]] + pages[i] * page_size, page_size, r * 4 + i + 1);
			sync_buffer(fd, DMA_BUF_SYNC_END | DMA_BUF_SYNC_RW);
		}
	}
	printf("DMABUF_CPU_LIST segments=4 memfds=2 rounds=%u cpus=%d,%d,%d,%d\n",
	       rounds, cpus[0], cpus[1], cpus[2], cpus[3]);
	CHECK(!munmap(joined, 4 * page_size));
	for (i = 0; i < 2; i++) {
		CHECK(!munmap(original[i], 4 * page_size));
		close(mem[i]);
	}
	close(fd);
	close(dev);
}

static unsigned int setting(const char *name, unsigned int fallback)
{
	const char *value = getenv(name);
	char *end;
	unsigned long result;

	if (!value)
		return fallback;
	errno = 0;
	result = strtoul(value, &end, 0);
	CHECK(!errno && *value && !*end && result > 0 && result <= 1000000);
	return result;
}

static void select_cpus(void)
{
	cpu_set_t allowed;
	const char *value = getenv("DMABUF_CPUS");
	unsigned int count = 0, i;

	CHECK(!sched_getaffinity(0, sizeof(allowed), &allowed));
	if (value) {
		char *copy = strdup(value), *next, *p;

		CHECK(copy);
		for (p = strtok_r(copy, ",", &next); p; p = strtok_r(NULL, ",", &next)) {
			char *end;
			long cpu = strtol(p, &end, 10);

			CHECK(*p && !*end && cpu >= 0 && cpu < CPU_SETSIZE);
			CHECK(count < WORKERS && CPU_ISSET(cpu, &allowed));
			for (i = 0; i < count; i++)
				CHECK(cpus[i] != cpu);
			cpus[count++] = cpu;
		}
		free(copy);
	} else {
		for (i = 0; i < CPU_SETSIZE && count < WORKERS; i++)
			if (CPU_ISSET(i, &allowed))
				cpus[count++] = i;
	}
	CHECK(count == WORKERS);
}

int main(void)
{
	unsigned int backend, mode;

	page_size = sysconf(_SC_PAGESIZE);
	rounds = setting("DMABUF_ROUNDS", rounds);
	seed = setting("DMABUF_SEED", seed);
	select_cpus();
	ksft_print_header();
	ksft_set_plan(25);
	printf("# DMABUF_CPU_CONFIG cpus=%d,%d,%d,%d rounds=%u seed=%u page_size=%zu\n",
	       cpus[0], cpus[1], cpus[2], cpus[3], rounds, seed, page_size);
	for (backend = 0; backend < 3; backend++) {
		for (mode = 0; mode < 8; mode++) {
			pid_t child;
			int status;

			fflush(NULL);
			child = fork();
			CHECK(child >= 0);
			if (!child) {
				CHECK(!setpgid(0, 0));
				alarm(120);
				if (mode == 6)
					lifetime(backend);
				else
					run_threads(backend, mode);
				fflush(NULL);
				_exit(0);
			}
			CHECK(waitpid(child, &status, 0) == child);
			/* Reap any workers left after a test process failed/timed out. */
			kill(-child, SIGKILL);
			ksft_test_result(WIFEXITED(status) && !WEXITSTATUS(status),
					 "%s.%s\n", backends[backend], scenarios[mode]);
		}
	}
	fflush(NULL);
	pid_t child = fork();
	int status;

	CHECK(child >= 0);
	if (!child) {
		CHECK(!setpgid(0, 0));
		alarm(120);
		list_segments();
		fflush(NULL);
		_exit(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	kill(-child, SIGKILL);
	ksft_test_result(WIFEXITED(status) && !WEXITSTATUS(status), "udmabuf.list_segments\n");
	ksft_finished();
}
