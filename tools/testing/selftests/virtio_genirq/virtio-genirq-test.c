// SPDX-License-Identifier: GPL-2.0
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#include <linux/virtio_genirq.h>

enum test_pattern {
	PATTERN_RANGE,
	PATTERN_SAME,
	PATTERN_RANDOM,
};

enum test_mode {
	MODE_COVERAGE,
	MODE_STRICT,
};

struct test_config {
	const char *device;
	const char *marker;
	enum test_pattern pattern;
	enum test_mode mode;
	uint32_t targets;
	uint32_t repeat;
	uint32_t target;
	uint32_t seed;
	uint32_t timeout_ms;
	uint32_t wait_device_ms;
};

static const char *pattern_name(enum test_pattern pattern)
{
	switch (pattern) {
	case PATTERN_RANGE:
		return "range";
	case PATTERN_SAME:
		return "same";
	case PATTERN_RANDOM:
		return "random";
	}

	return "unknown";
}

static const char *mode_name(enum test_mode mode)
{
	return mode == MODE_STRICT ? "strict" : "coverage";
}

static uint64_t now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;

	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static uint32_t lcg_next(uint32_t *seed)
{
	*seed = *seed * 1103515245U + 12345U;
	return *seed;
}

static int parse_u32(const char *arg, uint32_t *val)
{
	char *end = NULL;
	unsigned long parsed;

	errno = 0;
	parsed = strtoul(arg, &end, 0);
	if (errno || !end || *end || parsed > UINT32_MAX)
		return -1;

	*val = parsed;
	return 0;
}

static bool target_pass(uint64_t expected, uint64_t actual, enum test_mode mode)
{
	if (mode == MODE_STRICT)
		return actual == expected;

	return expected ? actual >= expected : actual == 0;
}

static bool counts_pass(const uint64_t *expected,
			const struct virtio_genirq_ioctl_counts *counts,
			const struct test_config *cfg)
{
	uint32_t i;

	if (counts->last_ret || counts->last_status != VIRTIO_GENIRQ_STATUS_OK)
		return false;

	for (i = 0; i < cfg->targets; i++) {
		if (!target_pass(expected[i], counts->counts[i].actual,
				 cfg->mode))
			return false;
	}

	return true;
}

static int open_device_wait(const char *path, uint32_t wait_ms)
{
	uint64_t deadline = now_ms() + wait_ms;
	int fd;

	do {
		fd = open(path, O_RDWR | O_CLOEXEC);
		if (fd >= 0 || (errno != ENOENT && errno != ENODEV))
			return fd;
		usleep(100000);
	} while (now_ms() < deadline);

	return open(path, O_RDWR | O_CLOEXEC);
}

static int build_run(const struct test_config *cfg,
		     struct virtio_genirq_ioctl_run *run, uint64_t *expected)
{
	uint32_t repeat = cfg->repeat ?: 1;
	uint32_t seed = cfg->seed ?: 1;
	uint32_t i;

	memset(run, 0, sizeof(*run));
	memset(expected, 0, cfg->targets * sizeof(*expected));

	run->target_count = cfg->targets;
	run->op_count = 1;
	run->timeout_ms = cfg->timeout_ms;

	switch (cfg->pattern) {
	case PATTERN_RANGE:
		run->ops[0].type = VIRTIO_GENIRQ_OP_SEND_RANGE;
		run->ops[0].target = 0;
		run->ops[0].count = cfg->targets;
		run->ops[0].arg0 = repeat;
		run->ops[0].arg1 = 1;
		for (i = 0; i < cfg->targets; i++)
			expected[i] = cfg->mode == MODE_STRICT ? repeat : 1;
		break;
	case PATTERN_SAME:
		if (cfg->target >= cfg->targets)
			return -1;
		run->ops[0].type = VIRTIO_GENIRQ_OP_SEND;
		run->ops[0].target = cfg->target;
		run->ops[0].count = repeat;
		expected[cfg->target] =
			cfg->mode == MODE_STRICT ? repeat : 1;
		break;
	case PATTERN_RANDOM:
		run->ops[0].type = VIRTIO_GENIRQ_OP_RANDOM;
		run->ops[0].count = repeat;
		run->ops[0].arg0 = seed;
		for (i = 0; i < repeat; i++) {
			uint32_t idx = lcg_next(&seed) % cfg->targets;

			if (cfg->mode == MODE_STRICT)
				expected[idx]++;
			else
				expected[idx] = 1;
		}
		break;
	}

	return 0;
}

static void print_result(const struct test_config *cfg,
			 const struct virtio_genirq_ioctl_targets *targets,
			 const struct virtio_genirq_ioctl_counts *counts,
			 const uint64_t *expected, bool pass)
{
	uint64_t total_expected = 0;
	uint64_t total_actual = 0;
	uint32_t i;

	for (i = 0; i < cfg->targets; i++) {
		total_expected += expected[i];
		total_actual += counts->counts[i].actual;
	}

	printf("device=%s backend=virtqueue target_count=%u pattern=%s "
	       "repeat=%u target=%u seed=%u timeout_ms=%u mode=%s\n",
	       cfg->device, cfg->targets, pattern_name(cfg->pattern),
	       cfg->repeat, cfg->target, cfg->seed, cfg->timeout_ms,
	       mode_name(cfg->mode));
	printf("last_ret=%d last_status=%u last_error_op=%u "
	       "last_sends=%" PRIu64 " last_errors=%" PRIu64 " "
	       "seq=%" PRIu64 " event_seq=%" PRIu64 "\n",
	       counts->last_ret, counts->last_status, counts->last_error_op,
	       (uint64_t)counts->last_sends, (uint64_t)counts->last_errors,
	       (uint64_t)counts->seq, (uint64_t)counts->event_seq);
	printf("summary expected=%" PRIu64 " actual=%" PRIu64 " pass=%u\n",
	       total_expected, total_actual, pass ? 1 : 0);

	for (i = 0; i < cfg->targets; i++) {
		const struct virtio_genirq_ioctl_target *target = &targets->targets[i];
		uint64_t actual = counts->counts[i].actual;

		printf("target[%u] virq=%d addr=0x%" PRIx64 " data=%u "
		       "expected=%" PRIu64 " actual=%" PRIu64 " pass=%u\n",
		       i, target->virq, (uint64_t)target->addr, target->data,
		       expected[i], actual,
		       target_pass(expected[i], actual, cfg->mode) ? 1 : 0);
	}

	if (cfg->marker)
		printf("%s_%s\n", cfg->marker, pass ? "PASS" : "FAIL");
}

static void usage(const char *prog)
{
	fprintf(stderr,
		"Usage: %s [options]\n"
		"  --device PATH          char device path [/dev/virtio-genirq0]\n"
		"  --targets N            number of MSI targets [4]\n"
		"  --pattern NAME         range, same, or random [range]\n"
		"  --repeat N             repeat count [1]\n"
		"  --target N             same-pattern target [0]\n"
		"  --seed N               random seed [1]\n"
		"  --timeout-ms N         command and IRQ wait timeout [5000]\n"
		"  --wait-device-ms N     device-open wait timeout [60000]\n"
		"  --mode NAME            coverage or strict [coverage]\n"
		"  --marker NAME          print NAME_PASS or NAME_FAIL\n",
		prog);
}

int main(int argc, char **argv)
{
	static const struct option long_opts[] = {
		{ "device", required_argument, NULL, 'd' },
		{ "targets", required_argument, NULL, 'n' },
		{ "pattern", required_argument, NULL, 'p' },
		{ "repeat", required_argument, NULL, 'r' },
		{ "target", required_argument, NULL, 't' },
		{ "seed", required_argument, NULL, 's' },
		{ "timeout-ms", required_argument, NULL, 'T' },
		{ "wait-device-ms", required_argument, NULL, 'w' },
		{ "mode", required_argument, NULL, 'm' },
		{ "marker", required_argument, NULL, 'M' },
		{ "help", no_argument, NULL, 'h' },
		{}
	};
	struct virtio_genirq_ioctl_set_targets set = {};
	struct virtio_genirq_ioctl_targets *targets = NULL;
	struct virtio_genirq_ioctl_counts *counts = NULL;
	struct virtio_genirq_ioctl_run *run = NULL;
	struct virtio_genirq_ioctl_info info = {};
	struct test_config cfg = {
		.device = "/dev/virtio-genirq0",
		.pattern = PATTERN_RANGE,
		.mode = MODE_COVERAGE,
		.targets = 4,
		.repeat = 1,
		.target = 0,
		.seed = 1,
		.timeout_ms = 5000,
		.wait_device_ms = 60000,
	};
	uint64_t expected[VIRTIO_GENIRQ_MAX_TARGETS];
	uint64_t deadline;
	bool pass = false;
	int fd = -1;
	int opt;
	int ret = 1;

	while ((opt = getopt_long(argc, argv, "d:n:p:r:t:s:T:w:m:M:h",
				  long_opts, NULL)) != -1) {
		switch (opt) {
		case 'd':
			cfg.device = optarg;
			break;
		case 'n':
			if (parse_u32(optarg, &cfg.targets))
				goto bad_arg;
			break;
		case 'p':
			if (!strcmp(optarg, "range"))
				cfg.pattern = PATTERN_RANGE;
			else if (!strcmp(optarg, "same"))
				cfg.pattern = PATTERN_SAME;
			else if (!strcmp(optarg, "random"))
				cfg.pattern = PATTERN_RANDOM;
			else
				goto bad_arg;
			break;
		case 'r':
			if (parse_u32(optarg, &cfg.repeat))
				goto bad_arg;
			break;
		case 't':
			if (parse_u32(optarg, &cfg.target))
				goto bad_arg;
			break;
		case 's':
			if (parse_u32(optarg, &cfg.seed))
				goto bad_arg;
			break;
		case 'T':
			if (parse_u32(optarg, &cfg.timeout_ms))
				goto bad_arg;
			break;
		case 'w':
			if (parse_u32(optarg, &cfg.wait_device_ms))
				goto bad_arg;
			break;
		case 'm':
			if (!strcmp(optarg, "coverage"))
				cfg.mode = MODE_COVERAGE;
			else if (!strcmp(optarg, "strict"))
				cfg.mode = MODE_STRICT;
			else
				goto bad_arg;
			break;
		case 'M':
			cfg.marker = optarg;
			break;
		case 'h':
			usage(argv[0]);
			return 0;
		default:
			goto bad_arg;
		}
	}

	if (!cfg.targets || cfg.targets > VIRTIO_GENIRQ_MAX_TARGETS ||
	    cfg.repeat > VIRTIO_GENIRQ_MAX_REPEAT)
		goto bad_arg;

	targets = calloc(1, sizeof(*targets));
	counts = calloc(1, sizeof(*counts));
	run = calloc(1, sizeof(*run));
	if (!targets || !counts || !run) {
		perror("calloc");
		goto out;
	}

	if (build_run(&cfg, run, expected)) {
		fprintf(stderr, "invalid pattern arguments\n");
		goto out;
	}

	fd = open_device_wait(cfg.device, cfg.wait_device_ms);
	if (fd < 0) {
		perror(cfg.device);
		goto out;
	}

	if (ioctl(fd, VIRTIO_GENIRQ_GET_INFO, &info)) {
		perror("VIRTIO_GENIRQ_GET_INFO");
		goto out;
	}
	if (info.version != VIRTIO_GENIRQ_IOCTL_VERSION ||
	    cfg.targets > info.max_targets || run->op_count > info.max_ops) {
		fprintf(stderr, "unsupported virtio_genirq ABI\n");
		goto out;
	}

	set.count = cfg.targets;
	if (ioctl(fd, VIRTIO_GENIRQ_SET_TARGETS, &set)) {
		perror("VIRTIO_GENIRQ_SET_TARGETS");
		goto out;
	}
	if (ioctl(fd, VIRTIO_GENIRQ_GET_TARGETS, targets)) {
		perror("VIRTIO_GENIRQ_GET_TARGETS");
		goto out;
	}
	if (targets->count != cfg.targets) {
		fprintf(stderr, "target count mismatch: got %u expected %u\n",
			targets->count, cfg.targets);
		goto out;
	}
	if (ioctl(fd, VIRTIO_GENIRQ_CLEAR)) {
		perror("VIRTIO_GENIRQ_CLEAR");
		goto out;
	}
	if (ioctl(fd, VIRTIO_GENIRQ_RUN, run)) {
		perror("VIRTIO_GENIRQ_RUN");
		goto out;
	}

	deadline = now_ms() + (cfg.timeout_ms ?: 5000);
	for (;;) {
		if (ioctl(fd, VIRTIO_GENIRQ_GET_COUNTS, counts)) {
			perror("VIRTIO_GENIRQ_GET_COUNTS");
			goto out;
		}

		pass = counts_pass(expected, counts, &cfg);
		if (pass || now_ms() >= deadline)
			break;

		struct pollfd pfd = {
			.fd = fd,
			.events = POLLIN,
		};
		uint64_t now = now_ms();
		int timeout = now >= deadline ? 0 : (int)(deadline - now);

		if (poll(&pfd, 1, timeout) < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			goto out;
		}
	}

	print_result(&cfg, targets, counts, expected, pass);
	ret = pass ? 0 : 1;

out:
	if (ret && cfg.marker)
		printf("%s_FAIL\n", cfg.marker);
	if (fd >= 0)
		close(fd);
	free(run);
	free(counts);
	free(targets);
	return ret;

bad_arg:
	usage(argv[0]);
	if (cfg.marker)
		printf("%s_FAIL\n", cfg.marker);
	return 1;
}
