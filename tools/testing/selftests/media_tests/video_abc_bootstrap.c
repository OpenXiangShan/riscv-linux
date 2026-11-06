#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <unistd.h>

static void require(int success, const char *operation)
{
	if (success)
		return;
	fprintf(stderr, "ABC_FAIL operation=bootstrap-%s errno=%d\n", operation, errno);
	fflush(NULL);
	reboot(RB_POWER_OFF);
	_exit(1);
}

int main(int argc, char **argv)
{
	const char executable[] = "/workload/package/virtio-video-abc/bin/video_abc_loopback";
	char metadata[64] = { 0 }, trigger[4096];
	char *arguments[] = { (char *)executable, NULL };
	int fd;
	void *memory;
	ssize_t length;

	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc == 1) {
		char *next[] = { "/sbin/video-abc-init", "--root-mounted", NULL };

		mkdir("/dev", 0755);
		mkdir("/newroot", 0755);
		require(!mount("devtmpfs", "/dev", "devtmpfs", 0, NULL), "devtmpfs");
		require(!mount("/dev/pmem0", "/newroot", "ext4", MS_RDONLY, NULL), "rootfs");
		require(!mount("/dev", "/newroot/dev", NULL, MS_MOVE, NULL), "move-dev");
		require(!chroot("/newroot") && !chdir("/"), "rootfs-chroot");
		execv(next[0], next);
		require(0, "rootfs-init");
	}
	require(argc == 2 && !strcmp(argv[1], "--root-mounted"), "arguments");
	require(!mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777"), "tmpfs");
	require(!mount("/dev/pmem1", "/workload", "ext4", MS_RDONLY, NULL), "workload");
	fd = open("/format", O_RDONLY | O_CLOEXEC);
	require(fd >= 0, "rootfs-format-open");
	length = read(fd, metadata, sizeof(metadata) - 1);
	close(fd);
	require(length == 21 && !strcmp(metadata, "BOSC_VIDEO_ROOTFS_V1\n"), "rootfs-format");
	fd = open("/dev/mem", O_RDONLY | O_SYNC | O_CLOEXEC);
	require(fd >= 0, "trigger-open");
	memory = mmap(NULL, sizeof(trigger), PROT_READ, MAP_SHARED, fd, 0x90000000);
	require(memory != MAP_FAILED, "trigger-map");
	memcpy(trigger, memory, sizeof(trigger));
	munmap(memory, sizeof(trigger));
	close(fd);
	trigger[sizeof(trigger) - 1] = 0;
	require(!strcmp(trigger, "ABC_LINUX_TRIGGER_V1\n/workload/package/virtio-video-abc/bin/video_abc_loopback\n"), "trigger-content");
	puts("ABC_FIVE_INPUT_BOOT_PASS rootfs=pmem0 workload=pmem1 trigger=0x90000000");
	execv(executable, arguments);
	require(0, "exec");
	return 1;
}
