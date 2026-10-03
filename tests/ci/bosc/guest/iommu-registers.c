// SPDX-License-Identifier: GPL-2.0-or-later
/* Read only CAP/DDTP with explicit 64-bit MMIO transactions. */
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static uint64_t read64(const volatile uint64_t *ptr)
{
    uint64_t value;

    __asm__ volatile ("ld %0, 0(%1)" : "=r" (value) : "r" (ptr) : "memory");
    return value;
}

int main(int argc, char **argv)
{
    uint64_t base, cap, ddtp;
    volatile uint64_t *map;
    int fd;

    if (argc != 2)
        return 2;
    if (!strcmp(argv[1], "kmh"))
        base = 0x311f0000;
    else if (!strcmp(argv[1], "bosc"))
        base = 0x4f80200000;
    else
        return 2;
    fd = open("/dev/mem", O_RDONLY | O_SYNC);
    if (fd < 0) {
        perror("open /dev/mem");
        return 1;
    }
    map = mmap(NULL, 4096, PROT_READ, MAP_SHARED, fd, base);
    close(fd);
    if (map == MAP_FAILED) {
        perror("mmap IOMMU");
        return 1;
    }
    cap = read64(map);
    ddtp = read64(map + 2);
    munmap((void *)map, 4096);
    printf("{\"caps\":%" PRIu64 ",\"ddtp\":%" PRIu64 "}\n", cap, ddtp);
    return 0;
}
