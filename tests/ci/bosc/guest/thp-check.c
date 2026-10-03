// SPDX-License-Identifier: GPL-2.0-or-later
#define _GNU_SOURCE
#include <sys/mman.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    size_t size = 64 * 1024 * 1024;
    unsigned char *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED || madvise(p, size, MADV_HUGEPAGE)) return 1;
    for (size_t i = 0; i < size; i++) p[i] = (unsigned char)(i ^ (i >> 12));
    FILE *f = fopen("/proc/self/smaps", "r");
    char line[512]; unsigned long huge = 0, value;
    if (!f) return 1;
    while (fgets(line, sizeof(line), f))
        if (sscanf(line, "AnonHugePages: %lu kB", &value) == 1) huge += value;
    fclose(f);
    for (size_t i = 0; i < size; i++)
        if (p[i] != (unsigned char)(i ^ (i >> 12))) return 1;
    printf("AnonHugePages=%lu kB data verified\n", huge);
    munmap(p, size);
    return huge < 2048;
}
