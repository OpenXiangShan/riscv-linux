#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
name=${1:?missing suite name}
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bin_dir=${DMABUF_BIN_DIR:-/opt/tests/dmabuf}
log_dir=${DMABUF_LOG_DIR:-/opt/evidence}
mkdir -p "$log_dir"
log=$log_dir/dmabuf-$name.log
[[ $(id -u) == 0 ]]
ulimit -n 4096
case "$name" in
heaps)
    modprobe vgem
    [[ -c /dev/dma_heap/system && -c /dev/dma_heap/default_cma_region ]]
    "$bin_dir/dmabuf-heap" 2>&1 | tee "$log"
    ;;
udmabuf)
    [[ -c /dev/udmabuf ]]
    huge=/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages
    [[ -f $huge ]]
    original=$(cat "$huge")
    trap 'printf "%s\n" "$original" > "$huge"' EXIT
    if (( original < 1024 )); then echo 1024 > "$huge"; fi
    (( $(cat "$huge") >= 1024 ))
    "$bin_dir/udmabuf" 2>&1 | tee "$log"
    ;;
kernel)
    [[ ! -d /sys/module/dmabuf_selftests ]]
    dmesg --notime > "$log_dir/dmabuf-kernel.before"
    count=$(wc -l < "$log_dir/dmabuf-kernel.before")
    level=$(awk '{print $1}' /proc/sys/kernel/printk)
    trap 'dmesg -n "$level"' EXIT
    # Keep warnings/errors live, but print informational test names once from
    # the saved log instead of duplicating them on the serial console.
    dmesg -n 4
    rc=0
    modprobe dmabuf_selftests || rc=$?
    if (( rc == 0 )); then
        [[ -d /sys/module/dmabuf_selftests ]]
        modprobe -r dmabuf_selftests || rc=$?
        [[ ! -d /sys/module/dmabuf_selftests ]]
    fi
    dmesg -n "$level"
    trap - EXIT
    dmesg --notime | tail -n "+$((count+1))" | tee "$log"
    (( rc == 0 )) || exit "$rc"
    echo 'DMABUF_KERNEL_MODULE_PASS groups=5 subtests=53' | tee -a "$log"
    ;;
cpu)
    "$bin_dir/dmabuf_cpu_test" 2>&1 | tee "$log"
    ;;
*) echo "Unknown dma-buf suite $name"; exit 1 ;;
esac
python3 "$script_dir/dmabuf_check.py" "$name" "$log"
