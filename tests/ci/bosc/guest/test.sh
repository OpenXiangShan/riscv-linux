#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
source /opt/case.env
case "$1" in
boot)
    test -b /dev/pmem0 && test -b /dev/pmem1
    grep -q '^overlay / overlay ' /proc/mounts
    grep -q '^/dev/pmem1 /opt ext4 ' /proc/mounts
    test "$(uname -r)" = "$CI_KERNEL"
    test "$(cat /sys/devices/system/cpu/online)" = "$CI_ONLINE"
    frequency=$(od -An -tx1 /sys/firmware/devicetree/base/cpus/timebase-frequency | tr -d ' \n')
    test "$frequency" = "$CI_TIMEBASE"
    memory=$(od -An -tx1 /sys/firmware/devicetree/base/memory@80000000/reg | tr -d ' \n')
    test "$memory" = "${CI_MEMORY_REG:-00000000800000000000000340000000}"
    cat /proc/cmdline /proc/mounts
    echo "Linux=$CI_KERNEL online=$CI_ONLINE timebase_be=$frequency memory_be=$memory"
    ;;
thp-default) grep -q '\[never\]' /sys/kernel/mm/transparent_hugepage/enabled ;;
dmabuf-*) exec bash /opt/dmabuf-selftest.sh "${1#dmabuf-}" ;;
binderfs|binder-ipc) exec bash /opt/binder-selftest.sh "$1" ;;
video-*) exec bash /opt/video-selftest.sh "$1" ;;
mm-map-fixed) exec /opt/tests/mm/map_fixed_noreplace ;;
mm-madv-populate) exec /opt/tests/mm/madv_populate ;;
mm-mremap) exec /opt/tests/mm/mremap_test -t 16 ;;
mm-prctl-thp) exec /opt/tests/mm/prctl_thp_disable ;;
mm-uffd)
    original=$(cat /proc/sys/vm/nr_hugepages)
    trap 'echo "$original" > /proc/sys/vm/nr_hugepages' EXIT
    echo 32 > /proc/sys/vm/nr_hugepages
    /opt/tests/mm/uffd-unit-tests
    ;;
mm-khugepaged)
    trap 'echo never > /sys/kernel/mm/transparent_hugepage/enabled; swapoff /dev/zram0 2>/dev/null || :; echo 1 > /sys/block/zram0/reset' EXIT
    test -b /dev/zram0 || modprobe zram
    echo 64M > /sys/block/zram0/disksize
    mkswap /dev/zram0
    swapon /dev/zram0
    echo madvise > /sys/kernel/mm/transparent_hugepage/enabled
    /opt/tests/mm/khugepaged
    ;;
mm-thp)
    trap 'echo never > /sys/kernel/mm/transparent_hugepage/enabled' EXIT
    echo always > /sys/kernel/mm/transparent_hugepage/enabled
    /opt/tests/thp-check
    ;;
mm-zram)
    test -b /dev/zram0 || modprobe zram
    trap 'swapoff /dev/zram0 2>/dev/null || :; echo 1 > /sys/block/zram0/reset' EXIT
    echo 64M > /sys/block/zram0/disksize
    mkswap /dev/zram0
    swapon /dev/zram0
    grep '^/dev/zram0 ' /proc/swaps
    swapoff /dev/zram0
    mkfs.ext4 -F /dev/zram0
    mkdir -p /tmp/ci-zram
    mount /dev/zram0 /tmp/ci-zram
    dd if=/dev/urandom of=/tmp/ci-zram/data bs=1M count=8
    sum=$(sha256sum /tmp/ci-zram/data); sync
    test "$(sha256sum /tmp/ci-zram/data)" = "$sum"
    cat /sys/block/zram0/mm_stat
    umount /tmp/ci-zram
    ;;
ltp-*)
    export LTPROOT=/opt/tests/ltp
    export TMPDIR=/tmp
    exec "$LTPROOT/${1#ltp-}"
    ;;
crypto-afalg) exec /opt/tests/crypto-afalg ;;
riscv-hwprobe) exec /opt/tests/riscv/hwprobe/hwprobe ;;
riscv-cbo) exec /opt/tests/riscv/hwprobe/cbo ;;
riscv-which-cpus) exec /opt/tests/riscv/hwprobe/which-cpus ;;
riscv-zicbop) exec /opt/tests/riscv/hwprobe/zicbop ;;
riscv-vector) cd /opt/tests/riscv/vector; ./v_initval; ./vstate_prctl ;;
riscv-sigreturn) exec /opt/tests/riscv/sigreturn/sigreturn ;;
riscv-mmap) cd /opt/tests/riscv/mm; exec bash ./run_mmap.sh ;;
kvm-mmode) exec /opt/tests/kvm/riscv/mmode_test ;;
kvm-hmode) exec /opt/tests/kvm/riscv/hmode_test ;;
kvm-reg-list) exec /opt/tests/kvm/get-reg-list ;;
kvm-timer)
    # Outer TCG's event loop cannot guarantee the hardware-oriented 100us
    # default. Keep all vCPUs, iterations and migration; bound delivery to
    # an additional 10ms in this software-emulation CI environment.
    echo 'KVM_TIMER outer=TCG period_ms=10 margin_us=10000 vcpus=4 iterations=5 migration_ms=2'
    exec /opt/tests/kvm/arch_timer -e 10000
    ;;
kvm-memslots) exec /opt/tests/kvm/set_memory_region_test ;;
genirq-*)
    pattern=${1#genirq-}; repeat=8; extra=()
    case "$pattern" in same) repeat=16; extra=(--target 0);; random) repeat=64; extra=(--seed 7);; esac
    exec /opt/tests/virtio_genirq/virtio-genirq-test --device /dev/virtio-genirq0 \
        --targets 4 --pattern "$pattern" --repeat "$repeat" "${extra[@]}" \
        --timeout-ms 5000 --mode coverage --marker GENIRQ
    ;;
single-die-topology) exec bash /opt/single-die-topology.sh ;;
numa-topology) exec bash /opt/numa-topology.sh ;;
pcie-nvme) exec bash /opt/pcie-nvme.sh ;;
native-nvme) exec bash /opt/native-nvme.sh ;;
virtio-iommu-s1) exec bash /opt/virtio-iommu.sh ;;
inner-deferred) exec python3 /opt/two-vm.py "$CI_NONCE" ;;
inner-vfio-nvme-s2) exec python3 /opt/vfio-nvme.py host "$CI_NONCE" "$CI_MACHINE" ;;
inner-*) exec bash /opt/inner-run.sh "${1#inner-}" "$CI_NONCE" ;;
*) echo "Unknown test $1"; exit 1 ;;
esac
