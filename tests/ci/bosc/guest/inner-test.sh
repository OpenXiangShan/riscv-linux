#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
mode=$1
nonce=$2
export CI_CASE=inner-$mode
source /opt/inner-case.env
finish() {
    local rc=$?
    printf '\nINNER_RESULT %s %s %d\n' "$nonce" "$mode" "$rc"
    sync
    poweroff -f
}
trap finish EXIT
evidence=/opt/evidence/inner-$mode-$nonce
mkdir -p "$evidence"
cp /sys/firmware/fdt "$evidence/boot.dtb"
cat /proc/cmdline > "$evidence/cmdline"
test "$(tr -d '\0' < /sys/firmware/devicetree/base/model)" = 'Xiangshan Kunminghu QEMU machine'
if [[ "$mode" == nested ]]; then expected=$HOST_KERNEL; else expected=$INNER_KERNEL; fi
profile=guest
[[ "$mode" != nested ]] || profile=host
mkdir -p /lib/modules
mount --bind "/opt/modules/$profile/lib/modules" /lib/modules
test "$(uname -r)" = "$expected"
grep -q '^overlay / overlay ' /proc/mounts
grep -q '^host0 /opt virtiofs ' /proc/mounts
test -b /dev/vda
grep -q '\[never\]' /sys/kernel/mm/transparent_hugepage/enabled
test "$(cat /sys/devices/system/cpu/online)" = 0
case "$mode" in
vfio-nvme-s2)
    modprobe nvme
    python3 /opt/vfio-nvme.py guest "$nonce"
    ;;
direct|mmode)
    echo always > /sys/kernel/mm/transparent_hugepage/enabled
    /opt/tests/thp-check
    echo never > /sys/kernel/mm/transparent_hugepage/enabled
    ;;
genirq|deferred)
    for pattern in range same random; do
        /opt/tests/virtio_genirq/virtio-genirq-test --device /dev/virtio-genirq0 \
            --targets 4 --pattern "$pattern" --repeat 64 --seed 7 --target 0 \
            --timeout-ms 30000 --mode coverage --marker INNER_GENIRQ
    done
    ;;
vfio-genirq)
    /opt/tests/virtio_genirq/virtio-genirq-test --device /dev/virtio-genirq0 \
        --targets 4 --pattern range --repeat 64 --timeout-ms 30000 --mode coverage --marker VFIO_GENIRQ
    ;;
vfio-s1s2|vfio-s2)
    test -b /dev/vdb
    if [[ "$mode" == vfio-s1s2 ]]; then
        test -L /sys/bus/platform/devices/310a1000.virtio-vfio/iommu_group
        test -n "$(ls -d /sys/bus/virtio/drivers/virtio_iommu/virtio*)"
    fi
    endpoint=$(basename "$(readlink -f /sys/class/block/vdb/device)")
    [[ "$endpoint" =~ ^virtio[0-9]+$ ]]
    irq_count() {
        awk -v name="$endpoint" '$NF == name { n+=$2 } END { print n+0 }' /proc/interrupts
    }
    before=$(irq_count)
    mkdir -p /tmp/vfio-blk
    mount /dev/vdb /tmp/vfio-blk
    dd if=/dev/urandom of=/tmp/data-src bs=4096 count=256
    dd if=/tmp/data-src of=/tmp/vfio-blk/data bs=4096 conv=fsync oflag=direct
    umount /tmp/vfio-blk
    mount /dev/vdb /tmp/vfio-blk
    dd if=/tmp/vfio-blk/data of=/tmp/data-dst bs=4096 iflag=direct
    test "$(sha256sum /tmp/data-src | cut -d ' ' -f1)" = "$(sha256sum /tmp/data-dst | cut -d ' ' -f1)"
    umount /tmp/vfio-blk
    cat /proc/interrupts
    after=$(irq_count)
    test "$after" -gt "$before"
    echo "VFIO_IRQ $endpoint before=$before after=$after"
    ;;
nested)
    test -c /dev/kvm
    CI_INNER_AIA=emul bash /opt/inner-run.sh direct "$nonce-l2"
    ;;
*) exit 1;;
esac
