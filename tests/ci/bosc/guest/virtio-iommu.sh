#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
test -b /dev/vda
test -d /sys/bus/virtio/drivers/virtio_iommu/virtio0
test -L /sys/bus/platform/devices/310a1000.virtio1/iommu_group
group=/sys/bus/platform/devices/310a1000.virtio1/iommu_group
case "$(cat "$group/type")" in DMA|DMA-FQ) ;; *) exit 1;; esac
mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || test -d /sys/kernel/tracing/events
trace=/sys/kernel/tracing
test -e "$trace/events/iommu/map/enable"
echo 1 > "$trace/events/iommu/map/enable"
echo 1 > "$trace/events/iommu/unmap/enable"
trap 'echo 0 > "$trace/events/iommu/map/enable"; echo 0 > "$trace/events/iommu/unmap/enable"' EXIT
mkdir -p /tmp/ci-vda
mount /dev/vda /tmp/ci-vda
dd if=/dev/urandom of=/tmp/ci-vda-src bs=4096 count=256
dd if=/tmp/ci-vda-src of=/tmp/ci-vda/data bs=4096 oflag=direct conv=fsync
umount /tmp/ci-vda
mount /dev/vda /tmp/ci-vda
dd if=/tmp/ci-vda/data of=/tmp/ci-vda-dst bs=4096 iflag=direct
test "$(sha256sum /tmp/ci-vda-src | cut -d ' ' -f1)" = "$(sha256sum /tmp/ci-vda-dst | cut -d ' ' -f1)"
umount /tmp/ci-vda
echo 0 > "$trace/events/iommu/map/enable"
echo 0 > "$trace/events/iommu/unmap/enable"
mkdir -p /opt/evidence
cp "$trace/trace" /opt/evidence/virtio-iommu.trace
grep ' map:.*iova=' /opt/evidence/virtio-iommu.trace | sed -n '1,4p'
grep ' unmap:' /opt/evidence/virtio-iommu.trace | sed -n '1,4p'
sha256sum /opt/evidence/virtio-iommu.trace
echo VIRTIO_IOMMU_IO_PASS
