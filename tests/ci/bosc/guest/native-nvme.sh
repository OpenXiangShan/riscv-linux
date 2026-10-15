#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
source /opt/case.env
if [[ "$CI_MACHINE" == bosc ]]; then
    python3 /opt/bosc-inbound.py
fi
irq_count() {
    awk -v c="$1" '$NF ~ ("^" c "q[1-9][0-9]*$") {for(i=2;i<=NF && $i ~ /^[0-9]+$/;i++) n+=$i} END {print n+0}' /proc/interrupts
}
n=0
for p in /sys/class/nvme/nvme*; do
    test -e "$p" || continue
    c=${p##*/}
    serial=$(tr -d ' ' < "$p/serial")
    [[ "$serial" == LINUXCI* ]]
    test "$(cat "$p/state")" = live
    test "$(basename "$(readlink -f "$p/device/driver")")" = nvme
    test -L "$p/device/iommu"
    domain=$(cat "$p/device/iommu_group/type")
    [[ "$domain" == DMA || "$domain" == DMA-FQ ]]
    bdf=$(basename "$(readlink -f "$p/device")")
    segment=${bdf%%:*}
    test "$((16#$segment))" = "${serial#LINUXCI}"
    controller=$(basename "$(readlink -f "$p/device/iommu")")
    case "$CI_MACHINE:$segment" in
        kmh:0000) [[ "$controller" == *311f0000* ]];;
        kmh:0001) [[ "$controller" == *311f1000* ]];;
        bosc:000[0-2])
            expected=$(printf '%x' "$((0x4f80200000 + 16#$segment * 0x10000))")
            [[ "$controller" == "riscv-iommu@$expected.iommu" ]];;
        *) exit 1;;
    esac
    grep -q msi "$p/device/msi_irqs/"*
    echo "NVME $serial $bdf $domain $controller"
    dd if=/dev/urandom of=/tmp/ci-nvme-src bs=4096 count=256
    before=$(irq_count "$c")
    dd if=/tmp/ci-nvme-src of="/dev/${c}n1" bs=4096 count=256 seek=256 oflag=direct conv=fsync
    dd if="/dev/${c}n1" of=/tmp/ci-nvme-dst bs=4096 count=256 skip=256 iflag=direct
    after=$(irq_count "$c")
    test "$(sha256sum /tmp/ci-nvme-src | cut -d ' ' -f1)" = "$(sha256sum /tmp/ci-nvme-dst | cut -d ' ' -f1)"
    test "$after" -gt "$before"
    echo "NVME_DMA $serial irq_before=$before irq_after=$after"
    n=$((n+1))
done
cat /proc/interrupts
test "$n" = "$CI_NVME_ROOTS"
