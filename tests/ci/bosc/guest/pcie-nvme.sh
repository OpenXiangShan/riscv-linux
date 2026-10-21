#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
source /opt/case.env
trap 'rc=$?; echo "PCIE_NVME_FAIL line=$LINENO rc=$rc" >&2; exit "$rc"' ERR

read -r -a buses <<< "$CI_PCIE_BUSES"
test "${#buses[@]}" = "$CI_NVME_ROOTS"
declare -A seen=()
irq_count() {
    awk -v c="$1" '$NF ~ ("^" c "q[1-9][0-9]*$") {
        for (i=2; i<=NF && $i ~ /^[0-9]+$/; i++) n+=$i
    } END {print n+0}' /proc/interrupts
}
n=0
for path in /sys/class/nvme/nvme*; do
    test -e "$path" || continue
    controller=${path##*/}
    serial=$(tr -d ' ' < "$path/serial")
    [[ "$serial" == LINUXCI* ]]
    index=${serial#LINUXCI}
    [[ "$index" =~ ^[0-9]+$ ]]
    test "$index" -lt "${#buses[@]}"
    test -z "${seen[$index]:-}"
    seen[$index]=1

    for _tries in {1..20}; do
        if test "$(cat "$path/state" 2>/dev/null)" = live &&
           test -e "$path/device/driver" &&
           test -d "$path/device/msi_irqs" &&
           compgen -G "$path/device/msi_irqs/*" > /dev/null; then
            break
        fi
        sleep 1
    done
    test "$(cat "$path/state")" = live
    test "$(basename "$(readlink -f "$path/device/driver")")" = nvme
    test -d "$path/device/msi_irqs"
    compgen -G "$path/device/msi_irqs/*" > /dev/null

    namespace="/dev/${controller}n1"
    for _tries in {1..20}; do
        test -b "$namespace" && break
        sleep 1
    done
    test -b "$namespace"

    bus=${buses[$index]}
    [[ "$bus" =~ ^pcie-d([0-3])-p([0-2])$ ]]
    die=${BASH_REMATCH[1]}
    port=${BASH_REMATCH[2]}
    domain=$(printf '%04x' "$((die * 3 + port))")
    root="/sys/bus/pci/devices/$domain:00:00.0"
    test -e "$root"
    bdf=$(basename "$(readlink -f "$path/device")")
    test "$bdf" = "$domain:01:00.0"
    case "$(readlink -f "$path/device")" in
        "$(readlink -f "$root")"/*) ;;
        *) echo "NVMe $serial is not below $root"; exit 1 ;;
    esac
    # The DT describes the platform host bridge, not its PCI root port.
    host=$(dirname "$(dirname "$(readlink -f "$root")")")
    dt="$host/of_node"
    test -d "$dt"
    test ! -e "$path/device/iommu"
    test ! -e "$dt/iommu-map"
    case "$CI_PCIE_MSI" in
        imsic)
            test -f "$dt/msi-parent"
            test ! -e "$dt/snps,imsi-rx-forward"
            chip='PCI-MSI'
            ;;
        imsi-rx)
            test ! -e "$dt/msi-parent"
            test ! -e "$dt/msi-map"
            test -f "$dt/snps,imsi-rx-forward"
            chip='DW-PCI-MSI'
            ;;
        *) echo "Unknown PCIe MSI route: $CI_PCIE_MSI"; exit 1 ;;
    esac
    grep -E " $chip(X)?-$bdf .* ${controller}q[1-9][0-9]*$" /proc/interrupts
    node=$(cat "$root/numa_node")
    if (( CI_NUMA_NODES > 0 )); then
        test "$node" = "$die"
    else
        # A NUMA-enabled kernel can assign UMA devices to its fallback node.
        [[ "$node" == -1 || "$node" == 0 ]]
        test ! -e "$dt/numa-node-id"
    fi

    dd if=/dev/urandom of=/tmp/ci-pcie-nvme-src bs=4096 count=256
    before=$(irq_count "$controller")
    dd if=/tmp/ci-pcie-nvme-src of="$namespace" bs=4096 count=256 \
        seek=256 oflag=direct conv=fsync
    dd if="$namespace" of=/tmp/ci-pcie-nvme-dst bs=4096 count=256 \
        skip=256 iflag=direct
    after=$(irq_count "$controller")
    test "$after" -gt "$before"
    source_hash=$(sha256sum /tmp/ci-pcie-nvme-src | cut -d ' ' -f1)
    read_hash=$(sha256sum /tmp/ci-pcie-nvme-dst | cut -d ' ' -f1)
    test "$source_hash" = "$read_hash"
    echo "PCIE_NVME $serial bus=$bus bdf=$bdf numa=$node route=$CI_PCIE_MSI bytes=1048576 sha256=$source_hash read_sha256=$read_hash irq_before=$before irq_after=$after"
    n=$((n + 1))
done

test "$n" = "$CI_NVME_ROOTS"
cat /proc/interrupts
