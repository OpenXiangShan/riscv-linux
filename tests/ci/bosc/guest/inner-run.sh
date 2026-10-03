#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
mode=$1
nonce=$2
qemu=/opt/inner/qemu
evidence=/opt/evidence/inner-$mode-$nonce
mkdir -p "$evidence"
if [[ "$mode" == mmode ]]; then
    rc=0
    /opt/tests/kvm/riscv/mmode_test --probe-imsic > "$evidence/imsic-probe.log" 2>&1 || rc=$?
    cat "$evidence/imsic-probe.log"
    if [[ "$rc" == 4 ]] && grep -Eq '^MMODE_IMSIC_UNSUPPORTED csr=0x35[01]$' "$evidence/imsic-probe.log"; then
        printf 'CI_SKIP %s inner-mmode M-mode IMSIC CSR emulation unavailable\n' "$nonce"
        exit 4
    fi
    test "$rc" = 0
    grep -qx 'MMODE_IMSIC_AVAILABLE' "$evidence/imsic-probe.log"
fi
runtime=$(mktemp -d /mnt/linux-ci-inner.XXXXXX)
mount -t tmpfs -o size=768M tmpfs "$runtime"
fs_pid=
vm_pid=
log_pid=
bound=0
trace=
device=310a1000.virtio1
path=/sys/bus/platform/devices/$device
stop() {
    local pid=$1
    kill -TERM -- -"$pid" 2>/dev/null || :
    for attempt in $(seq 1 20); do
        kill -0 "$pid" 2>/dev/null || break
        sleep .1
    done
    kill -KILL -- -"$pid" 2>/dev/null || :
    wait "$pid" 2>/dev/null || :
}
restore() {
    [[ ! -L "$path/driver" ]] || echo "$device" > "$path/driver/unbind"
    echo > "$path/driver_override"
    echo "$device" > /sys/bus/platform/drivers/virtio-mmio/bind
    bound=0
    test "$(basename "$(readlink -f "$path/driver")")" = virtio-mmio
    echo VFIO_RESTORED
}
cleanup() {
    local status=$?
    [[ -z "$vm_pid" ]] || stop "$vm_pid"
    [[ -z "$log_pid" ]] || stop "$log_pid"
    [[ -z "$fs_pid" ]] || stop "$fs_pid"
    if (( bound )); then restore || status=1; fi
    if [[ -n "$trace" ]]; then
        echo 0 > "$trace/tracing_on"
        echo 0 > "$trace/events/iommu/map/enable"
        echo 0 > "$trace/events/iommu/unmap/enable"
        cp "$trace/trace" "$evidence/iommu.trace"
    fi
    [[ -n "$log_pid" ]] || cat "$runtime/inner.log" 2>/dev/null || :
    cat "$runtime/virtiofsd.log" 2>/dev/null || :
    cp "$runtime/"*.log "$evidence/" 2>/dev/null || :
    rm -f "$runtime/root.ext4"
    umount "$runtime" || status=1
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
test -c /dev/kvm
# Immutable outer lower root is copied for each guest. The same filesystem is
# never mounted by two kernels through writable block devices.
cp /opt/rootfs.ext4 "$runtime/root.ext4"
setsid /usr/libexec/virtiofsd --socket-path="$runtime/fs.sock" --shared-dir=/opt \
    --log-level=error >"$runtime/virtiofsd.log" 2>&1 &
fs_pid=$!
for attempt in $(seq 1 30); do [[ -S "$runtime/fs.sock" ]] && break; sleep 1; done
test -S "$runtime/fs.sock"
machine=xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem
image=/opt/guest/Image
memory=2G
cpu=host
aia=${CI_INNER_AIA:-hwaccel}
[[ "$aia" == hwaccel || "$aia" == emul ]]
args=(-bios none)
fs_device=vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie
case "$mode" in
mmode) machine+=,kvm-m-mode=on
    image=/opt/firmware/inner-mmode/fw_jump.bin
    args+=(-device loader,file=/opt/guest/Image,addr=0x80400000) ;;
nested) machine+=,kvm-nested=on; image=/opt/host/Image; memory=6G ;;
genirq|deferred) machine+=,my-virtio-genirq=on,my-virtio-devices=genirq
    if [[ "$mode" == deferred ]]; then machine+=,my-virtio-genirq-relay-delay-ms=100; fi ;;
vfio-nvme-s2)
    # The native PCI orchestrator owns binding, migration and restoration.
    test "${CI_VFIO_PCI:-}" = 0000:01:00.0
    test "$(basename "$(readlink -f /sys/bus/pci/devices/$CI_VFIO_PCI/driver)")" = vfio-pci
    test "$(cat /sys/module/vfio_iommu_type1/parameters/allow_unsafe_interrupts)" = N
    # Each PCIe downstream port scans slot 0. Put the two endpoints behind
    # separate switch ports on root 0; root 1 remains the rootfs controller.
    args+=(-device x3130-upstream,id=nvme-switch,bus=dw-pcie,addr=0
           -device xio3130-downstream,id=nvme-port,bus=nvme-switch,chassis=1,slot=1,addr=0
           -device xio3130-downstream,id=fs-port,bus=nvme-switch,chassis=2,slot=2,addr=1
           -device vfio-pci,host=$CI_VFIO_PCI,bus=nvme-port,addr=0)
    fs_device=vhost-user-fs-pci,chardev=charfs,tag=host0,bus=fs-port,addr=0
    ;;
vfio-s2|vfio-s1s2|vfio-genirq)
    machine+=,my-virtio-vfio-platform=on
    if [[ "$mode" == vfio-s1s2 ]]; then
        machine+=,my-virtio-iommu=on,my-virtio-iommu-relay=on,my-virtio-devices=iommu
    fi
    test -L "$path/iommu_group"
    test "$(basename "$(readlink -f "$path/driver")")" = virtio-mmio
    mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || test -d /sys/kernel/tracing/events
    trace=/sys/kernel/tracing
    echo 0 > "$trace/tracing_on"
    echo 16384 > "$trace/buffer_size_kb"
    echo > "$trace/trace"
    echo 1 > "$trace/events/iommu/map/enable"
    echo 1 > "$trace/events/iommu/unmap/enable"
    echo 1 > "$trace/tracing_on"
    echo Y > /sys/module/vfio_iommu_type1/parameters/allow_unsafe_interrupts
    bound=1
    echo "$device" > "$path/driver/unbind"
    echo vfio-platform > "$path/driver_override"
    echo "$device" > /sys/bus/platform/drivers/vfio-platform/bind
    test "$(basename "$(readlink -f "$path/driver")")" = vfio-platform
    args+=(-device vfio-platform,host=$device,x-no-mmap=on)
    ;;
esac
if [[ -n "${CI_INNER_QMP:-}" ]]; then
    args+=(-S -qmp "unix:$CI_INNER_QMP,server=on,wait=off")
fi
args=("$qemu" -M "$machine" -accel kvm,riscv-aia="$aia" -cpu "$cpu" \
    -smp 1 -m "$memory" -display none -monitor none -serial stdio -no-reboot \
    -object memory-backend-memfd,id=mem,size="$memory",share=on \
    -kernel "$image" -append "earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=$mode ci_inner_nonce=$nonce loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow" "${args[@]}" \
    -chardev socket,id=charfs,path="$runtime/fs.sock" \
    -device "$fs_device" \
    -drive file="$runtime/root.ext4",format=raw,readonly=on,if=none,id=root \
    -device virtio-blk-pci,drive=root,bus=dw-pcie1)
printf '%q ' "${args[@]}" > "$evidence/command.sh"
printf '\n' >> "$evidence/command.sh"
cat "$evidence/command.sh"
setsid "${args[@]}" >"$runtime/inner.log" 2>&1 &
vm_pid=$!
setsid python3 /opt/follow-log.py "$runtime/inner.log" "$vm_pid" &
log_pid=$!
rc=0
wait "$vm_pid" || rc=$?
vm_pid=
wait "$log_pid"
test "$rc" = 0
test "$(tr -d '\r' < "$runtime/inner.log" | grep -c "^INNER_RESULT $nonce $mode 0$")" = 1
if grep -Eq 'Kernel panic|Oops:|BUG:|I/O error|EXT4-fs error' "$runtime/inner.log"; then exit 1; fi
if (( bound )); then
    restore
    if [[ "$mode" == vfio-genirq ]]; then
        echo 0 > "$trace/tracing_on"
        cp "$trace/trace" "$evidence/iommu.trace"
        python3 /opt/aia-check.py "$evidence/iommu.trace"
    fi
fi
