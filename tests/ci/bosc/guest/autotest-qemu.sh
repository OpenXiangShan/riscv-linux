#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
# Preserve the release topology and guest_task loader. Supply current QEMU,
# direct S-mode boot and a private copy of the host's mounted root filesystem.
runtime=$(mktemp -d /mnt/autotest-inner.XXXXXX)
mount -t tmpfs -o size=768M tmpfs "$runtime"
vm_pid=
cleanup() {
    local rc=$?
    if [[ -n "$vm_pid" ]]; then
        kill -TERM "$vm_pid" 2>/dev/null || :
        wait "$vm_pid" 2>/dev/null || :
    fi
    rm -f "$runtime/root.ext4"
    umount "$runtime" || rc=1
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' TERM INT
dd if=/dev/pmem0 of="$runtime/root.ext4" bs=1M count=512 status=none
args=()
for ((i = 1; i <= $#; i++)); do
    arg=${!i}
    if [[ "$arg" == file=/dev/pmem0,* ]]; then
        arg="file=$runtime/root.ext4,${arg#file=/dev/pmem0,}"
    fi
    args+=("$arg")
done
args=(/opt/inner/qemu "${args[@]}" -bios none -cpu host)
python3 -c 'import json,sys; json.dump(sys.argv[1:],open("/opt/evidence/inner-command.json","w"),indent=2)' "${args[@]}"
printf 'AUTOTEST_INNER_COMMAND '; printf '%q ' "${args[@]}"; printf '\n'
"${args[@]}" &
vm_pid=$!
rc=0
wait "$vm_pid" || rc=$?
vm_pid=
exit "$rc"
