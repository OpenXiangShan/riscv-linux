#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
addr=
mode=
nonce=
for arg in $(cat /proc/cmdline); do
    case "$arg" in
        task=*) addr=${arg#task=};;
        ci_inner_mode=*) mode=${arg#ci_inner_mode=};;
        ci_inner_nonce=*) nonce=${arg#ci_inner_nonce=};;
    esac
done
if [[ -n "$mode" ]]; then
    case "$mode" in direct|mmode|nested|genirq|deferred|vfio-s2|vfio-s1s2|vfio-genirq|vfio-nvme-s2) ;; *) exit 1;; esac
    [[ "$nonce" =~ ^[0-9a-f]{32}(-l2|-vm[01])?$ ]]
    exec bash /opt/inner-test.sh "$mode" "$nonce"
fi
[[ "$addr" =~ ^0x[0-9a-fA-F]+$ ]] && (( addr > 0 ))
/opt/tests/read-task /dev/mem "$addr" 1048576 task_end > /tmp/linux-ci-task.info
grep -q '^\[task_end\]$' /tmp/linux-ci-task.info
sed '/^\[task\]$/d; /^\[task_end\]$/,$d' /tmp/linux-ci-task.info > /tmp/linux-ci-task.sh
exec bash /tmp/linux-ci-task.sh
