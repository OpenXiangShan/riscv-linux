#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
source /opt/case.env

if grep -qw 'task=0x90010000' /proc/cmdline; then
    finish_guest() {
        local rc=$?
        trap - EXIT
        sync
        printf '\nAUTOTEST_GUEST_END %s %d\n' "$CI_NONCE" "$rc"
        poweroff -f
    }
    trap finish_guest EXIT
    test "$(uname -r)" = "$CI_GUEST_KERNEL"
    test "$(cat /sys/devices/system/cpu/online)" = "$CI_ONLINE"
    grep -q '\[never\]' /sys/kernel/mm/transparent_hugepage/enabled
    grep -q '^host0 /opt virtiofs ' /proc/mounts
    mkdir -p /lib/modules
    mount --bind /opt/modules/guest/lib/modules /lib/modules
    printf '\nAUTOTEST_GUEST_BEGIN %s\n' "$CI_NONCE"
    uname -a
    cat /proc/cmdline /proc/mounts
    export TASK_RUNNER_OVERLAY_ROOT=/mnt/autotest-guest
    bash /opt/release-run.sh
    exit 0
fi

failed=0
finish_host() {
    local rc=$?
    trap - EXIT
    (( rc == 0 )) || failed=1
    sync
    printf '\nCI_END %s %s %d\n' "$CI_NONCE" "$CI_CASE" "$failed"
    exit "$failed"
}
trap finish_host EXIT
printf '\nCI_BEGIN %s %s\n' "$CI_NONCE" "$CI_CASE"
mkdir -p /lib/modules
mount --bind /opt/modules/host/lib/modules /lib/modules
for id in boot thp-default; do
    rc=0
    bash /opt/test.sh "$id" || rc=$?
    printf '\nCI_RESULT %s %s %d\n' "$CI_NONCE" "$id" "$rc"
    test "$rc" = 0
done
if [[ "$CI_AUTOTEST" == guest ]]; then
    test -c /dev/kvm
    # Mask the release kernel directory so find selects only this run's Image.
    mkdir -p /usr/share/Xiangshan/kernel-mainline/guest
    mount --bind /opt/guest /usr/share/Xiangshan/kernel-mainline/guest
    export PATH=/opt/bin:$PATH
fi
rc=0
timeout --signal=TERM --kill-after=10 "$CI_CHILD_TIMEOUT" bash /opt/release-run.sh \
    2>&1 | tee /opt/evidence/autotest.log || rc=$?
printf '\nCI_RESULT %s autotest-%s %d\n' "$CI_NONCE" "$CI_AUTOTEST" "$rc"
exit "$rc"
