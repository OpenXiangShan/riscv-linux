#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

name=${1:?missing Binder test ID}
case "$name" in
    binderfs) binary=binderfs_test; expected=3 ;;
    binder-ipc) binary=binder_ipc_test; expected=8 ;;
    *) echo "Unknown Binder test $name"; exit 1 ;;
esac

[[ $(id -u) == 0 ]]
grep -qw binder /proc/filesystems
ulimit -n 4096
mkdir -p /opt/evidence
log=/opt/evidence/$name.tap
rc=0
/opt/tests/binder/"$binary" 2>&1 | tee "$log" || rc=$?
(( rc == 0 )) || exit "$rc"
# Even exit zero must include the complete TAP plan with no skipped cases.
awk -v expected="$expected" '
    /^1\.\./ { plans++; if ($0 != "1.." expected) bad = 1 }
    /^not ok / || /^Bail out!/ || /#[[:space:]]*(SKIP|XFAIL|XPASS)/ { bad = 1 }
    /^ok [0-9]+ / { count++; if ($2 != count) bad = 1 }
    END { if (plans != 1 || count != expected || bad) exit 1 }
' "$log"
printf 'BINDER_CI_PASS %s tests=%d\n' "$name" "$expected" | tee -a "$log"
