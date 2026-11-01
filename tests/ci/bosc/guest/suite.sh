#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -uo pipefail
set -a
source /opt/case.env
set +a
[[ "$1" == "$CI_NONCE" ]] || exit 1
mkdir -p /lib/modules
mount --bind /opt/modules/host/lib/modules /lib/modules || exit 1
printf '\nCI_BEGIN %s %s\n' "$CI_NONCE" "$CI_CASE"
failed=0
for test_id in $CI_TESTS; do
    printf 'CI_TEST_BEGIN %s %s\n' "$CI_NONCE" "$test_id"
    timeout --signal=TERM --kill-after=30 "$CI_CHILD_TIMEOUT" bash /opt/test.sh "$test_id"
    rc=$?
    printf '\nCI_RESULT %s %s %d\n' "$CI_NONCE" "$test_id" "$rc"
    if (( rc != 0 )); then
        if [[ " $CI_SKIP_TESTS " == *" $test_id "* && "$rc" == 32 ]]; then
            : # The host verifies every TCONF reason and LTP summary.
        elif [[ " $CI_CAPABILITY_SKIPS " == *" $test_id "* && "$rc" == 4 ]]; then
            : # The host requires the matching nonce/test/reason marker.
        else
            failed=1
        fi
    fi
done
sync
printf 'CI_END %s %s %d\n' "$CI_NONCE" "$CI_CASE" "$failed"
exit "$failed"
