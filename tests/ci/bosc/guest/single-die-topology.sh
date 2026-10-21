#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
source /opt/case.env

dt=/sys/firmware/devicetree/base
test ! -d "$dt/distance-map"
if find "$dt" -name numa-node-id -print -quit | grep -q .; then
    echo 'Unexpected NUMA property in single-die DT'
    exit 1
fi
test "$(cat /sys/devices/system/cpu/online)" = "$CI_ONLINE"

echo "SINGLE_DIE_DT numa=absent distance_map=absent CPUs=$CI_ONLINE"
