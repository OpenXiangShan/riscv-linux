#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail
source /opt/case.env

test "$(cat /sys/devices/system/node/online)" = \
    "$(if (( CI_NUMA_NODES == 1 )); then echo 0; else echo 0-$((CI_NUMA_NODES - 1)); fi)"

IFS='|' read -r -a expected_cpus <<< "$CI_NUMA_CPU_LISTS"
test "${#expected_cpus[@]}" = "$CI_NUMA_NODES"
for ((node = 0; node < CI_NUMA_NODES; node++)); do
    path="/sys/devices/system/node/node$node"
    test -d "$path"
    test "$(cat "$path/cpulist")" = "${expected_cpus[node]}"
    awk -v node="$node" '$1 == "Node" && $2 == node && $3 == "MemTotal:" && $4 > 0 { found=1 } END { exit !found }' \
        "$path/meminfo"
    cat "$path/cpulist" "$path/distance"
    read -r -a distances < "$path/distance"
    test "${#distances[@]}" = "$CI_NUMA_NODES"
    for ((other = 0; other < CI_NUMA_NODES; other++)); do
        expected=20
        (( node != other )) || expected=10
        test "${distances[other]}" = "$expected"
    done
done

echo "NUMA_ONLINE=$(cat /sys/devices/system/node/online) CPUs=${CI_NUMA_CPU_LISTS}"
