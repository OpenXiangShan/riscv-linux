#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
set -euo pipefail

name=${1:?missing video test ID}
case "$name" in
    video-image) binary=video_abc_image_test ;;
    video-metadata) binary=video_abc_metadata_test ;;
    video-encoder) binary=video_v10_encoder_smoke ;;
    video-abc) binary=video_abc_loopback ;;
    *) echo "Unknown video test $name"; exit 1 ;;
esac

[[ $(id -u) == 0 ]]
ulimit -n 4096
mkdir -p /opt/evidence
log=/opt/evidence/$name.log
/opt/tests/video/"$binary" 2>&1 | tee "$log"
python3 /opt/video_check.py "$name" "$log" | tee -a "$log"
