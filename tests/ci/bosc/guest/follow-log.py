#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Drain a regular log through EOF after its producer exits."""
import os
import sys
import time

with open(sys.argv[1], 'rb') as stream:
    while True:
        data = stream.read(65536)
        if data:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            continue
        try:
            os.kill(int(sys.argv[2]), 0)
        except ProcessLookupError:
            data = stream.read()
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
            break
        time.sleep(.2)
