#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
# When copying or porting substantial portions of this code,
# retain the copyright notice and the full MIT license text.

set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
node --test "$ROOT/scripts/field19/test-video-metrics.mjs" \
    "$ROOT/scripts/field19/test-video-observer.mjs" \
    "$ROOT/scripts/field19/test-video-comparison-recovery.mjs" \
    "$ROOT/scripts/field19/test-video-arm.mjs"
node --check "$ROOT/scripts/field19/video-metrics.mjs"
node --check "$ROOT/scripts/field19/videoobserve.mjs"
sh -n "$ROOT/scripts/field19/video-round.sh"
