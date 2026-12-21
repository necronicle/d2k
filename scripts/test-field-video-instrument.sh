#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
node --test "$ROOT/scripts/field19/test-video-metrics.mjs" \
    "$ROOT/scripts/field19/test-video-observer.mjs" \
    "$ROOT/scripts/field19/test-video-comparison-recovery.mjs" \
    "$ROOT/scripts/field19/test-video-arm.mjs"
node --check "$ROOT/scripts/field19/video-metrics.mjs"
node --check "$ROOT/scripts/field19/videoobserve.mjs"
sh -n "$ROOT/scripts/field19/video-round.sh"
