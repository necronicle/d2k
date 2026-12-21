#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.
# Offline workflow regression checks. No arguments.
set -eu
cd "$(dirname "$0")/../.github/workflows"
if grep -nE 'workflow_dispatch|inputs\.(publish|force)|cancel-in-progress: true' ci.yml release.yml; then
    echo 'Manual dispatch, release override or automatic cancellation enabled' >&2
    exit 1
fi
grep -Fq 'needs: ci-ok' ci.yml
grep -Fq "github.event_name == 'push'" ci.yml
grep -Fq "github.event_name == 'push'" release.yml
grep -Fq "needs.ci-ok.result == 'success'" ci.yml
grep -Fq "vars.D2K_RELEASE_ENABLED == 'true'" ci.yml
echo 'Automatic release gate PASS'
