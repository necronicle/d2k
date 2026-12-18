#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# Source: https://github.com/necronicle/d2k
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
