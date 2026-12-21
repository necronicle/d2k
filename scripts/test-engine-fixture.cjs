/*
 * SPDX-FileCopyrightText: 2026 Necronicle
 * SPDX-License-Identifier: MIT
 * D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
 * MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
 * See LICENSE and THIRD_PARTY_NOTICES.md.
 */

// Version output of the router binaries used by installer integration tests.
module.exports = function engineFixture(component, release = '${D2K_RELEASE_ID:-dev}', wire = 33) {
  return `#!/bin/sh
if [ "$1" = --version ]; then
    echo "${component} release=${release} wire=${wire}"
    exit 0
fi
exit ${component === 'd2kc' ? 2 : 0}
`;
};
