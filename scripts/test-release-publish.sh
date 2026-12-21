#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.
set -eu

ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/release"
export PATH="$TMP/bin:$PATH"
export RUNNER_TEMP="$TMP" GH_REPO=fixture/test RELEASE_ID=d2k-test VERSION=test NOTES=test
export SHA=1111111111111111111111111111111111111111
export OTHER_SHA=2222222222222222222222222222222222222222
export GH_CALLS="$TMP/calls" GH_HEADS="$TMP/heads"
cat > "$TMP/bin/gh" <<'STUB'
#!/bin/sh
printf '%s %s\n' "$1" "$2" >> "$GH_CALLS"
case "$1 $2" in
    'api repos/fixture/test/commits/main')
        attempt=$(grep -c '^api ' "$GH_CALLS")
        head=$(sed -n "${attempt}p" "$GH_HEADS")
        [ "$head" != error ] || exit 1
        printf '%s\n' "$head"
        ;;
    'release list'|'release create'|'release delete') ;;
    'release edit') [ "${EDIT_FAIL:-no}" != yes ] ;;
    'release view') printf '%s\n' "${IS_DRAFT:-true}" ;;
    *) exit 99 ;;
esac
STUB
chmod +x "$TMP/bin/gh"

run() {
    expected=$1
    shift
    printf '%s\n' "$@" > "$GH_HEADS"
    : > "$GH_CALLS"
    rc=0
    sh "$ROOT/scripts/release-publish.sh" > "$TMP/output" 2>&1 || rc=$?
    if [ "$rc" != "$expected" ]; then
        cat "$TMP/output" >&2
        echo "Expected publisher exit $expected, got $rc" >&2
        exit 1
    fi
}
reject_call() {
    if grep -qx "$1" "$GH_CALLS"; then
        echo "Unexpected call: $1" >&2
        exit 1
    fi
}

export GITHUB_EVENT_NAME=push GITHUB_REF=refs/heads/main GITHUB_SHA="$SHA"
for event in workflow_dispatch pull_request workflow_call; do
    (GITHUB_EVENT_NAME="$event" run 1 "$SHA" "$SHA")
    [ ! -s "$GH_CALLS" ]
done
(GITHUB_REF=refs/heads/other run 1 "$SHA" "$SHA")
[ ! -s "$GH_CALLS" ]
(GITHUB_SHA="$OTHER_SHA" run 1 "$SHA" "$SHA")
[ ! -s "$GH_CALLS" ]
run 1 error
grep -q '^::error::could not verify' "$TMP/output"
    [ "$(wc -l < "$GH_CALLS")" -eq 1 ]
run 1 ''
[ "$(wc -l < "$GH_CALLS")" -eq 1 ]
run 0 "$OTHER_SHA"
[ "$(wc -l < "$GH_CALLS")" -eq 1 ]

run 0 "$SHA" "$OTHER_SHA"
grep -qx 'release delete' "$GH_CALLS"
reject_call 'release edit'
run 1 "$SHA" error
grep -qx 'release delete' "$GH_CALLS"
reject_call 'release edit'
(EDIT_FAIL=yes IS_DRAFT=false run 1 "$SHA" "$SHA" "$SHA")
reject_call 'release delete'

run 0 "$SHA" "$SHA"
grep -qx 'release create' "$GH_CALLS"
grep -qx 'release edit' "$GH_CALLS"
reject_call 'release delete'
echo 'Release publication: verified head, failure, supersession, draft cleanup and success PASS'
