#!/bin/sh
# SPDX-FileCopyrightText: 2026 Necronicle
# SPDX-License-Identifier: MIT
# D2K (Dynamic2Keenetic) | https://github.com/necronicle/d2k
# MIT through f0c91ff3. New D2K material only: LicenseRef-D2K-PL-1.0.
# See LICENSE and THIRD_PARTY_NOTICES.md.

set -eu

# Fail before touching drafts if invoked outside the checked push.
if [ "${GITHUB_EVENT_NAME:-}" != push ] || [ "${GITHUB_REF:-}" != refs/heads/main ] ||
   [ -z "${SHA:-}" ] || [ "${GITHUB_SHA:-}" != "$SHA" ]; then
    echo "::error::release requires the checked main push SHA" >&2
    exit 1
fi

require_current_main() {
    if ! head=$(gh api "repos/$GH_REPO/commits/main" --jq .sha) ||
       [ "${#head}" -ne 40 ] || ! printf '%s\n' "$head" | grep -Eq '^[0-9a-f]{40}$'; then
        echo "::error::could not verify the current SHA of main"
        exit 1
    fi
    [ "$head" != "$SHA" ] || return 0
    echo "::notice::main moved to $head; its CI will release the new head"
    exit 0
}

cleanup_draft() {
    if [ "$(gh release view "$RELEASE_ID" --json isDraft --jq .isDraft 2>/dev/null)" = true ]; then
        gh release delete "$RELEASE_ID" --yes ||
            echo "::warning::could not remove draft $RELEASE_ID"
    fi
}

require_current_main
# A cancelled run may leave a draft. Only this project's unpublished drafts
# are eligible for cleanup.
drafts=$(gh release list --limit 100 --json tagName,isDraft \
    --jq '.[] | select(.isDraft and (.tagName | startswith("d2k-"))) | .tagName')
while IFS= read -r tag; do
    [ -z "$tag" ] || gh release delete "$tag" --yes
done <<EOF_DRAFTS
$drafts
EOF_DRAFTS

out="$RUNNER_TEMP/release"
printf '%s\n' "$NOTES" > "$RUNNER_TEMP/notes.txt"
trap cleanup_draft EXIT
gh release create "$RELEASE_ID" --draft --target "$SHA" \
    --title "D2K $VERSION" --notes-file "$RUNNER_TEMP/notes.txt" \
    "$out"/d2k-*.tar.gz "$out/latest.json" "$out/latest.json.sig"

# Uploading assets can take time. Recheck the branch before opening the draft.
require_current_main
if ! gh release edit "$RELEASE_ID" --draft=false --latest; then
    require_current_main
    exit 1
fi
trap - EXIT
echo "::notice::released $RELEASE_ID"
