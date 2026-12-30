#!/usr/bin/env bash
# Comments once on issue #8 when SCM's API may have learned to move NAT rules (ADI-61451).
# Usage: GH_TOKEN=… GH_REPO=owner/repo scripts/watch-nat-move.sh [--dry-run]
set -euo pipefail
issue=8
upstream=PaloAltoNetworks/terraform-provider-scm/issues/150
spec=PaloAltoNetworks/pan.dev/contents/openapi-specs/scm/config/ngfw/network/network-services.yaml
marker='<!-- nat-move -->'

# Any error stops the script, so that a moved spec or issue is noticed as a failed run.
state="$(gh api "repos/$upstream" --jq .state)"
text="$(gh api "repos/$spec" -H 'Accept: application/vnd.github.raw')"
grep -q '/nat-rules/{id}' <<<"$text" || { echo "::error::NAT rules not found in the spec"; exit 1; }

news=()
if grep -q '/nat-rules/{id}:move' <<<"$text"; then news+=("The published spec now has \`:move\` for NAT rules."); fi
if [[ "$state" != open ]]; then news+=("https://github.com/$upstream is $state."); fi
if ((${#news[@]} == 0)); then echo "No change: not in the spec, upstream issue is open"; exit 0; fi

printf '%s\n' "${news[@]}"
if [[ "${1:-}" == --dry-run ]]; then exit 0; fi
reported="$(gh issue view "$issue" --json state,comments --jq '.state, .comments[].body')"
if grep -qE "^CLOSED$|$marker" <<<"$reported"; then echo "Already reported"; exit 0; fi
gh issue comment "$issue" --body "$marker
$(printf -- '- %s\n' "${news[@]}")"
