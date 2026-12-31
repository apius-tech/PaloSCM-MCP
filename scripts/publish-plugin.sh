#!/usr/bin/env bash
# Publishes build/plugin as a commit on the claude-plugin branch, which Claude Code installs from,
# and makes sure the published version has a GitHub release.
#
# Publishes when package.json has a newer version, or when the server itself changed (own code or
# dependencies): then as the next patch version, so merged Dependabot fixes reach users. main is
# protected, so that patch version exists only in the plugin and its release.
# Uses a separate git index, so the working tree outside build/ is untouched.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
branch=claude-plugin
plugin=build/plugin
dry_run=false
if [[ "${1:-}" == "--dry-run" ]]; then dry_run=true; fi

version_of() { # Accepts only x.y.z: the value is used in arithmetic and as a tag name.
  node -e '
    const { version } = JSON.parse(require("fs").readFileSync(0));
    if (!/^(0|[1-9]\d{0,5})(\.(0|[1-9]\d{0,5})){2}$/.test(version)) throw new Error("Invalid version in plugin.json");
    console.log(version);'
}

stamp() { # Writes a version into the built plugin.
  # shellcheck disable=SC2016
  VERSION="$1" node -e '
    const { readFileSync, writeFileSync } = require("fs");
    const { VERSION } = process.env;
    for (const [file, pattern] of [
      ["server/index.mjs", /^(var VERSION = ")[^"]+(";)$/gm],
      [".claude-plugin/plugin.json", /^(  "version": ")[^"]+(",)$/gm],
    ]) {
      const path = `build/plugin/${file}`;
      const text = readFileSync(path, "utf8");
      if (text.match(pattern)?.length !== 1) throw new Error(`No single version in ${path}`);
      writeFileSync(path, text.replace(pattern, `$1${VERSION}$2`));
    }'
}

git_dir="$(git rev-parse --absolute-git-dir)"
tree() { # File modes are ignored: they get lost on the way between CI jobs.
  local index
  index="$(mktemp -d)/index"
  (cd "$plugin" && export GIT_DIR="$git_dir" GIT_WORK_TREE="$PWD" GIT_INDEX_FILE="$index" && git -c core.fileMode=false add --all --force . && git write-tree)
}

version="$(version_of < "$plugin/.claude-plugin/plugin.json")"
parent=()
publish=true
if [[ -n "$(git ls-remote origin "refs/heads/$branch")" ]]; then
  git fetch --quiet --no-tags origin "refs/heads/$branch"
  head="$(git rev-parse FETCH_HEAD)"
  parent=(-p "$head")
  published="$(git show "$head:.claude-plugin/plugin.json" | version_of)"
  if [[ "$(printf '%s\n' "$version" "$published" | sort -V | tail -1)" == "$published" ]]; then
    stamp "$published"
    if [[ "$(git rev-parse "$(tree):server")" == "$(git rev-parse "$head:server")" ]]; then
      echo "$published is already published"
      publish=false
    else
      version="${published%.*}.$((${published##*.} + 1))"
      stamp "$version"
    fi
  fi
fi

release() { # Creates the GitHub release of a version, unless it exists: release <version> <source commit>
  local text notes files=() draft
  if $dry_run; then return; fi
  draft="$(gh release view "v$1" --json isDraft --jq .isDraft 2>/dev/null || true)"
  if [[ "$draft" == false ]]; then return; fi
  # A failed upload can leave a draft without the files behind.
  if [[ "$draft" == true ]]; then gh release delete "v$1" --yes; fi
  text="$(awk -v heading="## $1" '$0 == heading { on = 1; next } /^## / { on = 0 } on' CHANGELOG.md)"
  if [[ -n "$text" ]]; then notes=(--notes "$text"); else notes=(--generate-notes); fi
  # The desktop extension is packed from build/plugin, so only a release of that version gets one.
  if [[ "$(version_of < "$plugin/.claude-plugin/plugin.json")" == "$1" ]]; then
    node scripts/build-mcpb.mjs
    files=(build/apius-palo-scm.mcpb)
  fi
  gh release create "v$1" ${files[@]+"${files[@]}"} --target "$2" --title "v$1" "${notes[@]}"
}

# Make up for a release that failed last time. That must not hold back a new version.
if [[ -n "${published:-}" ]]; then
  release "$published" "$(git show -s --format=%b "$head" | sed -n 's/^Built from //p')" || echo "::warning::No release for $published"
fi
$publish || exit 0

commit="$(git commit-tree "$(tree)" ${parent[@]+"${parent[@]}"} -m "apius-palo-scm $version" -m "Built from $(git rev-parse HEAD)")"
if $dry_run; then echo "[dry-run] $version → $commit"; exit 0; fi
git push --quiet origin "$commit:refs/heads/$branch"
echo "Published apius-palo-scm $version ($commit)"
release "$version" "$(git rev-parse HEAD)"
