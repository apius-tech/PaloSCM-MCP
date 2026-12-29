#!/usr/bin/env bash
# Publishes build/plugin as a commit on the claude-plugin branch, which Claude Code installs from.
# Runs only for a new package.json version. Uses a separate git index, so the working tree is untouched.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
branch=claude-plugin
version="$(node -p 'JSON.parse(require("fs").readFileSync("build/plugin/.claude-plugin/plugin.json")).version')"

parent=()
if [[ -n "$(git ls-remote origin "refs/heads/$branch")" ]]; then
  git fetch --quiet --no-tags origin "refs/heads/$branch"
  published="$(git show FETCH_HEAD:.claude-plugin/plugin.json | node -p 'JSON.parse(require("fs").readFileSync(0)).version')"
  [[ "$published" != "$version" ]] || { echo "$version is already published"; exit 0; }
  parent=(-p "$(git rev-parse FETCH_HEAD)")
fi

git_dir="$(git rev-parse --absolute-git-dir)"
index="$(mktemp -d)/index"
tree="$(cd build/plugin && export GIT_DIR="$git_dir" GIT_WORK_TREE="$PWD" GIT_INDEX_FILE="$index" \
  && git add --all --force . && git write-tree)"
commit="$(git commit-tree "$tree" ${parent[@]+"${parent[@]}"} -m "palo-scm $version" -m "Built from $(git rev-parse HEAD)")"
if [[ "${1:-}" == "--dry-run" ]]; then echo "[dry-run] $version → $commit"; exit 0; fi
git push --quiet origin "$commit:refs/heads/$branch"
echo "Published palo-scm $version ($commit)"
