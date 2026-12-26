#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Every commit between two revisions must carry a Signed-off-by line with the author's e-mail.
#
#   .github/scripts/check-sign-off.sh <base> <head>
set -euo pipefail

base="${1:?base}"
head="${2:?head}"
commits="$(git rev-list --no-merges "$base..$head")"
missing=0
while read -r commit; do
  [[ -n "$commit" ]] || continue
  email="$(git show -s --format=%ae "$commit")"
  if ! git show -s --format='%(trailers:key=Signed-off-by,valueonly)' "$commit" |
    grep --ignore-case --fixed-strings --quiet -- "<$email>"; then
    echo "::error::$(git show -s --format='%h %s' "$commit"): no Signed-off-by line for $email"
    missing=1
  fi
done <<<"$commits"

if ((missing)); then
  echo "Sign your commits off with 'git commit -s' ('git rebase --signoff' for existing ones)."
  exit 1
fi
