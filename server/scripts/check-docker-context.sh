#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Checks the Dockerfile without Docker: copies exactly what its COPY lines name into an empty
# directory, checks that Dockerfile.dockerignore hides none of it, and compiles the server there.
# A core crate that the server needs and the Dockerfile does not copy fails here.
#
#   server/scripts/check-docker-context.sh        (needs cargo and python3)
set -eu
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TREE="$(mktemp -d)"
trap 'rm -rf "$TREE"' EXIT
CTX="$TREE/context"
mkdir -p "$CTX"

# Whether Dockerfile.dockerignore hides a path: the last pattern that matches it, or a directory
# above it, decides (Docker's rule).
ignored() {
    python3 - "$ROOT/server/Dockerfile.dockerignore" "$1" <<'PY'
import re, sys
def regex(pattern):
    out = ""
    for part in re.split(r"(\*\*/?|\*|\?)", pattern.strip("/")):
        out += {"**/": "(?:.*/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}.get(part, re.escape(part))
    return re.compile(out + r"(?:/.*)?\Z")
hidden = False
for line in open(sys.argv[1]):
    line = line.strip()
    if line and not line.startswith("#") and regex(line.lstrip("!")).match(sys.argv[2]):
        hidden = not line.startswith("!")
sys.exit(0 if hidden else 1)
PY
}

# "COPY <source>… <destination>" without the ones from another stage: the sources, one per line.
sed -n '/^COPY --from=/d; s/^COPY //p' "$ROOT/server/Dockerfile" |
    awk '{ for (i = 1; i < NF; i++) print $i }' | sort -u > "$TREE/sources"
[ -s "$TREE/sources" ] || { echo "no COPY lines found" >&2; exit 1; }
while read -r src; do
    [ -e "$ROOT/$src" ] || { echo "the Dockerfile copies $src, which does not exist" >&2; exit 1; }
    if ignored "$src"; then
        echo "Dockerfile.dockerignore hides $src, which the Dockerfile copies" >&2
        exit 1
    fi
    mkdir -p "$CTX/$(dirname "$src")"
    cp -R "$ROOT/$src" "$CTX/$src"
done < "$TREE/sources"

CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/server/target}" \
    cargo build --locked --manifest-path "$CTX/server/Cargo.toml"
echo "the Dockerfile copies everything the build needs"
