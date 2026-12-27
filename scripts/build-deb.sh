#!/usr/bin/env bash
# Build an installable ffsyncd .deb in dist/.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="${1:-$root/dist}"
work="$(mktemp -d "${TMPDIR:-/tmp}/ffsyncd-deb.XXXXXX")"
trap 'rm -rf "$work"' EXIT HUP INT TERM

mkdir -p "$work/src" "$output"
tar -C "$root" -cf - \
    CMakeLists.txt README.md CLIENT_CONFIG.md SERVER_CONFIG.md LICENSE \
    ffsyncd.conf.example src tests json/single_include debian scripts \
    | tar -C "$work/src" -xf -

cd "$work/src"
dpkg-buildpackage -us -uc -b

cp "$work"/ffsyncd_*.deb "$output"/
echo "built package:"
ls -1 "$output"/ffsyncd_*.deb
