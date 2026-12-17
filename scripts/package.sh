#!/bin/sh
# Build a release tarball: binaries + docs + beginner scripts.
# Usage: ./scripts/package.sh [output-dir]
set -eu
cd "$(dirname "$0")/.."
OUT="${1:-dist}"
VERSION="$(grep -o '"[0-9]*\.[0-9]*\.[0-9]*"' include/longene/version.hpp | head -1 | tr -d '"')"
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build-release -j
mkdir -p "$OUT/longene-ng-$VERSION"
cp build-release/longenectl build-release/longene-host build-release/longened \
   "$OUT/longene-ng-$VERSION/"
cp README.md LICENSES.md COPYING.LGPL-2.1 COPYING.GPL-2.0 "$OUT/longene-ng-$VERSION/"
cp -r packaging "$OUT/longene-ng-$VERSION/"
cp -r docs scripts "$OUT/longene-ng-$VERSION/"
(cd "$OUT/longene-ng-$VERSION" && sha256sum longenectl longene-host longened > SHA256SUMS)
tar -czf "$OUT/longene-ng-$VERSION.tar.gz" -C "$OUT" "longene-ng-$VERSION"
echo "built $OUT/longene-ng-$VERSION.tar.gz"
