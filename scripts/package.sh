#!/bin/sh
# Build versioned release artifacts (tar.gz, .deb, Wine shim binaries, SHA256SUMS.txt).
# Usage: ./scripts/package.sh [output-dir]
set -eu
cd "$(dirname "$0")/.."
OUT="${1:-dist}"
VERSION="$(grep -o '"[0-9]*\.[0-9]*\.[0-9]*"' include/longene/version.hpp | head -1 | tr -d '"')"
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build-release -j
rm -rf "$OUT/longene-ng-$VERSION"
mkdir -p "$OUT/longene-ng-$VERSION"
cp build-release/longenectl build-release/longene-host build-release/longened \
   "$OUT/longene-ng-$VERSION/"
for extra in longene_wine.dll longene_launcher.exe winusb_longene.dll hid_longene.dll longene_wine32.dll longene_launcher32.exe winusb_longene32.dll hid_longene32.dll; do
  if [ -f "build-release/$extra" ]; then
    cp "build-release/$extra" "$OUT/longene-ng-$VERSION/"
  fi
done
cp README.md LICENSES.md COPYING.LGPL-2.1 COPYING.GPL-2.0 "$OUT/longene-ng-$VERSION/"
cp -r packaging "$OUT/longene-ng-$VERSION/"
cp -r docs scripts "$OUT/longene-ng-$VERSION/"
(cd "$OUT/longene-ng-$VERSION" && sha256sum longenectl longene-host longened *.dll *.exe 2>/dev/null > SHA256SUMS || sha256sum longenectl longene-host longened > SHA256SUMS)
tar -czf "$OUT/longene-ng-v${VERSION}-linux-x86_64.tar.gz" -C "$OUT" "longene-ng-$VERSION"
if command -v dpkg-deb >/dev/null 2>&1; then
  (cd build-release && cpack -G DEB >/dev/null)
  DEB_FILE="$(ls build-release/longene-ng-${VERSION}-*.deb 2>/dev/null | head -1 || true)"
  if [ -n "$DEB_FILE" ]; then
    cp "$DEB_FILE" "$OUT/longene-ng-v${VERSION}-linux-x86_64.deb"
  fi
fi
(cd "$OUT" && sha256sum longene-ng-v${VERSION}-linux-x86_64.* > SHA256SUMS.txt)
echo "built:"
ls -lh "$OUT/longene-ng-v${VERSION}-linux-x86_64."* "$OUT/SHA256SUMS.txt"
