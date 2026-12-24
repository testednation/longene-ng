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
# Optional native 32-bit Linux (i386) release tarball when multilib is present.
if [ -f /usr/lib32/libz.so ] && printf 'int main(){return 0;}\n' | g++ -m32 -x c++ - -o /tmp/.longene_m32_chk 2>/dev/null; then
  rm -f /tmp/.longene_m32_chk
  cmake -S . -B build-release-i386 -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_FLAGS="-m32" -DCMAKE_CXX_FLAGS="-m32" -DCMAKE_EXE_LINKER_FLAGS="-m32" \
    -DZLIB_LIBRARY=/usr/lib32/libz.so -DZLIB_INCLUDE_DIR=/usr/include >/dev/null
  cmake --build build-release-i386 -j
  rm -rf "$OUT/longene-ng-$VERSION-i386"
  mkdir -p "$OUT/longene-ng-$VERSION-i386"
  cp build-release-i386/longenectl build-release-i386/longene-host build-release-i386/longened \
     "$OUT/longene-ng-$VERSION-i386/"
  for extra in longene_wine.dll longene_launcher.exe winusb_longene.dll hid_longene.dll longene_wine32.dll longene_launcher32.exe winusb_longene32.dll hid_longene32.dll; do
    if [ -f "build-release-i386/$extra" ]; then
      cp "build-release-i386/$extra" "$OUT/longene-ng-$VERSION-i386/"
    fi
  done
  cp README.md LICENSES.md COPYING.LGPL-2.1 COPYING.GPL-2.0 "$OUT/longene-ng-$VERSION-i386/"
  cp -r packaging docs scripts "$OUT/longene-ng-$VERSION-i386/"
  (cd "$OUT/longene-ng-$VERSION-i386" && sha256sum longenectl longene-host longened *.dll *.exe 2>/dev/null > SHA256SUMS || sha256sum longenectl longene-host longened > SHA256SUMS)
  tar -czf "$OUT/longene-ng-v${VERSION}-linux-i386.tar.gz" -C "$OUT" "longene-ng-$VERSION-i386"
fi
(cd "$OUT" && sha256sum longene-ng-v${VERSION}-linux-* > SHA256SUMS.txt)
echo "built:"
ls -lh "$OUT/longene-ng-v${VERSION}-linux-"* "$OUT/SHA256SUMS.txt"
