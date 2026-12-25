#!/bin/sh
# Build versioned PlugWine (Longene-ng) release artifacts:
#   - plugwine-v<ver>-linux-x86_64.tar.gz
#   - plugwine-v<ver>-linux-x86_64.deb
#   - plugwine-v<ver>-linux-i386.tar.gz (when 32-bit multilib is available)
#   - PlugWine-v<ver>-x86_64.run (universal single-file double-click Linux runner)
#   - SHA256SUMS.txt
# Usage: ./scripts/package.sh [output-dir]
set -eu
cd "$(dirname "$0")/.."
OUT="${1:-dist}"
VERSION="$(grep -o '"[0-9]*\.[0-9]*\.[0-9]*"' include/longene/version.hpp | head -1 | tr -d '"')"
SHIMS="longene_wine.dll longene_launcher.exe winusb_longene.dll hid_longene.dll setupapi_longene.dll winscard_longene.dll longene_wine32.dll longene_launcher32.exe winusb_longene32.dll hid_longene32.dll setupapi_longene32.dll winscard_longene32.dll"

cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build build-release -j
rm -rf "$OUT/plugwine-$VERSION"
mkdir -p "$OUT/plugwine-$VERSION"
cp build-release/longenectl build-release/longene-host build-release/longened \
   packaging/plugwine "$OUT/plugwine-$VERSION/"
chmod +x "$OUT/plugwine-$VERSION/plugwine"
for extra in $SHIMS; do
  if [ -f "build-release/$extra" ]; then
    cp "build-release/$extra" "$OUT/plugwine-$VERSION/"
  fi
done
cp README.md LICENSES.md COPYING.LGPL-2.1 COPYING.GPL-2.0 "$OUT/plugwine-$VERSION/"
cp -r packaging docs scripts "$OUT/plugwine-$VERSION/"
(cd "$OUT/plugwine-$VERSION" && sha256sum plugwine longenectl longene-host longened *.dll *.exe 2>/dev/null > SHA256SUMS || sha256sum plugwine longenectl longene-host longened > SHA256SUMS)
tar -czf "$OUT/plugwine-v${VERSION}-linux-x86_64.tar.gz" -C "$OUT" "plugwine-$VERSION"

# Universal single-file self-extracting runner (works on any x86_64 Linux distro).
RUN_FILE="$OUT/PlugWine-v${VERSION}-x86_64.run"
cat > "$RUN_FILE" <<EOF
#!/bin/sh
# PlugWine v${VERSION} (powered by Longene-ng) -- Universal Linux 1-Click Runner
set -eu
CACHE="\${XDG_CACHE_HOME:-\$HOME/.cache}/plugwine-v${VERSION}"
if [ ! -x "\$CACHE/plugwine-${VERSION}/plugwine" ]; then
  mkdir -p "\$CACHE"
  SKIP=\$(awk '/^__PLUGWINE_ARCHIVE_BELOW__\$/ {print NR + 1; exit 0;}' "\$0")
  tail -n +"\$SKIP" "\$0" | tar -xz -C "\$CACHE"
fi
exec "\$CACHE/plugwine-${VERSION}/plugwine" "\$@"
__PLUGWINE_ARCHIVE_BELOW__
EOF
cat "$OUT/plugwine-v${VERSION}-linux-x86_64.tar.gz" >> "$RUN_FILE"
chmod +x "$RUN_FILE"

if command -v dpkg-deb >/dev/null 2>&1; then
  (cd build-release && cpack -G DEB >/dev/null)
  DEB_FILE="$(ls build-release/plugwine-${VERSION}-*.deb build-release/longene-ng-${VERSION}-*.deb 2>/dev/null | head -1 || true)"
  if [ -n "$DEB_FILE" ]; then
    cp "$DEB_FILE" "$OUT/plugwine-v${VERSION}-linux-x86_64.deb"
  fi
fi

# Optional native 32-bit Linux (i386) release tarball when multilib is present.
if [ -f /usr/lib32/libz.so ] && printf 'int main(){return 0;}\n' | g++ -m32 -x c++ - -o /tmp/.longene_m32_chk 2>/dev/null; then
  rm -f /tmp/.longene_m32_chk
  cmake -S . -B build-release-i386 -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_C_FLAGS="-m32" -DCMAKE_CXX_FLAGS="-m32" -DCMAKE_EXE_LINKER_FLAGS="-m32" \
    -DZLIB_LIBRARY=/usr/lib32/libz.so -DZLIB_INCLUDE_DIR=/usr/include >/dev/null
  cmake --build build-release-i386 -j
  rm -rf "$OUT/plugwine-$VERSION-i386"
  mkdir -p "$OUT/plugwine-$VERSION-i386"
  cp build-release-i386/longenectl build-release-i386/longene-host build-release-i386/longened \
     packaging/plugwine "$OUT/plugwine-$VERSION-i386/"
  chmod +x "$OUT/plugwine-$VERSION-i386/plugwine"
  for extra in $SHIMS; do
    if [ -f "build-release-i386/$extra" ]; then
      cp "build-release-i386/$extra" "$OUT/plugwine-$VERSION-i386/"
    fi
  done
  cp README.md LICENSES.md COPYING.LGPL-2.1 COPYING.GPL-2.0 "$OUT/plugwine-$VERSION-i386/"
  cp -r packaging docs scripts "$OUT/plugwine-$VERSION-i386/"
  (cd "$OUT/plugwine-$VERSION-i386" && sha256sum plugwine longenectl longene-host longened *.dll *.exe 2>/dev/null > SHA256SUMS || sha256sum plugwine longenectl longene-host longened > SHA256SUMS)
  tar -czf "$OUT/plugwine-v${VERSION}-linux-i386.tar.gz" -C "$OUT" "plugwine-$VERSION-i386"
fi

(cd "$OUT" && sha256sum plugwine-v${VERSION}-linux-* PlugWine-v${VERSION}-x86_64.run > SHA256SUMS.txt)
echo "built:"
ls -lh "$OUT/plugwine-v${VERSION}-linux-"* "$OUT/PlugWine-v${VERSION}-x86_64.run" "$OUT/SHA256SUMS.txt"
