#!/bin/sh
# Build the synthetic test driver (a real x64 PE .sys) with clang+lld.
# Usage: ./build.sh [output-dir]   (default: current directory)
set -eu
cd "$(dirname "$0")"
OUT="${1:-.}"
mkdir -p "$OUT"
CLANG="${CLANG:-clang}"
LLD="${LLD:-ld.lld}"
# clang invokes the linker as "lld-link" for Windows targets; if only
# ld.lld is installed, provide the name via a temp symlink.
if ! command -v lld-link >/dev/null 2>&1; then
    LINKDIR="$(mktemp -d)"
    ln -s "$(command -v "$LLD")" "$LINKDIR/lld-link"
    PATH="$LINKDIR:$PATH"
    export PATH
fi

# Import library for the ntoskrnl functions the synthetic driver uses.
"$LLD" -flavor link /lib /def:ntoskrnl.def /machine:x64 /out:"$OUT/ntoskrnl.lib"

"$CLANG" --target=x86_64-pc-windows-msvc -nostdlib -O2 -Wall \
    -fuse-ld=lld \
    -Wl,/entry:DriverEntry,/subsystem:native,/driver,/nodefaultlib \
    -o "$OUT/synthdongle.sys" synthdongle.c "$OUT/ntoskrnl.lib"
echo "built $OUT/synthdongle.sys"
