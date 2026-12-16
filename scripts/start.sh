#!/usr/bin/env bash
# Beginner one-command start: build, test, demo, readiness check.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== Building Longene-ng (first time takes a minute) =="
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo >/dev/null
cmake --build build -j

echo
echo "== Running self-tests =="
ctest --test-dir build --output-on-failure

echo
echo "== Pretend-dongle demo =="
./build/longenectl demo

echo
echo "== Is this computer ready? =="
./build/longenectl doctor

echo
echo "Next: ./build/longenectl start   (or read docs/BEGINNERS.md)"
