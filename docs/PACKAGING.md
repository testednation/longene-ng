# Installing Longene-ng (beginners)

Pick whichever sounds easiest. All three give you the same three
programs: `longenectl` (the friendly front door), `longened` (the
background broker) and `longene-host` (runs vendor drivers safely).

## Option 1: Debian/Ubuntu package (.deb)

    sudo apt install ./longene-ng-*.deb

Then run `longenectl start`. To have the broker start at login:

    systemctl --user enable --now longened

The package also installs the udev rule so your dongle is usable
without root; unplug and replug it once after installing.

## Option 2: Tarball (any Linux)

    tar xzf longene-ng-*.tar.gz
    cd longene-ng-*
    ./longenectl start

Check the download first if you like: `sha256sum -c SHA256SUMS`.

## Option 3: Build from source

    ./scripts/start.sh

That builds, runs the self-tests, shows the pretend-dongle demo and
checks whether this computer is ready. To install system-wide:

    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build -j
    sudo cmake --install build

## Making packages yourself

    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
    cmake --build build -j
    cmake --build build --target package   # .tar.gz, plus .deb with dpkg

`./scripts/package.sh` makes the release tarball (binaries, docs,
licences, packaging files and a `SHA256SUMS` checksum file).

Licensing is in `LICENSES.md`: LGPL-2.1-or-later, kernel module
GPL-2.0. Nothing here emulates a dongle; your real device must be
plugged in.
