# Longene-ng

A modern C/C++ Windows driver compatibility layer for Linux, focused on
legitimately owned licence dongles and industrial hardware.

**Status: 3.8.0 — Native 32-bit i386 Linux build + 8 commercial drivers + 6 software-dongle runtimes + HOW_TO_USE.** See docs/HOW_TO_USE.md, docs/WINE_GAPS.md, and docs/STATUS.md. The IRP/PnP engine, kernel core
(object manager, events/mutexes/semaphores, DPC queue, timers, IRQL,
pool allocator with leak detection, MDLs), sandboxed `longene-host serve`,
100+ Windows x64 `ntoskrnl`/`HAL`/`USBD`/`KMDF` shims (proven on 8 signed commercial
`.sys` drivers across MARX, KEYLOK, Guardant, WIBU WibuKey, and Thales Sentinel LDK),
64-bit & 32-bit Linux binaries (`x86_64` & `i386`), 64-bit & 32-bit Wine client shims
(`longene_wine{,32}.dll`, `winusb_longene{,32}.dll`, `hid_longene{,32}.dll`),
persistent TCP `service-shim` (proven with WIBU CodeMeter 9.10b, Guardant Control
Center 4.6.0, WibuKey WkSvLin 6.70, and MARX CBIOS Server), Tier 3 VFIO data path,
Tier 4 RemoteApp `.rdp` generator, and Authenticode SFX ZIP / `SZDD` / MSI / CAB / PE `.rsrc`
extraction work today.

## New here? Start here

**Goal: plug in your dongle or industrial device, open your Windows
program, and have it just work -- beginners included.** No manual, no
error codes without plain-language explanations, no wrong way to start.

```bash
./scripts/start.sh        # build + test + demo + readiness check
./build/longenectl start  # friendly setup wizard
./build/longenectl demo   # pretend dongle, step by step, no hardware needed
```

- **How to Use Guide**: [`docs/HOW_TO_USE.md`](docs/HOW_TO_USE.md)
- **Beginner Guide**: [`docs/BEGINNERS.md`](docs/BEGINNERS.md)

## Architecture in one paragraph

Wine runs the application. A device broker (`longened`) owns the virtual
PnP tree, INF/driver store, policy and tier routing. Each vendor `.sys`
driver is hosted in its own sandboxed user-mode process (`longene-host`)
with `ntoskrnl`/KMDF/`usbport` shims, backed by Linux usbfs, tty, hidraw
or VFIO. An optional tiny kernel shim covers IRQ/DMA/timing only; it never
executes vendor code. Drivers that truly need a real Windows kernel
(storage filters, anti-tamper) are routed to a KVM micro-VM with device
passthrough and a seamless window.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Optional sanitizers:

```bash
cmake -S . -B build-asan -DLONGENE_SANITIZERS=ON
cmake --build build-asan -j && ctest --test-dir build-asan
```

## Try the skeleton

```bash
./build/longenectl probe     # list USB devices + provisional tier
./build/longenectl doctor    # host capability checks
./build/longenectl extract-installer drivers.zip  # unpack payload, never runs vendor code
./build/longenectl install /path/to/vendor-driver-dir   # scan INF/.sys/.cat
./build/longene-host inspect /path/to/vendor.sys        # PE header report
./build/longened --help
```

## Non-goals

No dongle emulation, no licence-response synthesis, no patching out
licence checks, no kernel anti-cheat/DRM support, and no loading
arbitrary `.sys` files into the Linux kernel. The physical device must
be present and answer for itself, exactly as on Windows.

## Layout

| Path | Contents |
|---|---|
| `broker/` | `longened` device broker (PnP, INF, policy, routing) |
| `host/` | `longene-host` sandboxed driver host + shims |
| `backends/` | usbfs / tty / hidraw / parport / sg / VFIO / TAP backends |
| `wine-client/` | Wine-side device client DLL glue |
| `kernel/` | Optional `longene.ko` shim (C11, DKMS) |
| `vm/` | Tier 4 micro-VM provisioning |
| `tools/` | `longenectl` CLI |
| `include/`, `src/common/` | Shared C++23 library: tiers, PE parser, USB probe |
| `headers/` | Clean-room Windows driver ABI headers |
| `tests/` | Unit tests, synthetic drivers, HIL and fuzz harnesses |

<!-- latest-release:start -->
## Latest release: Longene-ng 3.8.0: Native 32-bit i386 Linux build + 8 commercial drivers + software dongles + HOW_TO_USE

Released 2026-12-24. [Release notes](https://github.com/testednation/longene-ng/releases/tag/v3.8.0)

Downloads:
- [longene-ng-v3.8.0-linux-x86_64.tar.gz](https://github.com/testednation/longene-ng/releases/download/v3.8.0/longene-ng-v3.8.0-linux-x86_64.tar.gz)
- [longene-ng-v3.8.0-linux-x86_64.deb](https://github.com/testednation/longene-ng/releases/download/v3.8.0/longene-ng-v3.8.0-linux-x86_64.deb)
- [longene-ng-v3.8.0-linux-i386.tar.gz](https://github.com/testednation/longene-ng/releases/download/v3.8.0/longene-ng-v3.8.0-linux-i386.tar.gz)
- [SHA256SUMS.txt](https://github.com/testednation/longene-ng/releases/download/v3.8.0/SHA256SUMS.txt)

<!-- latest-release:end -->
