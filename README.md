# Longene-ng

A modern C/C++ Windows driver compatibility layer for Linux, focused on
legitimately owned licence dongles and industrial hardware.

**Status: 3.5.0 — Real vendor DriverEntry + Wine shim DLL + persistent service-shim.** See docs/WINE_GAPS.md and docs/STATUS.md. The IRP/PnP engine, kernel core
(object manager, events/mutexes/semaphores, DPC queue, timers, IRQL,
pool allocator with leak detection, MDLs), sandboxed `longene-host serve`,
real Windows x64 `ntoskrnl`/`HAL`/`USBD`/`KMDF` shims (proven on signed MARX,
KEYLOK, and Guardant `.sys` drivers), `longene_wine.dll` Wine client shim,
and persistent TCP `service-shim` work today, plus INF parsing, PE `.rsrc`/MSI/CAB/ZIP
extraction, and hash-pinned driver store (`longenectl install` / `drivers`). See
`docs/DESIGN.md` for the full design and `docs/ROADMAP.md` for milestones.

## New here? Start here

**Goal: plug in your dongle or industrial device, open your Windows
program, and have it just work -- beginners included.** No manual, no
error codes without plain-language explanations, no wrong way to start.

```bash
./scripts/start.sh        # build + test + demo + readiness check
./build/longenectl start  # friendly setup wizard
./build/longenectl demo   # pretend dongle, step by step, no hardware needed
```

Plain-language guide: [`docs/BEGINNERS.md`](docs/BEGINNERS.md).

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
## Latest release: Longene-ng 3.4.0: RemoteApp + Inno extraction

Released 2026-12-20. [Release notes](https://gitlab.com/ibay770/longene-ng/-/releases/v3.4.0)

Downloads:
- [longene-ng-3.4.0.tar.gz](https://gitlab.com/-/project/90411621/uploads/3fef0a03639093ee01abcf50bddbb98b/longene-ng-3.4.0.tar.gz)

<!-- latest-release:end -->
