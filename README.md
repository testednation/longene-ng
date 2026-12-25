# PlugWine *(powered by Longene-ng)*

**Plug Windows USB dongles, software keys, and industrial hardware straight into Linux — with one click.**

**Status: 4.0.0 — PlugWine.** See [`docs/HOW_TO_USE.md`](docs/HOW_TO_USE.md), [`docs/WINE_GAPS.md`](docs/WINE_GAPS.md), and [`docs/STATUS.md`](docs/STATUS.md).

![PlugWine 1-Click Beginner GUI](screenshots/gui-home.png)
*Built-in 1-click beginner GUI (`plugwine` / `longenectl gui`) — install Wine inline if missing, fix USB permissions in one click, browse & save Windows apps with desktop shortcuts, bridge live licence services, drag-and-drop vendor installers safely, and export sanitized support reports.*

## What PlugWine Closes for Wine & Linux Users

- **1-Click Beginner GUI & Desktop App** (`plugwine` / `longenectl gui`): built-in visual `.exe` file picker, **My Saved Apps** library with 1-click Linux Applications Menu shortcuts, live USB hot-plug auto-refresh, 1-click **Fix USB Permissions** (`udev` + `uaccess`), inline **Wine installer** (distro package manager OR passwordless portable Wine), Smart Card (**PC/SC CCID**) detection & setup, Tier 4 Micro-VM / `.rdp` planner, and 1-click sanitized support report (`plugwine trace`).
- **Full 64-bit & 32-bit Wine Device Shims**:
  - `longene_wine{,32}.dll` + `longene_launcher{,32}.exe`: `CreateFileA/W` + `DeviceIoControl` over localhost IPC.
  - `winusb_longene{,32}.dll` & `hid_longene{,32}.dll`: WinUSB & HID control/pipe/report shims.
  - `setupapi_longene{,32}.dll`: `SetupDiGetClassDevs` / `SetupDiEnumDeviceInterfaces` / `SetupDiGetDeviceInterfaceDetail` / `SetupDiGetDeviceRegistryProperty` device-interface discovery backed by `longened` — automatically wired with `--bridge-dlls`.
- **Sandboxed Windows `.sys` Driver Hosting (64-bit `PE32+` & 32-bit `PE32`)**: 100+ `ntoskrnl`/`HAL`/`USBD`/`KMDF` shims inside a seccomp sandbox (proven on 8 signed commercial `.sys` drivers across MARX, KEYLOK, Guardant, WIBU WibuKey, and Thales Sentinel LDK; native `i386` 32-bit `.sys` execution included).
- **Safe Zero-Execution Driver Unpacker**: unpacks ZIP, Authenticode SFX ZIP (`SZDD` `.sy_` auto-expansion), MSI/MSM, CAB, PE `.rsrc`, NSIS, Inno, and safe fallback `7z`/`cabextract`/`innoextract` without ever running untrusted vendor setup code.
- **Commercial Software-Dongle & Licence Service Bridge**: persistent TCP proxy + Wine service supervisor proven live with WIBU CodeMeter 9.10b, Guardant Control Center 4.6.0, WibuKey WkSvLin 6.70, and MARX CBIOS Server.
- **Tier 3 VFIO & Tier 4 KVM Micro-VM**: PCI BAR/DMA/IRQ data path (`plugwine pci-probe`) and seamless RemoteApp `.rdp` generator (`plugwine vm rdp`).

## Quick Start (No Terminal Needed)

1. **Universal single-file runner** (any 64-bit Linux distro): download `PlugWine-v4.0.0-x86_64.run`, mark executable, and double-click (or run `./PlugWine-v4.0.0-x86_64.run`).
2. **Debian / Ubuntu `.deb`**: `sudo apt install ./plugwine-v4.0.0-linux-x86_64.deb`, then click **PlugWine** in your Applications Menu.

Or from the terminal:

```bash
plugwine                         # open the 1-click GUI
plugwine install-wine --portable # download portable Wine (no password needed)
plugwine fix-usb                 # install USB dongle & serial udev permissions
plugwine trace                   # generate a sanitized diagnostic report
plugwine run --bridge-dlls App.exe
```

- **How to Use Guide**: [`docs/HOW_TO_USE.md`](docs/HOW_TO_USE.md)
- **Beginner Guide**: [`docs/BEGINNERS.md`](docs/BEGINNERS.md)

## Build From Source

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Optional sanitizers (`ASan+UBSan`):

```bash
cmake -S . -B build-asan -DLONGENE_SANITIZERS=ON
cmake --build build-asan -j && ctest --test-dir build-asan
```

## Non-goals

No dongle emulation, no licence-response synthesis, no patching out
licence checks, no kernel anti-cheat/DRM support, and no loading
arbitrary `.sys` files into the Linux kernel. The physical or legitimately
licensed device must be present and answer for itself, exactly as on Windows.

## Layout

| Path | Contents |
|---|---|
| `broker/` | `longened` device broker (PnP, INF, policy, routing) |
| `host/` | `longene-host` sandboxed driver host + 64/32-bit `.sys` shims |
| `backends/` | usbfs / tty / hidraw / parport / sg / VFIO / TAP backends |
| `wine-client/` | 64-bit & 32-bit Wine shims (`longene_wine`, `winusb`, `hid`, `setupapi`) |
| `kernel/` | Optional `longene.ko` shim (C11, DKMS) |
| `vm/` | Tier 4 micro-VM & RemoteApp `.rdp` provisioning |
| `tools/` | `longenectl` CLI + `plugwine` 1-click wrapper |
| `include/`, `src/common/` | Shared C++23 library (GUI, Wine/USB installers, App Library, Trace, PE/INF/IRP) |
| `headers/` | Clean-room Windows driver ABI headers |
| `tests/` | Unit tests, synthetic drivers, HIL and fuzz harnesses |

<!-- latest-release:start -->
## Latest release: PlugWine 4.0.0 (powered by Longene-ng)

Released 2026-12-24. [Release notes](https://github.com/testednation/longene-ng/releases/tag/v4.0.0)

Downloads:
- [PlugWine-v4.0.0-x86_64.run](https://github.com/testednation/longene-ng/releases/download/v4.0.0/PlugWine-v4.0.0-x86_64.run) *(1-click universal Linux runner)*
- [plugwine-v4.0.0-linux-x86_64.deb](https://github.com/testednation/longene-ng/releases/download/v4.0.0/plugwine-v4.0.0-linux-x86_64.deb)
- [plugwine-v4.0.0-linux-x86_64.tar.gz](https://github.com/testednation/longene-ng/releases/download/v4.0.0/plugwine-v4.0.0-linux-x86_64.tar.gz)
- [plugwine-v4.0.0-linux-i386.tar.gz](https://github.com/testednation/longene-ng/releases/download/v4.0.0/plugwine-v4.0.0-linux-i386.tar.gz)
- [SHA256SUMS.txt](https://github.com/testednation/longene-ng/releases/download/v4.0.0/SHA256SUMS.txt)

<!-- latest-release:end -->
