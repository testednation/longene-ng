<p align="center">
  <img src="packaging/plugwine.png" alt="PlugWine Icon" width="112" height="112" />
</p>

<h1 align="center">PlugWine</h1>

<p align="center">
  <strong>Plug Windows USB dongles, software keys, and industrial hardware straight into Linux — in one click.</strong><br/>
  <em>Powered by Longene-ng · Native 64-bit (<code>x86_64</code>) &amp; 32-bit (<code>i386</code>) Linux · Zero kernel blobs</em>
</p>

<p align="center">
  <a href="https://github.com/testednation/longene-ng/releases/tag/v4.1.0">Download v4.1.0</a> ·
  <a href="docs/HOW_TO_USE.md">How to Use</a> ·
  <a href="docs/BEGINNERS.md">Beginner Guide</a> ·
  <a href="docs/WINE_GAPS.md">Wine Gaps Status</a>
</p>

---

<p align="center">
  <img src="screenshots/gui-home.png" alt="PlugWine 1-Click Beginner GUI" width="900" />
</p>

*The built-in zero-dependency 1-click GUI (`plugwine`) — install Wine inline if missing, fix USB permissions in one click, browse &amp; save Windows apps with desktop shortcuts, bridge live licence services, scan LAN licence servers, watch live dongle/Smart Card I/O, safely unpack vendor driver installers, and export sanitized support reports.*

## Quick Start (No Terminal Needed)

1. **Universal single-file runner** (any 64-bit Linux distro):
   Download [`PlugWine-v4.1.0-x86_64.run`](https://github.com/testednation/longene-ng/releases/download/v4.1.0/PlugWine-v4.1.0-x86_64.run), make it executable, and run or double-click it:
   ```bash
   chmod +x PlugWine-v4.1.0-x86_64.run && ./PlugWine-v4.1.0-x86_64.run
   ```
2. **Debian / Ubuntu `.deb`** (adds **PlugWine** to your Applications Menu):
   ```bash
   sudo apt install ./plugwine-v4.1.0-linux-x86_64.deb
   ```
3. **Terminal / Power Users**:
   ```bash
   plugwine                          # open the 1-click GUI
   plugwine install-wine --portable  # download portable Wine inline (no password needed)
   plugwine fix-usb                  # install USB dongle & serial udev permissions
   plugwine discover                 # scan localhost/LAN for Sentinel, CodeMeter, Guardant, WibuKey, MARX
   plugwine hw-probe                 # inspect USB, hidraw, serial COM, parport LPT & Compat DB recipes
   plugwine share --port 31990       # share a local dongle over LAN (client: plugwine connect <host>:31990)
   plugwine run --bridge-dlls App.exe
   ```

## What PlugWine Does

- **1-Click Beginner GUI (`plugwine`)**: visual `.exe` file picker, **My Saved Apps** library with 1-click Linux Applications Menu shortcuts, live USB hot-plug auto-refresh, 1-click **Fix USB Permissions**, inline **Wine installer** (distro package manager or passwordless portable Wine), 32-bit WoW64 & VC++ runtime health checks, **LAN Licence Server Scanner**, **Live I/O Activity Monitor**, **Smart Card (PC/SC CCID)** setup, Tier 4 Micro-VM / `.rdp` planner, and 1-click sanitized support reports.
- **64-bit & 32-bit Wine Hardware Shims**:
  - `longene_wine{,32}.dll` + `longene_launcher{,32}.exe`: `CreateFileA/W`, `DeviceIoControl`, `ReadFile`, `WriteFile`, `CancelIo`/`CancelIoEx`, `GetOverlappedResult` (`OVERLAPPED` event signaling), `WM_DEVICECHANGE` hot-plug broadcasts, and automatic `CreateProcessA/W` **child-process injection propagation** (multi-process apps & launcher stubs).
  - `winusb_longene{,32}.dll` & `hid_longene{,32}.dll`: WinUSB & HID control/pipe/report shims.
  - `setupapi_longene{,32}.dll` & `winscard_longene{,32}.dll`: `SetupDi*` device-interface discovery and `SCard*` Smart Card / CCID token forwarding (target-process-only hooking so Wine system daemons stay clean).
- **Real User-Space Hardware Backends & Persistent Driver Registry**:
  - Linux `hidraw` (`/dev/hidraw*`), `tty` serial (`/dev/ttyUSB*`/`/dev/ttyACM*` with RS-485 `TIOCSRS485`), `parport` (`/dev/parport*` legacy LPT), deterministic USB Descriptor & URB Replay backend, and a built-in **26-device Hardware Compatibility DB**.
  - Persistent per-driver Windows Registry (`DriverRegistry` + INF `AddReg` parser) wired into `ZwOpenKey`/`ZwCreateKey`/`ZwQueryValueKey`/`ZwSetValueKey`/`ZwClose` inside the seccomp `.sys` sandbox (64-bit `PE32+` & 32-bit `PE32`).
- **Zero-Execution Driver Unpacker**: safely unpacks ZIP, Authenticode SFX ZIP (`SZDD` `.sy_` auto-expansion), MSI/MSM, CAB, PE `.rsrc`, NSIS, Inno, and fallback `7z`/`cabextract`/`innoextract` archives without ever running untrusted vendor setup code.
- **Commercial Licence Service Bridge & Remote LAN Dongle Relay**: persistent TCP proxy + LAN auto-discovery (`plugwine discover`) + optional token-authenticated remote dongle sharing (`plugwine share` / `plugwine connect`), proven live with WIBU CodeMeter, Guardant Control Center, WibuKey WkSvLin, and MARX CBIOS Server.
- **Tier 3 VFIO & Tier 4 KVM Micro-VM**: PCI BAR/DMA/IRQ data path (`plugwine pci-probe`) and seamless RemoteApp `.rdp` generator (`plugwine vm rdp`).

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

## Non-Goals

No dongle emulation, no licence-response synthesis, no patching out licence checks, no kernel anti-cheat/DRM support, and no loading arbitrary `.sys` files into the Linux kernel. The physical or legitimately licensed device must be present and answer for itself, exactly as on Windows.

## Repository Layout

| Path | Contents |
|---|---|
| `broker/` | `longened` device broker (PnP, INF, policy, routing) |
| `host/` | `longene-host` sandboxed driver host + 64/32-bit `.sys` shims |
| `backends/` | usbfs / tty / hidraw / parport / sg / VFIO / TAP backends |
| `wine-client/` | 64-bit & 32-bit Wine shims (`longene_wine`, `winusb`, `hid`, `setupapi`, `winscard`) |
| `kernel/` | Optional `longene.ko` shim (C11, DKMS) |
| `vm/` | Tier 4 micro-VM & RemoteApp `.rdp` provisioning |
| `tools/` | `longenectl` CLI + `plugwine` 1-click wrapper |
| `include/`, `src/common/` | Shared C++23 library (GUI, Wine/USB installers, Registry, Net Relay, HW backends, App Library, PE/INF/IRP) |
| `packaging/` | Icons (`plugwine.png`, `plugwine.svg`), `.desktop` launcher, udev & systemd units |
| `tests/` | Unit tests, synthetic drivers, HIL and fuzz harnesses |

<!-- latest-release:start -->
## Latest Release: PlugWine 4.1.0 *(powered by Longene-ng)*

Released 2026-12-25. [Release notes](https://github.com/testednation/longene-ng/releases/tag/v4.1.0)

Downloads:
- [PlugWine-v4.1.0-x86_64.run](https://github.com/testednation/longene-ng/releases/download/v4.1.0/PlugWine-v4.1.0-x86_64.run) *(1-click universal Linux runner)*
- [plugwine-v4.1.0-linux-x86_64.deb](https://github.com/testednation/longene-ng/releases/download/v4.1.0/plugwine-v4.1.0-linux-x86_64.deb)
- [plugwine-v4.1.0-linux-x86_64.tar.gz](https://github.com/testednation/longene-ng/releases/download/v4.1.0/plugwine-v4.1.0-linux-x86_64.tar.gz)
- [plugwine-v4.1.0-linux-i386.tar.gz](https://github.com/testednation/longene-ng/releases/download/v4.1.0/plugwine-v4.1.0-linux-i386.tar.gz)
- [SHA256SUMS.txt](https://github.com/testednation/longene-ng/releases/download/v4.1.0/SHA256SUMS.txt)

<!-- latest-release:end -->

**Mirrors:** [GitHub](https://github.com/testednation/longene-ng) · [GitLab](https://gitlab.com/ibay770/longene-ng) · [GitFlic](https://gitflic.ru/project/ibay770/longene-ng)
