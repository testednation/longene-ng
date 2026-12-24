# Longene-ng status

What works today (tested, see the test suite):

- Beginner path: `longenectl start` → `install` → `plan` → `run`
- Device probe + tier classification, plain-language plans
- INF parsing (UTF-16/UTF-8/ANSI) + SHA-256 hash-pinned driver store
- PE loader for real `.sys` files: relocations, import shims/stubs,
  W^X, TLS callbacks, DriverEntry via the Microsoft x64 ABI
- Sandboxed driver host: seccomp + rlimits + timeout; vendor code
  never runs in the kernel or unsandboxed
- IRP/PnP engine, object manager, sync/DPC/timers, pool + MDL
- URB shim + usbfs backend (control/bulk/interrupt/isochronous);
  WinUSB/HID/serial Wine-gap APIs
- KMDF object model + Wdf* shims + WDFLDR function-table
  binding (known indices real, rest clean NotSupported stubs)
- Wine-client IPC protocol + C device client, end-to-end tested
- Software dongle: synthetic device served over the broker socket,
  try the whole path with no hardware (`longenectl software-dongle`,
  docs/SOFTWARE_DONGLE.md)
- Tier 3/4 readiness checks + micro-VM command planning
- Tier 4 provisioning: plan + qcow2 creation + autounattend,
- Tier 4 auto-routing: NeedsMicroVm plans route to the VM
  automatically when policy/readiness/disk allow, else plain
  blockers with exact next steps
  dry-run by default (`longenectl vm plan|create`, docs/VM.md)
- Compatibility database (seed entries only)
- Parser fuzzing: INF/PE/IPC survive hostile input
- Installer checker: classify vendor dongle installers without
  running them (`longenectl check-installer`,
  docs/DONGLE_MANUFACTURERS.md)
- Installer payload extraction: unpack ZIP + CAB (Burn) + MSI
  OLE embedded cabinets with real file names/folders restored
  from the MSI File/Component/Directory tables (real Guardant
  grdkey.inf/.sys/.cat under Guardant/Drivers proven)
  driver payloads without running vendor code
  (stored + deflate, via zlib when present) and ZIP payloads embedded
  in a PE file, without executing vendor code
  (`longenectl extract-installer <file> [--out <dir>] [--force]`).
  Traversal/absolute paths, symlinks, duplicates and oversized
  archives are refused; existing files are never overwritten without
  --force. NSIS payloads unpack (deflate/stored, sniffed names);
  Inno zlib payloads unpack (sniffed names);
  InstallShield / LZX / LZMA payloads are detected
  and answered with plain-language guidance, not extracted.
  Reports the INF package folders found and the exact
  `longenectl install <folder>` next step
- Service shim: SCM-like registry + localhost TCP forwarding for
  Sentinel/CodeMeter-style licence services, synthetic service
  proven end to end (`longenectl service-shim`, docs/SERVICE_SHIM.md)
- Broker daemon: `longened` watches USB plug/unplug, plans and
  claims devices, heartbeats/releases claims, and serves the
  Wine-client IPC socket (`--software-dongle` answers with the
  synthetic dongle; docs/DAEMON.md)
- Host supervision: daemon starts one sandboxed driver host per
  claimed device (`longene-host serve`), restarts crashes with
  backoff, stops it on unplug, plain-language give-up
- Host IPC: daemon forwards Wine-client Open/Ioctl to the
  supervised host over a per-device Unix socket
- Stable COM naming (identity -> COMn remembered across
  replugs) + RS-485 config (`longenectl com-ports`)
- Packaging + licensing: CPack .tar.gz/.deb, systemd user unit,
  udev rule, beginner install doc (docs/PACKAGING.md);
  LGPL-2.1-or-later finalised, kernel module GPL-2.0
- Driver dispatch routing with genuine `DRIVER_OBJECT`/`DRIVER_EXTENSION`/
  `IRP`/`IO_STACK_LOCATION` layouts + `IofCallDriver` → `IUsbBackend` URB bridge;
  synthetic `.sys` full I/O and 5 real signed commercial USB `.sys` drivers
  (MARX `cbusb64_10.sys`, KEYLOK `usbkey64.Sys`, Guardant `grdusb.sys` & `grdkey.sys`,
  WIBU `WibuKey2_64_w100.sys`) proven in the seccomp sandbox (`DriverEntry` returns `0x0`),
  plus safe sandbox containment of legacy parallel-port `WibuKey64_w100.sys` (47/47 imports)
- Authenticode-signed SFX ZIP + Microsoft `SZDD` `.sy_` auto-expansion in
  `longenectl extract-installer` (proven on signed `WibuKey64.exe` → 93 extracted files)
- Wine-side PE shim DLLs & launchers: full 64-bit (`longene_wine.dll`, `longene_launcher.exe`,
  `winusb_longene.dll`, `hid_longene.dll`) and 32-bit (`longene_wine32.dll`,
  `longene_launcher32.exe`, `winusb_longene32.dll`, `hid_longene32.dll`) suites,
  auto-selected by PE bitness in `longenectl run`
- Persistent multi-request TCP proxy + Wine service supervisor in `longenectl service-shim`
  (proven live with WIBU CodeMeter Runtime 9.10b + `CmDust.exe` and Guardant Control
  Center 4.6.0 `grdcontrold` + `license_wizard` + Wine client)
- Tier 3 VFIO user-space data path (`LinuxVfioBackend` / `FakeVfioBackend`: PCI BAR/config
  MMIO, Type1 IOMMU DMA map/unmap, eventfd IRQ delivery, device reset), `longene.ko` UAPI v2
  (`hrtimer` wait), `longenectl pci-probe`, and Tier 4 RemoteApp `.rdp` generator (`longenectl vm rdp`)

What still needs real hardware or deeper work:

- Live end-to-end IOCTL/URB verification against a physical vendor USB dongle attached
  over `/dev/bus/usb` (sandboxed `DriverEntry`, software-dongle runtimes, and synthetic I/O are proven)
- Full KMDF queue/request concurrency against physical hardware
- Live PCI/VFIO hardware validation on a VT-d/AMD-Vi host with a physical industrial card
- RS-485 modem-line timing / isochronous streaming on real hardware

By design, never: dongle emulation, licence-response synthesis,
patching out licence checks, whole-machine kernel filters
(anti-cheat/security/DRM). The physical device must be present.
