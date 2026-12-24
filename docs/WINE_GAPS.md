# Closing Wine's device gaps — status

Wine runs Windows *programs* well, but hardware access is where it
stops: vendor `.sys` drivers cannot load, WinUSB/HID/serial support
is partial, and there is no PnP/driver-store story. Longene-ng fills
exactly that layer. Honest status per gap:

| Gap | Longene-ng answer | Status |
|---|---|---|
| Vendor `.sys` won't load | PE loader + 100+ `ntoskrnl`/`HAL`/`USBD`/`KMDF` shims + sandboxed host (Tier 2) | Working: synthetic `.sys` full I/O + 5 real signed commercial USB `.sys` drivers (`cbusb64_10.sys`, `usbkey64.Sys`, `grdusb.sys`, `grdkey.sys`, `WibuKey2_64_w100.sys`) pass sandboxed `DriverEntry` |
| INF / driver install | INF parser + hash-pinned driver store + Authenticode SFX ZIP / `SZDD` `.sy_` / PE `.rsrc` / MSI / CAB extractor | Working (proven on MARX, KEYLOK, Guardant, and WibuKey 6.72 installers) |
| Which driver for which device | Broker policy + claiming + `longenectl plan` | Working |
| WinUSB (`winusb.dll`) | 64-bit & 32-bit `winusb_longene{,32}.dll` Wine shims + URB/usbfs IOCTL dispatch | Working (live Wine 9.0 + FakeUsbBackend + SoftwareDongle + `usbfs` host dispatch) |
| HID reports (`hid.dll`) | 64-bit & 32-bit `hid_longene{,32}.dll` Wine shims + GET/SET_REPORT over control transfers | Working (live Wine 9.0 + FakeUsbBackend + SoftwareDongle + `usbfs` host dispatch) |
| Serial DCB / COM config | DCB→termios translation + persistent COM mapping | Working (mark/space/1.5-stop approximated, warned) |
| KMDF drivers | Genuine 48-byte `WDF_BIND_INFO` + KMDF function table (`WdfDriverCreate`, `WdfDeviceCreate`, `WdfIoQueueCreate`, `WdfRequest*`, `WdfObjectGetTypedContextWorker`) | Working (`usbkey64.Sys` KMDF 1.15 binds & succeeds `DriverEntry`) |
| App ↔ driver IOCTL | Binary-safe IPC + 64-bit & 32-bit Wine shim DLLs (`longene_wine{,32}.dll`) + `longenectl run` loopback bridge | Working (live Wine 9.0 tested against `longened --software-dongle` and sandboxed `longene-host serve`) |
| Licence services & software dongles | Persistent multi-request TCP proxy + Wine service supervisor (`longenectl service-shim`) | Working (verified live with WIBU CodeMeter 9.10b + `CmDust.exe` and Guardant Control Center 4.6.0 + `license_wizard` + Wine client) |
| DMA/IRQ industrial cards | Tier 3 VFIO user-space data path (`LinuxVfioBackend` / `FakeVfioBackend`), `longenectl pci-probe`, `longene.ko` UAPI v2 | Data path & unit tests working (policy-gated off by default; physical VT-d card validation pending) |
| Storage/anti-tamper drivers | Tier 4 KVM micro-VM provisioning + RemoteApp `.rdp` generator (`longenectl vm plan|create|rdp`) | Provisioning & RemoteApp CLI working; policy-gated off by default |
| Anti-cheat/security filters | Honestly refused (whole-machine) | By design |

## Beginner path today

1. `longenectl start` — friendly readiness check.
2. `longenectl install <vendor driver folder>` — installs + hash-pins.
3. Plug the device in, `longenectl plan` — plain-language next step.
4. `longene-host load <driver.sys> --call-entry` — starts the driver inside its sandbox and reports the result.
5. `longenectl run <app.exe>` — runs the Windows app under Wine with automatic 64-bit/32-bit device shim injection.
