# Closing Wine's device gaps — status

Wine runs Windows *programs* well, but hardware access is where it
stops: vendor `.sys` drivers cannot load, WinUSB/HID/serial support
is partial, and there is no PnP/driver-store story. Longene-ng fills
exactly that layer. Honest status per gap:

| Gap | Longene-ng answer | Status |
|---|---|---|
| Vendor `.sys` won't load | PE loader + ~90 `ntoskrnl`/`HAL`/`USBD`/`KMDF` shims + sandboxed host (Tier 2) | Working: synthetic `.sys` full I/O + 4 real signed commercial `.sys` drivers (`cbusb64_10.sys`, `usbkey64.Sys`, `grdusb.sys`, `grdkey.sys`) pass sandboxed `DriverEntry` |
| INF / driver install | INF parser + hash-pinned driver store + PE `.rsrc`/MSI/CAB/ZIP extractor | Working |
| Which driver for which device | Broker policy + claiming + `longenectl plan` | Working |
| WinUSB (`winusb.dll`) | `winusb_longene.dll` Wine shim + URB/usbfs IOCTL dispatch | Working (Wine shim + FakeUsbBackend + SoftwareDongle + `usbfs` host dispatch) |
| HID reports (`hid.dll`) | `hid_longene.dll` Wine shim + GET/SET_REPORT over control transfers | Working (Wine shim + FakeUsbBackend + SoftwareDongle + `usbfs` host dispatch) |
| Serial DCB / COM config | DCB→termios translation + persistent COM mapping | Working (mark/space/1.5-stop approximated, warned) |
| KMDF drivers | Genuine 48-byte `WDF_BIND_INFO` + KMDF function table (`WdfDriverCreate`, `WdfDeviceCreate`, `WdfIoQueueCreate`, `WdfRequest*`, `WdfObjectGetTypedContextWorker`) | Working (`usbkey64.Sys` KMDF 1.15 binds & succeeds `DriverEntry`) |
| App ↔ driver IOCTL | Binary-safe IPC + 64-bit & 32-bit Wine shim DLLs (`longene_wine.dll`, `longene_wine32.dll`) + `longenectl run` loopback bridge | Working (live Wine 9.0 tested against `longened --software-dongle` and sandboxed `longene-host serve`) |
| Licence services | Persistent multi-request TCP proxy + Wine service supervisor (`longenectl service-shim`) | Working (verified with WIBU CodeMeter Runtime 9.10b + `CmDust.exe`) |
| DMA/IRQ industrial cards | Tier 3 PCI/VFIO probe (`longenectl pci-probe`) + `longene.ko` skeleton | Probe & readiness working; VFIO DMA/IRQ data path policy-gated off by default |
| Storage/anti-tamper drivers | Tier 4 KVM micro-VM provisioning + RemoteApp `.rdp` generator (`longenectl vm plan|create|rdp`) | Provisioning & RemoteApp CLI working; policy-gated off by default |
| Anti-cheat/security filters | Honestly refused (whole-machine) | By design |

## Beginner path today

1. `longenectl start` — friendly readiness check.
2. `longenectl install <vendor driver folder>` — installs + hash-pins.
3. Plug the device in, `longenectl plan` — plain-language next step.
4. `longene-host load <driver.sys> --call-entry` — starts the driver inside its sandbox and reports the result.
5. `longenectl run <app.exe>` — runs the Windows app under Wine with automatic 64-bit/32-bit device shim injection.
