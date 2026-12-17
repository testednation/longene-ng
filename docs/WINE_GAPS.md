# Closing Wine's device gaps — status

Wine runs Windows *programs* well, but hardware access is where it
stops: vendor `.sys` drivers cannot load, WinUSB/HID/serial support
is partial, and there is no PnP/driver-store story. Longene-ng fills
exactly that layer. Honest status per gap:

| Gap | Longene-ng answer | Status |
|---|---|---|
| Vendor `.sys` won't load | PE loader + ntoskrnl shims + sandboxed host (Tier 2) | Working for synthetic driver; real-vendor hardening ongoing |
| INF / driver install | INF parser + hash-pinned driver store | Working |
| Which driver for which device | Broker policy + claiming + `longenectl plan` | Working |
| WinUSB (`winusb.dll`) | WinUSB-style API over URB/usbfs | Working (fake-backend tested; real HW via usbfs) |
| HID reports (`hid.dll`) | GET/SET_REPORT over control transfers | Working |
| Serial DCB / COM config | DCB→termios translation | Working (mark/space/1.5-stop approximated, warned) |
| KMDF drivers | Object model (EvtDeviceAdd/queues/requests) | Model working; WDFLDR function-table binding next |
| App ↔ driver IOCTL | Versioned IPC protocol (Wine client ↔ broker) | Protocol working; Wine-side DLL shim next |
| DMA/IRQ industrial cards | Tier 3 VFIO/UIO + kernel shim | Planned (M5), policy-gated off by default |
| Storage/anti-tamper drivers | Tier 4 KVM micro-VM passthrough | Planned (M6), policy-gated off by default |
| Anti-cheat/security filters | Honestly refused (whole-machine) | By design |

## Beginner path today

1. `longenectl start` — friendly readiness check.
2. `longenectl install <vendor driver folder>` — installs + hash-pins.
3. Plug the device in, `longenectl plan` — plain-language next step.
4. `longene-host load <driver.sys> --call-entry` — starts the driver
   inside its sandbox and reports the result.
