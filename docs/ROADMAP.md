# Roadmap

See `DESIGN.md` §14 for full milestone definitions and exit criteria.

- **M0 Foundations** — repo, CI, synthetic gadget + test driver, one IOCTL end-to-end. *(this skeleton)*
- **M1 IRP/PnP core** — IRP engine ✓, objects ✓, sync ✓, DPC/timers ✓,
  hot-plug ✓ (synthetic), pool/MDL ✓. **M1 complete.**
- **M2 First real dongle (Tier 2)** — INF parser ✓, driver store ✓,
  broker policy + device claiming ✓ (0.6.0), URB shim ✓ +
  usbfs backend + WinUSB/HID/serial Wine-gap APIs (0.7.0), PE loader ✓ (0.5.0: maps real .sys,
  relocations, import shims/stubs, W^X, DriverEntry via MS x64 ABI),
  `longenectl` UX.
- **M3 Serial + HID + WinUSB** — core APIs ✓ (0.7.0); stable COM naming,
  RS-485, modem lines next. Wine client IPC + C client ✓ (0.9.0-1.0.0).
- **M4 KMDF shim** — object model ✓ (0.8.0); WDFLDR binding next. Sandboxed
  host process ✓ (0.8.0: seccomp+rlimits+timeout). — device/queue/request/USB-target subset from lab drivers.
- **M5 Tier 3** — PCI/VFIO, MSI eventfd, IOMMU DMA, `longene.ko` + DKMS/MOK.
- **M6 Tier 4 micro-VM** — provisioning, passthrough, RemoteApp, auto-routing.
- **M7 Hardening** — fault injection, fuzz coverage, compatibility DB, packaging.
