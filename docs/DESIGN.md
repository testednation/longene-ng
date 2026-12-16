# Modern Longene: A C/C++ Windows Driver Compatibility Layer for Linux

**Working title:** Longene-ng  
**Status:** Design proposal  
**Date:** 2026-12-16  
**Primary targets:** Legitimately owned USB/serial licence dongles, industrial
controllers, programmers, data-acquisition hardware, and other Windows-only
peripherals used by otherwise Wine-compatible applications.

> **Short version:** Do not revive the original Longene kernel patch set.
> Build a hybrid system: Wine for the application, an isolated user-mode host
> for each Windows `.sys` driver, narrow Linux backends for USB/serial/PCI
> hardware, an optional tiny kernel shim only where user mode cannot provide
> interrupts/DMA/timing, and a seamless Windows micro-VM fallback for drivers
> that truly require a real Windows kernel.

That gives most of Longene's original promise — Windows applications and
their device drivers on Linux, without rebooting — without putting arbitrary
closed-source Windows kernel code into the Linux kernel.

---

## 1. Why this exists

Wine is good at Win32 user-mode APIs. The hard cases are applications whose
installer also installs a kernel driver:

- licence dongles: Sentinel/HASP HL, CodeMeter, Guardant, TrusCont-style
  protected USB storage, older parallel-port keys;
- industrial software: PLC programmers, CNC controllers, robot teach
  pendants, USB-to-serial/CAN adapters with vendor drivers, JTAG/SWD probes,
  DAQ cards, frame grabbers, motion-control cards;
- laboratory and medical-adjacent equipment (non-safety-critical control
  paths only; see §13);
- barcode/RFID readers, smart-card readers, fingerprint readers, POS
  hardware;
- old PCI/PCIe/PCMCIA cards whose vendor never shipped a Linux driver.

In these cases the application often works under Wine right up to
`CreateFile("\\\\.\\VendorDevice")`, an `IOCTL`, or a SetupAPI device
enumeration — and then fails because there is no real Windows PnP tree, no
device stack, and no driver underneath.

The original Longene (Linux Unified Kernel) attacked exactly this: it aimed
to add Windows system calls, registry, WDM, DPCs and related mechanisms to
the Linux kernel so Windows applications *and* drivers would run without
virtualisation. Its last preview was 1.0-rc2 in January 2014, it was
32-bit-era, `int 0x2e`-based, and its WDM driver framework never reached the
point of being a general solution.

A modern version should keep the goal and discard most of the mechanism.

---

## 2. Goals and non-goals

### 2.1 Goals

1. **Run the real vendor driver where possible.** The physical dongle or
   device must be present and must answer for itself.
2. **No reboot, no visible Windows desktop** for the common cases. The
   Windows application appears as a normal Linux window via Wine.
3. **Crash isolation.** A buggy vendor `.sys` must not panic Linux, corrupt
   host memory, or take down other applications.
4. **Least privilege.** A dongle driver gets that dongle — not root, not
   the whole USB bus, not arbitrary kernel memory.
5. **Deterministic routing.** Every device/driver pair is classified, and
   the user is told *before* launch which tier it will run in (§5) and why.
6. **Upstream-first.** Improvements to Wine's `ntoskrnl.exe`, `wineusb`,
   SetupAPI and PnP emulation should be contributed back rather than kept
   in a permanent fork.
7. **Beginner-first is a requirement, not polish.** The target experience
   is three steps -- plug in, open the program, work -- with
   plain-language messages (never a bare error code), a friendly
   `longenectl start` wizard, a no-hardware demo, and no wrong way
   to invoke the tool. If a step needs a manual, it is not finished.
8. **Modern C/C++.** C++23 for user-space components; C11 for the optional
   kernel shim (the Linux kernel does not accept C++); clean-room ABI
   headers; sanitizers and fuzzing in CI from day one.

### 2.2 Non-goals

- **No licence circumvention.** No dongle emulation, no replaying or
  synthesising licence responses, no patching out licence checks, no
  "virtual dongle" images. If the hardware is not present, the software
  does not run — exactly as on Windows.
- **No anti-cheat / DRM kernel components.** Drivers whose purpose is to
  inspect or control the whole machine (kernel anti-cheat, some DRM and
  endpoint-security filters) are out of scope.
- **No general Windows kernel clone.** This is a device-driver
  compatibility layer, not ReactOS and not a Windows replacement.
- **No safety-critical hard-real-time control** in early versions. Closed
  servo loops, safety PLCs and medical life-support paths stay on their
  certified platform until/unless the system is independently validated.
- **No loading arbitrary `.sys` files into the Linux kernel.** That was
  the NDISwrapper model; it is a security and stability dead end in 2026.

---

## 3. Lessons from the original Longene

| Original approach | Why it does not carry forward | Modern replacement |
|---|---|---|
| Patch the Linux kernel with a second syscall table (`int 0x2e`) | 64-bit Windows uses `syscall` with per-build syscall numbers; Wine already handles user-mode API translation; kernel patches never merge and rot every release | Wine/Proton for user mode; no kernel patch for applications |
| Registry, process and object managers in kernel space | Duplicates Wine, bloats the kernel, huge attack surface | Per-prefix registry in Wine; object/handle emulation inside the driver host |
| Load WDM drivers into ring 0 | A closed-source driver bug becomes a kernel panic; incompatible with Secure Boot, kernel lockdown and module signing expectations | Host each `.sys` in a sandboxed user-mode process; narrow kernel shim only for IRQ/DMA/MMIO |
| Fork Wine modules into the kernel | Permanent fork, impossible to keep current | Track upstream Wine; contribute `ntoskrnl`/PnP/USB fixes back |
| One mechanism for everything | Some drivers (storage filters, anti-tamper) will never work in a shim | Tiered routing with a micro-VM fallback (§5) |
| 32-bit x86 focus | Modern drivers are x64 (and increasingly ARM64); 32-bit drivers cannot load in a 64-bit Windows kernel either | x64 first; 32-bit drivers hosted in a 32-bit driver-host process; ARM64 later |

The one idea worth keeping verbatim: **binary compatibility for drivers,
not just applications, is the missing piece.**

---

## 4. Architecture

```
┌────────────────────────────────────────────────────────────────────┐
│ Linux desktop                                                      │
│                                                                    │
│  Windows app ──► Wine prefix ──► CreateFile / DeviceIoControl     │
│                      │                                             │
│                      ▼                                             │
│              ┌───────────────┐   policy, PnP tree, INF/driver     │
│              │ Device broker │   store, routing, ACLs, audit log   │
│              │   (C++23)     │                                     │
│              └──────┬────────┘                                     │
│                     │ spawns one sandbox per driver stack          │
│        ┌────────────┼──────────────────┐                           │
│        ▼            ▼                  ▼                           │
│  ┌───────────┐ ┌───────────┐   ┌────────────────┐                  │
│  │ Driver    │ │ Driver    │   │ Windows micro- │  Tier 4 fallback │
│  │ host A    │ │ host B    │   │ VM (KVM)       │  real kernel,    │
│  │ vendor.sys│ │ vendor.sys│   │ vendor.sys     │  USB/VFIO        │
│  │ ntoskrnl  │ │ KMDF shim │   │ RemoteApp UI   │  passthrough     │
│  │ shim      │ │           │   │                │                  │
│  └─────┬─────┘ └─────┬─────┘   └───────┬────────┘                  │
│        │             │                 │                           │
│  ┌─────▼─────────────▼─────────────────▼────────┐                  │
│  │ Linux backends (least-privilege, per-device) │                  │
│  │ usbfs/libusb · hidraw · tty/RS-485 · parport │                  │
│  │ sg_io · VFIO/UIO · TAP/raw sockets · GPIO    │                  │
│  └─────────────────────┬────────────────────────┘                  │
│                        ▼                                           │
│        Dongle / PLC / DAQ / programmer / reader                    │
└────────────────────────────────────────────────────────────────────┘
         Optional: tiny signed kernel shim (C11) for
         IRQ delivery, DMA buffers, precise timers —
         exposes narrow ioctls, never loads .sys code.
```

### 4.1 Components

**1. Wine prefix (existing, upstream).**
Runs the application. Longene-ng adds a small Wine-side device client DLL
so `CreateFile` on a registered device path and `DeviceIoControl` are
forwarded to the broker/driver host with the same buffering semantics the
application expects. SetupAPI/CfgMgr32 queries are answered from the
broker's PnP tree so installers and applications see a coherent device.

**2. Device broker (`longened`, C++23).**
The control plane. Responsibilities:

- maintain the virtual PnP device tree (root, bus, PDO/FDO stacks,
  hardware IDs, compatible IDs, instance IDs, container IDs);
- parse INF files, maintain a driver store, verify catalog signatures
  and pin driver hashes;
- classify each device/driver pair into a tier (§5) and explain the
  decision (`longenectl doctor`);
- enforce policy: which user may claim which physical device, exclusive
  access, audit logging;
- spawn, supervise and restart driver hosts; translate hot-plug events
  from udev into PnP arrival/removal;
- own the registry view drivers see (`HKLM\SYSTEM\CurrentControlSet\...`)
  as a per-stack overlay, never the host's real configuration.

**3. Driver host (`longene-host`, C++23 + PE loader).**
One process per driver stack. Loads the vendor `.sys` as a PE image,
resolves its imports against Longene-ng's shim libraries, calls
`DriverEntry`, `AddDevice`, and dispatches IRPs. Provides:

- `ntoskrnl.exe` shim: object manager, handles, pool allocation, MDLs,
  IRP allocation/completion/cancellation, timers, DPCs, work items,
  synchronisation objects, registry access, PnP/power dispatch;
- `hal.dll` shim: interrupt connect/disconnect, DMA adapter objects,
  port I/O where permitted, stall/timestamp services;
- `WDFLDR.SYS` / KMDF shim: `WdfDriverCreate`, device/queue/request
  objects, USB target pipes — increasingly essential, since most modern
  vendor drivers are KMDF, not raw WDM;
- class shims as needed: `USBD`/`usbport` URB submission, `WinUSB`
  user-mode API, HID minidriver interface, serial/parallel class
  interfaces, `ndis` only for specialised industrial Ethernet (later).

The driver believes it is in ring 0. It is actually in a seccomp/Landlock
sandbox with one device file descriptor and a socket to the broker.

**4. Linux backends.**
Translate the driver's hardware requests to Linux mechanisms, per device:

| Hardware | Linux mechanism | Notes |
|---|---|---|
| USB bulk/interrupt/control | usbfs via libusb | Claim interface exclusively; detach kernel driver only with policy approval |
| USB isochronous | usbfs ISO transfers | Needs careful scheduling; test with audio/DAQ class devices |
| HID dongles/readers | hidraw | Often Tier 1: no vendor driver needed at all |
| Serial / RS-485 | tty + `TIOCSRS485`, termios2 | Non-standard baud via `BOTHER`; modem-line and break control |
| Parallel port keys | ppdev (`/dev/parport*`) | Timing-sensitive bit-banging is Tier 3/4, not Tier 2 |
| Protected USB storage | block device + `SG_IO` SCSI passthrough | Exclusive claim; read-only by default; see §7.4 |
| PCI/PCIe cards | VFIO (preferred) or UIO | IOMMU required for DMA; MSI/MSI-X via eventfd |
| Industrial Ethernet | TAP / raw packet sockets, `SO_TXTIME`, PTP | EtherCAT/PROFINET timing needs PREEMPT_RT; see §9 |
| GPIO/I²C/SPI dongles | gpiochip / i2c-dev / spidev | For programmer/debug-probe hardware |

**5. Optional kernel shim (`longene.ko`, C11, DKMS + MOK signing).**
Only for what user mode genuinely cannot do:

- deliver legacy/MSI interrupts to a driver host with low latency
  (eventfd + optional busy-poll);
- allocate IOMMU-mapped DMA-coherent buffers for VFIO devices;
- provide a high-resolution periodic timer / timestamp source for
  drivers that poll hardware on a fixed cadence;
- optionally, a character device that lets a Tier 3 driver host map a
  PCI BAR safely (VFIO already does most of this).

It exposes a small, versioned ioctl ABI, contains no PE loader, and never
executes vendor code. If it is not installed, Tiers 0–2 and 4 still work.

**6. Micro-VM fallback (Tier 4).**
A minimal, pre-provisioned Windows guest under KVM with the device passed
through (USB redirection or VFIO), the application presented via
RemoteApp/FreeRDP or Looking Glass-style frame sharing, and files shared
through a controlled folder. This is the honest answer for storage filter
drivers, anti-tamper drivers that verify a real kernel, and anything
whose vendor explicitly requires Windows. The broker routes to it
automatically when classification says Tiers 0–3 cannot work, so the user
experience is "double-click, it opens" either way.

---

## 5. Compatibility tiers

Every device/driver pair is assigned exactly one tier. The tier is a
property of the *driver*, discovered by static analysis (imports, INF
class, filter position) plus a supervised first-run probe.

| Tier | Name | How it runs | Typical examples | Expected result |
|---|---|---|---|---|
| 0 | Native | Linux driver + Wine only | HID dongles, CDC-ACM serial, mass storage, smart-card readers via PC/SC | Works today; Longene-ng only fixes enumeration/SetupAPI visibility |
| 1 | API shim | No vendor `.sys`; shim `WinUSB`, HID, serial or vendor user-mode DLL surface | WinUSB-based programmers, libusb-style SDKs | Fast, safe; covers a surprising share of modern hardware |
| 2 | Hosted driver | Vendor `.sys` in sandboxed driver host; USB/serial/parallel backend | Most HASP/CodeMeter/Guardant-class dongles, USB DAQ, USB-CAN | **The core product.** Real driver, real hardware, crash-isolated |
| 3 | Kernel-assisted hosted driver | Tier 2 + VFIO/UIO + optional `longene.ko` for IRQ/DMA/timing | PCI/PCIe DAQ and motion cards, parallel-port keys, isochronous USB | Near-native; needs IOMMU and policy approval |
| 4 | Micro-VM | Real Windows kernel in KVM, device passthrough, seamless window | Storage/filesystem filter drivers, anti-tamper drivers, vendor-mandated Windows | Always works if passthrough works; heavier (RAM, licence, boot time) |
| — | Unsupported | Declined with a written reason | Kernel anti-cheat, whole-machine DRM/security filters, safety-certified control loops | Broker refuses and says why, instead of failing mysteriously |

Rules:

- **Start low, escalate only on evidence.** If a Tier 2 probe shows the
  driver importing an unimplemented kernel API or registering as a
  storage filter, reclassify to Tier 4 and tell the user.
- **Never silently escalate privilege.** Tier 3/4 require explicit
  per-device approval the first time.
- **Record outcomes.** A local compatibility database (device ID + driver
  hash → tier + result) ships with the product and can be exported;
  no telemetry leaves the machine unless the user opts in.

---

## 6. Core subsystems in detail

### 6.1 PE loading and driver lifecycle

- Parse PE32/PE32+ (x86, x64; ARM64 later), apply relocations, resolve
  imports against shim DLLs, honour delay-load imports, run TLS
  callbacks, then call `DriverEntry(DriverObject, RegistryPath)`.
- Implement `DRIVER_OBJECT` with `MajorFunction[]` dispatch table,
  `AddDevice`, `DriverUnload`, `DriverExtension`, and per-device
  `DEVICE_OBJECT`/`FILE_OBJECT` with reference counting.
- 32-bit drivers run in a 32-bit host process (matching how a 32-bit
  Windows kernel would load them); the broker and Wine client are
  bitness-agnostic. A 32-bit driver can never be hosted in a 64-bit
  process — do not try.
- Verify the driver package before first load: INF parse, catalog
  (`.cat`) signature check, hash pinning, architecture and OS-version
  match. Signature verification is for integrity/policy, not a licence
  gate; unsigned-but-user-approved drivers may run in Tiers 2–3 with a
  warning, since the sandbox, not the signature, is the security
  boundary.

### 6.2 IRP engine

The heart of the system. Must get these exactly right, because vendor
drivers depend on subtle semantics:

- `IRP_MJ_CREATE/CLOSE/CLEANUP`, `READ/WRITE`, `DEVICE_CONTROL`,
  `INTERNAL_DEVICE_CONTROL`, `PNP`, `POWER`, `SYSTEM_CONTROL`;
- IOCTL buffering methods: `METHOD_BUFFERED` (copy in/out),
  `METHOD_IN_DIRECT`/`OUT_DIRECT` (MDL over a pinned copy),
  `METHOD_NEITHER` (validate and copy — never hand the driver a raw
  application pointer);
- completion routines, `IoCompleteRequest`, pending IRPs
  (`STATUS_PENDING` + `IoMarkIrpPending`), cancellation
  (`IoCancelIrp`, cancel routines, cancel-safe queues);
- timeouts: every application IOCTL gets a deadline; a hung driver host
  is killed and restarted, and the application receives a clean error
  instead of hanging forever;
- IRP stack locations for layered stacks (function driver over bus
  driver shim, e.g. vendor driver over `usbport` shim).

### 6.3 PnP and power

- Virtual device tree with PDO/FDO/filter roles; `IRP_MN_START_DEVICE`,
  `QUERY_REMOVE`, `REMOVE_DEVICE`, `SURPRISE_REMOVAL`, `QUERY_CAPABILITIES`,
  `QUERY_ID`, `QUERY_DEVICE_TEXT`, bus relations;
- hot-plug: udev event → broker → PnP arrival → driver host start →
  Wine device-interface arrival notification (`RegisterDeviceNotification`
  must fire, or applications will not notice the dongle);
- suspend/resume and selective suspend mapped to Linux runtime PM;
  a dongle must survive laptop sleep without an application restart;
- surprise removal mid-transfer must complete outstanding IRPs with
  `STATUS_DEVICE_REMOVED`, not crash the host.

### 6.4 Memory, MDLs and DMA

- Pool allocation (`ExAllocatePoolWithTag` and modern variants) backed by
  anonymous memory; non-paged pool semantics emulated with `mlockall`
  in the host; pool-tag accounting for leak detection in `longenectl trace`;
- MDLs describe *copies* or IOMMU-mapped buffers, never arbitrary host
  pages; `MmProbeAndLockPages` validates against the broker's registered
  buffer table;
- `MmMapIoSpace` → VFIO BAR mmap (Tier 3 only, policy-gated);
- DMA: common buffers and scatter/gather lists are built over
  IOMMU-mapped memory. **No IOMMU, no DMA.** A device that can DMA into
  arbitrary host RAM is not a compatibility feature, it is a rootkit
  delivery mechanism.

### 6.5 Synchronisation, IRQL and timing

Windows drivers assume IRQL levels (`PASSIVE`, `APC`, `DISPATCH`),
spinlocks that raise IRQL, DPCs, APCs, work items, timers and waitable
objects. Emulation strategy:

- IRQL is a per-thread value in the host; raising to `DISPATCH_LEVEL`
  takes a host-wide "dispatch lock" discipline and forbids blocking
  calls — violations are logged in trace mode (real drivers have these
  bugs; Windows tolerates some, we should too, but visibly);
- spinlocks → futex-based locks with priority inheritance where possible;
- DPCs → a dedicated high-priority thread per host (`SCHED_FIFO` when
  policy allows, CPU-isolated on RT setups);
- timers (`KeSetTimer`, DPC timers) → `timerfd`/`clock_nanosleep` with
  the kernel shim's timestamp source for sub-millisecond cadence;
- wait objects (events, mutexes, semaphores, `KeWaitForMultipleObjects`)
  → condition-variable/futex implementations with Windows timeout and
  alertable-wait semantics;
- system threads (`PsCreateSystemThread`) → host threads with mapped
  priorities; thread impersonation and tokens are stubbed to a fixed
  "system" identity inside the sandbox.

### 6.6 Registry, INF and services

- INF parser covering the directives real driver packages use:
  `AddReg`, `CopyFiles`, `AddService`, `HWID` matching, co-installers
  (detected and declined with a Tier 4 recommendation — co-installer
  DLLs are arbitrary installer code);
- per-stack registry overlay seeded from the INF, persisted under the
  user's data directory, inspectable with `longenectl reg`;
- service control emulation sufficient for `StartService` on a driver
  service to mean "ask the broker to start this stack".

### 6.7 KMDF shim

Most post-2010 vendor drivers are KMDF. Without a KMDF shim, Tier 2
covers only legacy WDM drivers. Priority order:

1. `WdfDriverCreate`, `WdfDeviceCreate`, device init/PnP/power callbacks;
2. queues (`WdfIoQueueCreate`, sequential/parallel dispatch), requests
   (`WdfRequestRetrieveInputBuffer`, completion with information);
3. USB target (`WdfUsbTargetDeviceCreate`, pipes, continuous reader);
4. work items, timers, DMA enablers, interrupt objects;
5. file objects and device interfaces.

This is a large surface; implement it demand-driven against real drivers
in the test lab (§10), not speculatively.

---

## 7. Device-class playbooks

### 7.1 USB licence dongles (the flagship case)

1. Broker claims the device via usbfs, reads descriptors, matches INF
   hardware IDs.
2. Driver host loads the vendor `.sys`; its URBs are translated to usbfs
   transfers by the `usbport` shim (control/bulk/interrupt first,
   isochronous later).
3. Application IOCTLs flow Wine → broker → host → dongle and back.
   Challenge/response happens inside the real dongle, untouched.
4. Removal, reinsertion and suspend/resume are PnP events, not crashes.

Success criterion: the vendor's own diagnostic utility, running under
Wine, reports the dongle present with correct serial/licence data.

### 7.2 Serial industrial equipment

- Tier 0/1 covers most USB-serial adapters (Linux `cdc_acm`, `ftdi_sio`,
  `cp210x`, `pl2303`) — the work is making Wine present stable `COMn`
  names, correct baud/parity/flow-control, and modem-line ioctls.
- Vendor-driver serial cards (multi-port PCI, RS-485 with hardware
  direction control) go Tier 2/3; `TIOCSRS485` and low-latency flags
  must be honoured, and inter-character timing must be measured, not
  assumed.
- Break conditions, framing errors and line-status events must reach
  the application; PLC programming software polls these.

### 7.3 PCI/PCIe cards

- VFIO assignment to the driver host (not a VM): BARs mmap'd, MSI/MSI-X
  via eventfd, DMA through the IOMMU, function-level reset on restart.
- Legacy port-I/O and ISA-era cards: Tier 3 with the kernel shim, or
  Tier 4. Be honest in `doctor` output about which.
- Interrupt latency is measured and reported; if the card needs
  <50 µs response, recommend PREEMPT_RT + isolated CPUs (§9) or Tier 4.

### 7.4 Protected-storage dongles

Some products (TrusCont-style) present as USB storage with a vendor
filter/miniport controlling access to protected regions. These are the
hardest Tier 2 cases because the driver expects to sit in the storage
stack. Playbook:

- claim the block device exclusively; never mount it read-write on the
  host while a stack owns it;
- translate the driver's storage IRPs to `SG_IO` passthrough where the
  protocol is SCSI-like;
- if the driver registers as a true filter over a volume the application
  also reads as files, classify Tier 4 — a VM with USB passthrough is
  the correct, supportable answer, and the broker should say so plainly.

### 7.5 Industrial Ethernet

- Tier 1: raw sockets/TAP with `SO_TXTIME` and PTP-synchronised clocks
  for soft-real-time protocols.
- EtherCAT master stacks and similar cycle-accurate protocols need
  PREEMPT_RT, isolated CPUs and NICs that support hardware timestamping;
  document a reference hardware list rather than promising generality.
- Vendor NDIS miniport drivers are Tier 4 unless a specific, funded
  use case justifies an NDIS shim (the NDISwrapper precedent shows both
  feasibility and maintenance cost).

### 7.6 Parallel-port and legacy keys

- ppdev gives user-mode port access; bit-banged dongle protocols are
  timing-sensitive and often assume direct `IN`/`OUT` with microsecond
  delays. Tier 3 (kernel shim timing) or Tier 4; measure against the
  real key before promising anything.

---

## 8. Security model

Threat model: the vendor driver is *untrusted code* — usually benign,
occasionally buggy, rarely malicious, always closed-source. The
application is untrusted too. The user's files and the Linux kernel are
what we protect.

- **Sandbox per driver stack:** separate process, seccomp filter,
  Landlock filesystem policy, dropped capabilities, no network unless
  the device class requires it, `no_new_privs`, resource limits
  (CPU, memory, file descriptors, transfer sizes).
- **Device ACLs:** udev rules + polkit; a user can claim only devices
  policy grants them; exclusive claim prevents two stacks fighting over
  one dongle; every claim/release is audit-logged.
- **DMA containment:** IOMMU mandatory for Tier 3 DMA; VFIO groups are
  never split unsafely; `iommu=pt` is explicitly unsupported.
- **Kernel shim minimalism:** versioned ioctl ABI, capability checks on
  every entry point, fuzzed ioctl surface, DKMS builds signed with a
  MOK key for Secure Boot, no vendor code in ring 0 ever.
- **Supply chain:** driver packages hash-pinned after first approval;
  a changed `.sys` re-triggers classification and user approval;
  catalog signature status shown in `doctor` output.
- **Data path hygiene:** `METHOD_NEITHER` buffers are copied and
  validated; IOCTL input/output sizes are bounded; the Wine client
  cannot ask the broker for a device the user did not approve.
- **No licence bypass features** (§2.2) — this is both an ethical and a
  legal-design constraint, and it keeps the project distributable.

---

## 9. Performance and real-time behaviour

Targets, measured on the reference lab machine and published per release:

| Path | Target | Mechanism |
|---|---|---|
| Dongle IOCTL round trip (Tier 2) | < 1 ms added vs Windows | Shared-memory ring between Wine client and host; no broker in the data path |
| USB bulk throughput | ≥ 90% of native libusb | Zero-copy where usbfs allows; large transfer aggregation |
| Interrupt → DPC latency (Tier 3) | < 100 µs typical, < 50 µs on RT setup | eventfd + `SCHED_FIFO` DPC thread, isolated CPU |
| Serial latency | Configurable, down to `low_latency` tty mode | termios2, `ASYNC_LOW_LATENCY` equivalent |
| Suspend/resume | Dongle usable < 2 s after resume | PnP power mapping, pre-claimed device |

For industrial control-adjacent workloads, document (and detect) a
PREEMPT_RT configuration: `isolcpus`, IRQ affinity away from the DPC
CPU, `mlockall`, hugepages for DMA buffers, and CPU frequency governor
pinned during a session. Report achieved latency in `longenectl doctor`
rather than claiming real-time behaviour the host cannot deliver.

---

## 10. Testing strategy

A driver compatibility layer lives or dies on its test lab.

1. **Synthetic devices first.** Use Linux USB gadget support
   (`dummy_hcd`, FunctionFS, Raw Gadget) to build fake dongles, serial
   adapters and DAQ devices with known protocols. Write matching test
   `.sys` drivers (compiled with the Windows Driver Kit / MinGW) that
   exercise IRP, PnP, power, cancellation and error paths. These run in
   CI on every commit — no proprietary hardware required.
2. **Golden hardware lab.** A maintained shelf of real devices: at
   least one dongle per major vendor family, USB-serial/CAN adapters,
   a JTAG probe, a PCI DAQ card, a parallel key. Each has a scripted
   acceptance test using the vendor's own diagnostic tool under Wine.
3. **Differential tracing.** For a device we own, record IOCTL/URB
   sequences on real Windows and under Longene-ng; diff them. Semantic
   differences (buffer contents, status codes, ordering) are bugs until
   proven otherwise. Traces of licence exchanges are used only to verify
   faithful transport — never to emulate the dongle.
4. **Fuzzing.** PE loader, INF parser, IOCTL marshalling and the kernel
   shim ioctl ABI are fuzz targets (libFuzzer/AFL++), with ASan/UBSan
   builds of the host and broker in CI.
5. **Fault injection.** Unplug mid-transfer, suspend mid-IOCTL, kill
   the driver host, feed malformed descriptors. The application must
   get a clean error and the stack must recover.
6. **Wine regression suite.** Run upstream Wine tests plus Longene-ng's
   device tests against each Wine release; pin a known-good Wine build
   per Longene-ng release.

---

## 11. Repository layout

```
longene-ng/
├── CMakeLists.txt            # C++23 user space, clang/gcc, sanitizers
├── broker/                   # longened: PnP tree, INF, policy, routing
│   ├── pnp/  inf/  policy/  driver_store/  audit/
├── host/                     # longene-host: one process per driver stack
│   ├── pe_loader/            # PE32/PE32+ load, relocations, imports
│   ├── irp/                  # IRP engine, queues, cancellation
│   ├── shims/
│   │   ├── ntoskrnl/         # objects, pool, MDL, sync, timers, DPC
│   │   ├── hal/              # interrupts, DMA adapters, port I/O
│   │   ├── kmdf/             # WDF device/queue/request/USB target
│   │   ├── usbport/          # URB → usbfs translation
│   │   └── class/            # hid, serial, parallel, storage helpers
│   └── sandbox/              # seccomp, Landlock, rlimits
├── backends/                 # usb, hid, tty, parport, sg, vfio, tap
├── wine-client/              # device client DLL + SetupAPI glue
├── kernel/                   # optional longene.ko (C11) + DKMS packaging
├── vm/                       # Tier 4 micro-VM provisioning + RemoteApp
├── tools/                    # longenectl: probe/install/run/doctor/trace
├── headers/                  # clean-room Windows driver ABI headers
├── tests/
│   ├── synthetic-drivers/    # test .sys sources + gadget devices
│   ├── hil/                  # hardware-in-the-loop acceptance scripts
│   └── fuzz/                 # PE/INF/IOCTL/ioctl-ABI fuzz targets
└── docs/                     # this file, tier database, lab notes
```

Language rules:

- **C++23** for broker, host, backends and tools. No exceptions across
  the PE/shim boundary (driver callbacks are C ABI); RAII internally.
- **C11** for `longene.ko`. No C++ in kernel space; keep the module
  small enough to audit in an afternoon.
- **Clean-room headers.** Define the ABI structures we need from public
  documentation and observed behaviour. Do not copy Microsoft WDK
  headers. Wine/ReactOS code is LGPL — reuse is possible but must be a
  deliberate, recorded licensing decision per component.
- **Licence:** LGPL-2.1-or-later for libraries (Wine-compatible),
  GPL-2.0 for the kernel module (required in practice), Apache-2.0 or
  MIT for tools if desired. Decide before first public release; changing
  later is painful.

---

## 12. User experience

```bash
# What is plugged in, and what tier would it run in?
longenectl probe
#  0529:0001  Sentinel HL dongle        → Tier 2 (hosted driver)
#  0403:6001  FTDI USB-serial           → Tier 0 (native, COM3)
#  1a86:7523  CH340 serial              → Tier 0 (native, COM4)
#  XXXX:YYYY  Protected USB storage     → Tier 4 (micro-VM; storage filter)

# Install a vendor driver package (INF + .sys + .cat) into the store
longenectl install ~/Downloads/vendor-driver/

# Run the application; broker starts the right stacks automatically
longenectl run --wine-prefix ~/.wine-industrial "C:\\VendorApp\\app.exe"

# Explain a failure in plain language, with the next action
longenectl doctor
#  VendorApp: device present, driver hosted (Tier 2), last IOCTL
#  timed out after 5 s. The driver imported KeBugCheckEx path on
#  surprise removal. Recommendation: retry with the dongle in a
#  powered hub, or reclassify this device to Tier 4. [details]

# Full IRP/URB trace for a bug report (licence payloads redacted)
longenectl trace --device 0529:0001 --redact-payloads > trace.log
```

Principles: one command to run, plain-language diagnosis, traces that
can be attached to a bug report without leaking licence data, and a
visible indicator whenever a device is claimed by a stack.

---

## 13. Risks and hard blockers

| Risk | Impact | Mitigation |
|---|---|---|
| Driver checks it is in a real Windows kernel (anti-tamper, HVCI/PatchGuard assumptions) | Tier 2 fails | Detect and route Tier 4; never fake kernel-integrity answers |
| Storage/filesystem filter drivers | Cannot host meaningfully | Tier 4 by classification (§7.4) |
| Undocumented IOCTLs / private protocols | Shim gaps | Differential tracing on owned hardware; demand-driven shim work |
| KMDF surface is huge | Long tail of missing `Wdf*` functions | Implement against real drivers in the lab, in priority order (§6.7) |
| 32-bit-only legacy drivers | Need 32-bit host + libraries | Supported via 32-bit host process; document clearly |
| Timing-sensitive bit-banging (parallel keys, some programmers) | Flaky under user-mode scheduling | Tier 3 timing shim, RT config, or Tier 4; measure before promising |
| Vendor EULA restricts driver use to Windows | Legal/distribution risk | User supplies their own driver package; project ships no vendor code; get legal review before any commercial offering |
| Safety certification (industrial/medical) | Liability | Explicitly unsupported for safety-critical loops until validated; say so in `doctor` and docs |
| Wine upstream churn | Client DLL breakage | Pin known-good Wine per release; upstream the glue where possible |
| Maintenance burden (the NDISwrapper lesson) | Project death | Narrow scope, tiered fallback, upstream-first, synthetic-device CI so regressions are caught without hardware |

Realistic effort, for planning only:

- **MVP (Tier 0–2, USB dongles + serial):** one experienced systems
  developer, roughly 3–6 months to a lab-quality prototype; longer to
  something supportable.
- **KMDF + PCI/VFIO (Tier 3):** additional 6–12 months.
- **Broad industrial coverage + polished Tier 4:** a small team over
  2–4 years. Anyone promising this in a weekend is selling something.

---

## 14. Roadmap

### M0 — Foundations (weeks)
- Repo, CMake, CI with sanitizers/fuzzers, clean-room headers skeleton.
- Synthetic USB gadget dongle + matching test `.sys`.
- Exit: test driver loads in host, answers one IOCTL end-to-end.

### M1 — IRP/PnP core
- IRP engine, object manager, pool/MDL, sync objects, DPC/timers.
- PnP start/remove/surprise-removal, device interfaces, Wine client DLL.
- Exit: synthetic device survives plug/unplug/suspend cycles under Wine.

### M2 — First real dongle (Tier 2)
- INF parser, driver store, broker policy/ACLs, usbport URB shim.
- One real vendor dongle family working with the vendor diagnostic tool.
- Exit: `longenectl probe/install/run/doctor` usable by a non-developer.

### M3 — Serial + HID + WinUSB (Tiers 0–1 polish)
- Stable COM naming, RS-485, modem lines; HID and WinUSB shims.
- Exit: PLC programming software talks to a real controller over serial.

### M4 — KMDF shim
- Device/queue/request/USB-target subset driven by lab drivers.
- Exit: a current KMDF vendor driver runs unmodified in Tier 2.

### M5 — Tier 3: PCI/VFIO + kernel shim
- VFIO backend, MSI eventfd, IOMMU DMA, `longene.ko` + DKMS/MOK.
- Exit: PCI DAQ card streaming in Tier 3 with measured IRQ latency.

### M6 — Tier 4 micro-VM
- Provisioning, USB/VFIO passthrough, RemoteApp presentation,
  automatic routing from classification.
- Exit: a storage-filter dongle product works via one `longenectl run`.

### M7 — Hardening and release
- Fault-injection suite, fuzzing coverage targets, compatibility
  database, documentation, packaging for major distributions.
- Exit: signed packages, published latency/compatibility reports.

---

## 15. Alternatives considered

| Alternative | Verdict |
|---|---|
| Revive original Longene patches | Rejected: 32-bit era, unmergeable kernel fork, ring-0 vendor code |
| NDISwrapper-style in-kernel `.sys` loading | Rejected: security/stability; proven maintenance trap |
| Wine only, wait for upstream `ntoskrnl` | Necessary but insufficient: no PnP/device-stack story for vendor drivers; contribute upstream *and* build the broker/host |
| Full Windows VM for everything | Works, but heavy and visible; keep as Tier 4 fallback, not the product |
| ReactOS as a driver-host guest | Interesting long-term (no Windows licence), but driver compatibility is narrower than real Windows today |
| Reverse-engineer each dongle protocol natively | Does not scale, and crosses into licence-circumvention territory; running the real driver against real hardware is the legitimate path |

---

## 16. References

- Longene / Linux Unified Kernel overview and history:
  <https://lwn.net/Articles/319298/>
- Longene 0.2.4.1 release notes (WDM/DPC listed as future work):
  <https://lwn.net/Articles/349988/> — via LWN archive mirrors.
- Wine development releases expanding `ntoskrnl.exe` kernel-driver
  support (PnP device trees, mount manager):
  <https://www.linuxcompatible.org/story/wine-1118-released-with-new-kerneldriver-support-and-bug-fixes>
- Field notes on Wine USB gaps (`wineusb`, missing HCD device objects,
  hub IOCTLs) from a real hardware-compatibility project:
  <https://github.com/mrnorm/rekordbox-wine/blob/HEAD/docs/PACKAGE.md>
- VFIO/USB passthrough practice for Windows guests (Tier 4 basis):
  <https://docs.nefarius.at/research/VFIO/Windows-11-Gaming-VM/>

---

## 17. One-paragraph pitch

Longene had the right target and the wrong decade. In 2026 the pieces
exist to do it safely: Wine for applications, sandboxed user-mode hosting
for vendor drivers, usbfs/VFIO/IOMMU for hardware access, PREEMPT_RT for
timing, and KVM as an honest fallback. Longene-ng is the broker, driver
host and classification engine that ties those pieces together — so a
legitimate dongle or industrial device plugged into a Linux machine just
works with its Windows software, and when it cannot, the system says
exactly why and routes it to a VM instead of failing in silence.
