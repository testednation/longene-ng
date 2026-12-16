# Driver host (`longene-host`)

One sandboxed process per driver stack. PE loader, IRP engine, and shims under `shims/` (ntoskrnl, hal, kmdf, usbport, class). M0: `inspect` only. M1: IRP core. M2: real Tier 2 drivers.
