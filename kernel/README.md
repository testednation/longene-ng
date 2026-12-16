# Optional kernel shim (`longene.ko`)

C11 only. Exposes a narrow, versioned ioctl ABI for IRQ delivery,
IOMMU-mapped DMA buffers and precise timers. It contains no PE loader
and **never executes vendor code**. Tiers 0-2 and 4 work without it.

Build (needs kernel headers; DKMS + MOK signing for Secure Boot):

```bash
make -C kernel KDIR=/lib/modules/$(uname -r)/build
```
