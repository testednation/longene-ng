#pragma once
/* Versioned user/kernel ABI for the optional Longene shim. */
#include <linux/ioctl.h>
#include <linux/types.h>

#define LONGENE_UAPI_VERSION 1
#define LONGENE_IOC_MAGIC 'L'

struct longene_version {
    __u32 uapi_version;
    __u32 reserved;
};

#define LONGENE_IOC_GET_VERSION _IOR(LONGENE_IOC_MAGIC, 0x00, struct longene_version)
/* M5: IRQ wait (eventfd), DMA buffer alloc/map, periodic timer. */
