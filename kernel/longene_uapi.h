#pragma once
/* Versioned user/kernel ABI for the optional Longene shim. */
#include <linux/ioctl.h>
#include <linux/types.h>

#define LONGENE_UAPI_VERSION 2
#define LONGENE_IOC_MAGIC 'L'

struct longene_version {
    __u32 uapi_version;
    __u32 capabilities; /* bit 0: IRQ eventfd, bit 1: DMA alloc, bit 2: hrtimer */
};

struct longene_irq_bind {
    __u32 irq_vector;
    __s32 event_fd;
};

struct longene_dma_alloc {
    __u64 size;
    __u64 dma_addr;
    __u32 flags;
    __u32 reserved;
};

struct longene_timer_wait {
    __u64 period_ns;
    __u64 elapsed_ns;
};

#define LONGENE_IOC_GET_VERSION _IOR(LONGENE_IOC_MAGIC, 0x00, struct longene_version)
#define LONGENE_IOC_IRQ_BIND    _IOW(LONGENE_IOC_MAGIC, 0x01, struct longene_irq_bind)
#define LONGENE_IOC_DMA_ALLOC   _IOWR(LONGENE_IOC_MAGIC, 0x02, struct longene_dma_alloc)
#define LONGENE_IOC_TIMER_WAIT  _IOWR(LONGENE_IOC_MAGIC, 0x03, struct longene_timer_wait)
