#pragma once
/* Simplified driver ABI shared by the host and synthetic test drivers.
 * Layout is Longene-ng's own (not a copy of Microsoft structures);
 * the real DRIVER_OBJECT translation lands with the ntoskrnl shim. */
#include <stdint.h>

#define LONGENE_IRP_MJ_DEVICE_CONTROL 0x0e
#define LONGENE_DRIVER_MAGIC 0x4c4f4e47u /* "LONG" */

typedef struct LONGENE_DRIVER_OBJECT {
    void* MajorFunction[28];
    void* DriverUnload;
    uint32_t magic_out; /* synthetic drivers set LONGENE_DRIVER_MAGIC */
    uint32_t reserved;
} LONGENE_DRIVER_OBJECT;

/* Simplified IRP for device-control dispatch. Buffered IOCTLs:
 * buffer carries input in and output out; the driver sets
 * information to the number of output bytes and returns NTSTATUS. */
typedef struct LONGENE_IRP {
    uint32_t ioctl_code;
    uint32_t input_length;
    uint32_t output_length;
    uint32_t information; /* bytes returned */
    uint8_t* buffer;
} LONGENE_IRP;
