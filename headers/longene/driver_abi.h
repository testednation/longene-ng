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

/* Genuine Windows x64 layouts (clean-room, from public ABI
 * knowledge; offsets are the interoperability contract real
 * vendor drivers were compiled against). */
#define LONGENE_NT_DRIVER_OBJECT_MAJOR_FUNCTION_OFFSET 0x70
#define LONGENE_NT_IRP_TYPE 6 /* IO_TYPE_IRP */
#define LONGENE_NT_IRP_SYSTEM_BUFFER_OFFSET 0x18
#define LONGENE_NT_IRP_IO_STATUS_OFFSET 0x30
#define LONGENE_NT_IRP_CURRENT_STACK_OFFSET 0xb8
#define LONGENE_NT_IRP_SIZE 0x100
#define LONGENE_NT_STACK_SIZE 72
/* IO_STACK_LOCATION.Parameters.DeviceIoControl offsets */
#define LONGENE_NT_STACK_OUTPUT_LENGTH_OFFSET 8
#define LONGENE_NT_STACK_INPUT_LENGTH_OFFSET 12
#define LONGENE_NT_STACK_IOCTL_CODE_OFFSET 16
