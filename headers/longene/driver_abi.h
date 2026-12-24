#pragma once
/* Simplified driver ABI shared by the host and synthetic test drivers.
 * Layout is Longene-ng's own (not a copy of Microsoft structures);
 * the real DRIVER_OBJECT translation lands with the ntoskrnl shim. */
#include <stdint.h>

#define LONGENE_IRP_MJ_CREATE 0x00
#define LONGENE_IRP_MJ_CLOSE 0x02
#define LONGENE_IRP_MJ_READ 0x03
#define LONGENE_IRP_MJ_WRITE 0x04
#define LONGENE_IRP_MJ_DEVICE_CONTROL 0x0e
#define LONGENE_IRP_MJ_INTERNAL_DEVICE_CONTROL 0x0f
#define LONGENE_IRP_MJ_POWER 0x16
#define LONGENE_IRP_MJ_PNP 0x1b
#define LONGENE_IRP_MN_START_DEVICE 0x00
#define LONGENE_IRP_MN_REMOVE_DEVICE 0x02
#define LONGENE_IRP_MN_SURPRISE_REMOVAL 0x17
#define LONGENE_DRIVER_MAGIC 0x4c4f4e47u /* "LONG" */

#define LONGENE_METHOD_BUFFERED 0u
#define LONGENE_METHOD_IN_DIRECT 1u
#define LONGENE_METHOD_OUT_DIRECT 2u
#define LONGENE_METHOD_NEITHER 3u
#define LONGENE_IOCTL_INTERNAL_USB_SUBMIT_URB 0x00220003u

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
typedef struct LONGENE_UNICODE_STRING {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Pad;
    uint16_t* Buffer;
} LONGENE_UNICODE_STRING;

typedef struct LONGENE_ANSI_STRING {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Pad;
    char* Buffer;
} LONGENE_ANSI_STRING;

typedef struct LONGENE_MDL {
    struct LONGENE_MDL* Next;
    int16_t Size;
    int16_t MdlFlags;
    uint32_t AllocationProcessorNumber;
    void* Process;
    void* MappedSystemVa;
    void* StartVa;
    uint32_t ByteCount;
    uint32_t ByteOffset;
} LONGENE_MDL;

/* DRIVER_OBJECT (x64, size 0x150) */
#define LONGENE_NT_DRIVER_TYPE 4
#define LONGENE_NT_DRIVER_OBJECT_SIZE 0x150
#define LONGENE_NT_DRIVER_OBJECT_DEVICE_OFFSET 0x08
#define LONGENE_NT_DRIVER_OBJECT_EXTENSION_OFFSET 0x30
#define LONGENE_NT_DRIVER_OBJECT_UNLOAD_OFFSET 0x68
#define LONGENE_NT_DRIVER_OBJECT_MAJOR_FUNCTION_OFFSET 0x70

/* DRIVER_EXTENSION (x64, size 0x40) */
#define LONGENE_NT_DRIVER_EXTENSION_SIZE 0x40
#define LONGENE_NT_DRIVER_EXTENSION_ADD_DEVICE_OFFSET 0x08
#define LONGENE_NT_DRIVER_EXTENSION_SERVICE_KEY_OFFSET 0x18

/* DEVICE_OBJECT (x64, size 0x150) */
#define LONGENE_NT_DEVICE_TYPE 3
#define LONGENE_NT_DEVICE_OBJECT_SIZE 0x150
#define LONGENE_NT_DEVICE_OBJECT_DRIVER_OFFSET 0x08
#define LONGENE_NT_DEVICE_OBJECT_NEXT_OFFSET 0x10
#define LONGENE_NT_DEVICE_OBJECT_FLAGS_OFFSET 0x30
#define LONGENE_NT_DEVICE_OBJECT_EXTENSION_OFFSET 0x40
#define LONGENE_NT_DEVICE_OBJECT_DEVTYPE_OFFSET 0x48
#define LONGENE_NT_DEVICE_OBJECT_STACKSIZE_OFFSET 0x4c

/* IRP (x64, size 0x100) + IO_STACK_LOCATION (72 bytes) */
#define LONGENE_NT_IRP_TYPE 6 /* IO_TYPE_IRP */
#define LONGENE_NT_IRP_MDL_OFFSET 0x08
#define LONGENE_NT_IRP_FLAGS_OFFSET 0x10
#define LONGENE_NT_IRP_SYSTEM_BUFFER_OFFSET 0x18
#define LONGENE_NT_IRP_IO_STATUS_OFFSET 0x30
#define LONGENE_NT_IRP_USER_IOSB_OFFSET 0x40
#define LONGENE_NT_IRP_STACK_COUNT_OFFSET 0x42
#define LONGENE_NT_IRP_CURRENT_LOC_OFFSET 0x43
#define LONGENE_NT_IRP_USER_EVENT_OFFSET 0x48
#define LONGENE_NT_IRP_USER_BUFFER_OFFSET 0x70
#define LONGENE_NT_IRP_CURRENT_STACK_OFFSET 0xb8
#define LONGENE_NT_IRP_SIZE 0x100
#define LONGENE_NT_STACK_SIZE 72
/* IO_STACK_LOCATION fields */
#define LONGENE_NT_STACK_MAJOR_OFFSET 0
#define LONGENE_NT_STACK_MINOR_OFFSET 1
#define LONGENE_NT_STACK_FLAGS_OFFSET 2
#define LONGENE_NT_STACK_CONTROL_OFFSET 3
#define LONGENE_NT_STACK_OUTPUT_LENGTH_OFFSET 8
#define LONGENE_NT_STACK_INPUT_LENGTH_OFFSET 16
#define LONGENE_NT_STACK_IOCTL_CODE_OFFSET 24
#define LONGENE_NT_STACK_TYPE3_INPUT_OFFSET 32
#define LONGENE_NT_STACK_DEVICE_OBJECT_OFFSET 40
#define LONGENE_NT_STACK_COMPLETION_OFFSET 56
#define LONGENE_NT_STACK_CONTEXT_OFFSET 64
