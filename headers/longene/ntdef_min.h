#pragma once
/* Clean-room minimal Windows driver ABI definitions, from public
 * documentation. Do NOT copy Microsoft WDK headers into this tree. */
#include <stdint.h>

typedef int32_t NTSTATUS;
#define STATUS_SUCCESS            ((NTSTATUS)0x00000000)
#define STATUS_PENDING            ((NTSTATUS)0x00000103)
#define STATUS_DEVICE_REMOVED     ((NTSTATUS)0xC00002B6)
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000D)
#define STATUS_NOT_SUPPORTED      ((NTSTATUS)0xC00000BB)

/* IRP major function codes (subset) */
#define IRP_MJ_CREATE          0x00
#define IRP_MJ_CLOSE           0x02
#define IRP_MJ_READ            0x03
#define IRP_MJ_WRITE           0x04
#define IRP_MJ_DEVICE_CONTROL  0x0E
#define IRP_MJ_INTERNAL_DEVICE_CONTROL 0x0F
#define IRP_MJ_CLEANUP         0x12
#define IRP_MJ_PNP             0x1B
#define IRP_MJ_POWER           0x16

/* IOCTL buffering methods: low two bits of the control code */
#define METHOD_BUFFERED   0
#define METHOD_IN_DIRECT  1
#define METHOD_OUT_DIRECT 2
#define METHOD_NEITHER    3
