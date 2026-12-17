/* Synthetic test driver: a real PE .sys built with clang+lld, used to
 * prove the Longene-ng loader maps, relocates, resolves imports and
 * calls DriverEntry. It talks to no hardware and holds no licence. */
#include "../../headers/longene/driver_abi.h"
#include <stddef.h>
#include <stdint.h>

__declspec(dllimport) void* ExAllocatePoolWithTag(int pool_type, size_t size,
                                                  uint32_t tag);
__declspec(dllimport) void ExFreePool(void* ptr);
__declspec(dllimport) int DbgPrint(const char* format, ...);

static void* g_buffer;

#define IOCTL_GET_SERIAL ((0x8000u << 16) | (0x801u << 2))
#define IOCTL_ECHO ((0x8000u << 16) | (0x802u << 2))

static int32_t dispatch(void* device, void* irp_ptr) {
    (void)device;
    LONGENE_IRP* irp = (LONGENE_IRP*)irp_ptr;
    if (irp->ioctl_code == IOCTL_GET_SERIAL) {
        static const char serial[] = "SYNTH-0001";
        uint32_t n = sizeof(serial) - 1;
        if (irp->output_length < n)
            return (int32_t)0xC0000023; /* STATUS_BUFFER_TOO_SMALL */
        for (uint32_t i = 0; i < n; ++i) irp->buffer[i] = (uint8_t)serial[i];
        irp->information = n;
        return 0;
    }
    if (irp->ioctl_code == IOCTL_ECHO) {
        irp->information = irp->input_length;
        return 0; /* buffer already holds the input */
    }
    return (int32_t)0xC0000010; /* STATUS_INVALID_DEVICE_REQUEST */
}

int32_t DriverEntry(LONGENE_DRIVER_OBJECT* driver, const uint16_t* registry) {
    (void)registry;
    DbgPrint("synthdongle: DriverEntry\n");
    g_buffer = ExAllocatePoolWithTag(0 /*NonPaged*/, 256, 0x54535953 /*'SYST'*/);
    if (!g_buffer) return (int32_t)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
    driver->MajorFunction[LONGENE_IRP_MJ_DEVICE_CONTROL] = (void*)&dispatch;
    driver->magic_out = LONGENE_DRIVER_MAGIC;
    return 0; /* STATUS_SUCCESS */
}
