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

static int32_t dispatch(void* device, void* irp) {
    (void)device;
    (void)irp;
    return 0; /* STATUS_SUCCESS */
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
