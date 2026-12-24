/* Longene-ng HID Wine shim DLL (hid_longene.dll / hid.dll drop-in).
 * Implements standard HID exports (HidD_GetHidGuid, HidD_GetAttributes,
 * HidD_GetFeature, HidD_SetFeature, HidD_GetInputReport, HidD_SetOutputReport,
 * HidD_GetManufacturerString, HidD_GetProductString, HidD_GetSerialNumberString)
 * forwarding over DeviceIoControl to the Longene-ng broker/driver stack. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <string.h>

#define LONGENE_IOCTL_HID_GET_ATTRIBUTES   0x0022B000u
#define LONGENE_IOCTL_HID_GET_FEATURE      0x0022B004u
#define LONGENE_IOCTL_HID_SET_FEATURE      0x0022B008u
#define LONGENE_IOCTL_HID_GET_INPUT        0x0022B00Cu
#define LONGENE_IOCTL_HID_SET_OUTPUT       0x0022B010u
#define LONGENE_IOCTL_HID_GET_STRING       0x0022B014u

typedef struct _HIDD_ATTRIBUTES {
    ULONG Size;
    USHORT VendorID;
    USHORT ProductID;
    USHORT VersionNumber;
} HIDD_ATTRIBUTES;

static const GUID kHidGuid = {
    0x4d1e55b2u, 0xf16fu, 0x11cfu,
    {0x88, 0xcb, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30}
};

static BOOL call_device_ioctl(HANDLE h, DWORD code, LPVOID in, DWORD in_len,
                              LPVOID out, DWORD out_len, LPDWORD returned) {
    HMODULE lw = GetModuleHandleA("longene_wine.dll");
    if (!lw) lw = GetModuleHandleA("longene_wine32.dll");
    if (lw) {
        typedef BOOL(WINAPI* PFN_LongeneIoctl)(HANDLE, DWORD, LPVOID, DWORD,
                                               LPVOID, DWORD, LPDWORD);
        PFN_LongeneIoctl fn =
            (PFN_LongeneIoctl)(void*)GetProcAddress(lw, "LongeneDeviceIoControl");
        if (fn) return fn(h, code, in, in_len, out, out_len, returned);
    }
    return DeviceIoControl(h, code, in, in_len, out, out_len, returned, NULL);
}

__declspec(dllexport) void WINAPI HidD_GetHidGuid(GUID* HidGuid) {
    if (HidGuid) *HidGuid = kHidGuid;
}

__declspec(dllexport) BOOLEAN WINAPI HidD_GetAttributes(
    HANDLE HidDeviceObject, HIDD_ATTRIBUTES* Attributes) {
    if (!Attributes || Attributes->Size < sizeof(HIDD_ATTRIBUTES)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uint8_t raw[6] = {0};
    DWORD returned = 0;
    if (!call_device_ioctl(HidDeviceObject, LONGENE_IOCTL_HID_GET_ATTRIBUTES,
                           NULL, 0, raw, sizeof(raw), &returned) ||
        returned < 6) {
        return FALSE;
    }
    Attributes->VendorID = (USHORT)(raw[0] | ((USHORT)raw[1] << 8));
    Attributes->ProductID = (USHORT)(raw[2] | ((USHORT)raw[3] << 8));
    Attributes->VersionNumber = (USHORT)(raw[4] | ((USHORT)raw[5] << 8));
    return TRUE;
}

__declspec(dllexport) BOOLEAN WINAPI HidD_GetFeature(
    HANDLE HidDeviceObject, PVOID ReportBuffer, ULONG ReportBufferLength) {
    if (!ReportBuffer || ReportBufferLength == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uint8_t report_id = ((uint8_t*)ReportBuffer)[0];
    DWORD returned = 0;
    return call_device_ioctl(HidDeviceObject, LONGENE_IOCTL_HID_GET_FEATURE,
                             &report_id, 1, ReportBuffer, ReportBufferLength,
                             &returned)
               ? TRUE
               : FALSE;
}

__declspec(dllexport) BOOLEAN WINAPI HidD_SetFeature(
    HANDLE HidDeviceObject, PVOID ReportBuffer, ULONG ReportBufferLength) {
    if (!ReportBuffer || ReportBufferLength == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD returned = 0;
    return call_device_ioctl(HidDeviceObject, LONGENE_IOCTL_HID_SET_FEATURE,
                             ReportBuffer, ReportBufferLength, NULL, 0,
                             &returned)
               ? TRUE
               : FALSE;
}

__declspec(dllexport) BOOLEAN WINAPI HidD_GetInputReport(
    HANDLE HidDeviceObject, PVOID ReportBuffer, ULONG ReportBufferLength) {
    if (!ReportBuffer || ReportBufferLength == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    uint8_t report_id = ((uint8_t*)ReportBuffer)[0];
    DWORD returned = 0;
    return call_device_ioctl(HidDeviceObject, LONGENE_IOCTL_HID_GET_INPUT,
                             &report_id, 1, ReportBuffer, ReportBufferLength,
                             &returned)
               ? TRUE
               : FALSE;
}

__declspec(dllexport) BOOLEAN WINAPI HidD_SetOutputReport(
    HANDLE HidDeviceObject, PVOID ReportBuffer, ULONG ReportBufferLength) {
    if (!ReportBuffer || ReportBufferLength == 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD returned = 0;
    return call_device_ioctl(HidDeviceObject, LONGENE_IOCTL_HID_SET_OUTPUT,
                             ReportBuffer, ReportBufferLength, NULL, 0,
                             &returned)
               ? TRUE
               : FALSE;
}

static BOOLEAN get_hid_string(HANDLE h, uint8_t kind, PVOID buf, ULONG len) {
    if (!buf || len < 2) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    char utf8[256] = {0};
    DWORD returned = 0;
    if (!call_device_ioctl(h, LONGENE_IOCTL_HID_GET_STRING, &kind, 1, utf8,
                           sizeof(utf8) - 1, &returned)) {
        return FALSE;
    }
    utf8[returned < sizeof(utf8) ? returned : sizeof(utf8) - 1] = '\0';
    int wchars = MultiByteToWideChar(CP_UTF8, 0, utf8, -1, (LPWSTR)buf,
                                     (int)(len / sizeof(WCHAR)));
    return wchars > 0 ? TRUE : FALSE;
}

__declspec(dllexport) BOOLEAN WINAPI HidD_GetManufacturerString(
    HANDLE HidDeviceObject, PVOID Buffer, ULONG BufferLength) {
    return get_hid_string(HidDeviceObject, 1, Buffer, BufferLength);
}

__declspec(dllexport) BOOLEAN WINAPI HidD_GetProductString(
    HANDLE HidDeviceObject, PVOID Buffer, ULONG BufferLength) {
    return get_hid_string(HidDeviceObject, 2, Buffer, BufferLength);
}

__declspec(dllexport) BOOLEAN WINAPI HidD_GetSerialNumberString(
    HANDLE HidDeviceObject, PVOID Buffer, ULONG BufferLength) {
    return get_hid_string(HidDeviceObject, 3, Buffer, BufferLength);
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst;
    (void)reason;
    (void)reserved;
    return TRUE;
}
