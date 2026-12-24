/* Longene-ng WinUSB Wine shim DLL (winusb_longene.dll / winusb.dll drop-in).
 * Implements standard WinUSB exports (WinUsb_Initialize, WinUsb_Free,
 * WinUsb_ControlTransfer, WinUsb_ReadPipe, WinUsb_WritePipe, WinUsb_ResetPipe,
 * WinUsb_QueryInterfaceSettings, WinUsb_QueryPipe) forwarding over DeviceIoControl
 * to the Longene-ng broker/driver stack using standardized WinUSB IOCTL codes. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define LONGENE_IOCTL_WINUSB_CONTROL   0x0022A000u
#define LONGENE_IOCTL_WINUSB_READ_PIPE 0x0022A004u
#define LONGENE_IOCTL_WINUSB_WRITE_PIPE 0x0022A008u
#define LONGENE_IOCTL_WINUSB_RESET_PIPE 0x0022A00Cu

#pragma pack(push, 1)
typedef struct _WINUSB_SETUP_PACKET {
    UCHAR RequestType;
    UCHAR Request;
    USHORT Value;
    USHORT Index;
    USHORT Length;
} WINUSB_SETUP_PACKET;

typedef struct _USB_INTERFACE_DESCRIPTOR {
    UCHAR bLength;
    UCHAR bDescriptorType;
    UCHAR bInterfaceNumber;
    UCHAR bAlternateSetting;
    UCHAR bNumEndpoints;
    UCHAR bInterfaceClass;
    UCHAR bInterfaceSubClass;
    UCHAR bInterfaceProtocol;
    UCHAR iInterface;
} USB_INTERFACE_DESCRIPTOR;

typedef struct _WINUSB_PIPE_INFORMATION {
    int PipeType;
    UCHAR PipeId;
    USHORT MaximumPacketSize;
    UCHAR Interval;
} WINUSB_PIPE_INFORMATION;
#pragma pack(pop)

typedef struct LongeneWinUsbHandle {
    HANDLE device_handle;
    UCHAR interface_num;
} LongeneWinUsbHandle;

__declspec(dllexport) BOOL WINAPI WinUsb_Initialize(HANDLE DeviceHandle,
                                                    void** InterfaceHandle) {
    if (!InterfaceHandle || DeviceHandle == INVALID_HANDLE_VALUE ||
        DeviceHandle == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    LongeneWinUsbHandle* h =
        (LongeneWinUsbHandle*)calloc(1, sizeof(LongeneWinUsbHandle));
    if (!h) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    h->device_handle = DeviceHandle;
    h->interface_num = 0;
    *InterfaceHandle = h;
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI WinUsb_Free(void* InterfaceHandle) {
    if (!InterfaceHandle) return FALSE;
    free(InterfaceHandle);
    return TRUE;
}

static BOOL call_device_ioctl(HANDLE h, DWORD code, LPVOID in, DWORD in_len,
                              LPVOID out, DWORD out_len, LPDWORD returned,
                              LPOVERLAPPED ov) {
    HMODULE lw = GetModuleHandleA("longene_wine.dll");
    if (!lw) lw = GetModuleHandleA("longene_wine32.dll");
    if (lw) {
        typedef BOOL(WINAPI* PFN_LongeneIoctl)(HANDLE, DWORD, LPVOID, DWORD,
                                               LPVOID, DWORD, LPDWORD);
        PFN_LongeneIoctl fn =
            (PFN_LongeneIoctl)(void*)GetProcAddress(lw, "LongeneDeviceIoControl");
        if (fn) return fn(h, code, in, in_len, out, out_len, returned);
    }
    return DeviceIoControl(h, code, in, in_len, out, out_len, returned, ov);
}

__declspec(dllexport) BOOL WINAPI WinUsb_ControlTransfer(
    void* InterfaceHandle, WINUSB_SETUP_PACKET SetupPacket, PUCHAR Buffer,
    ULONG BufferLength, PULONG LengthTransferred, LPOVERLAPPED Overlapped) {
    if (!InterfaceHandle) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    LongeneWinUsbHandle* h = (LongeneWinUsbHandle*)InterfaceHandle;
    size_t in_size = sizeof(WINUSB_SETUP_PACKET) +
                     ((SetupPacket.RequestType & 0x80) == 0 ? BufferLength : 0);
    uint8_t* in_buf = (uint8_t*)malloc(in_size);
    if (!in_buf) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    memcpy(in_buf, &SetupPacket, sizeof(WINUSB_SETUP_PACKET));
    if ((SetupPacket.RequestType & 0x80) == 0 && Buffer && BufferLength > 0)
        memcpy(in_buf + sizeof(WINUSB_SETUP_PACKET), Buffer, BufferLength);

    DWORD returned = 0;
    BOOL ok = call_device_ioctl(
        h->device_handle, LONGENE_IOCTL_WINUSB_CONTROL, in_buf, (DWORD)in_size,
        (SetupPacket.RequestType & 0x80) ? Buffer : NULL,
        (SetupPacket.RequestType & 0x80) ? BufferLength : 0, &returned,
        Overlapped);
    free(in_buf);
    if (LengthTransferred) {
        *LengthTransferred =
            (SetupPacket.RequestType & 0x80) ? returned : BufferLength;
    }
    return ok;
}

__declspec(dllexport) BOOL WINAPI WinUsb_ReadPipe(void* InterfaceHandle,
                                                  UCHAR PipeID, PUCHAR Buffer,
                                                  ULONG BufferLength,
                                                  PULONG LengthTransferred,
                                                  LPOVERLAPPED Overlapped) {
    if (!InterfaceHandle || !Buffer) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    LongeneWinUsbHandle* h = (LongeneWinUsbHandle*)InterfaceHandle;
    uint8_t req[5];
    req[0] = PipeID;
    memcpy(req + 1, &BufferLength, 4);
    DWORD returned = 0;
    BOOL ok = call_device_ioctl(h->device_handle, LONGENE_IOCTL_WINUSB_READ_PIPE,
                                req, sizeof(req), Buffer, BufferLength, &returned,
                                Overlapped);
    if (LengthTransferred) *LengthTransferred = returned;
    return ok;
}

__declspec(dllexport) BOOL WINAPI WinUsb_WritePipe(void* InterfaceHandle,
                                                   UCHAR PipeID, PUCHAR Buffer,
                                                   ULONG BufferLength,
                                                   PULONG LengthTransferred,
                                                   LPOVERLAPPED Overlapped) {
    if (!InterfaceHandle) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    LongeneWinUsbHandle* h = (LongeneWinUsbHandle*)InterfaceHandle;
    uint8_t* req = (uint8_t*)malloc(1 + BufferLength);
    if (!req) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    req[0] = PipeID;
    if (Buffer && BufferLength > 0) memcpy(req + 1, Buffer, BufferLength);
    DWORD returned = 0;
    BOOL ok = call_device_ioctl(h->device_handle, LONGENE_IOCTL_WINUSB_WRITE_PIPE,
                                req, 1 + BufferLength, NULL, 0, &returned,
                                Overlapped);
    free(req);
    if (LengthTransferred) *LengthTransferred = ok ? BufferLength : 0;
    return ok;
}

__declspec(dllexport) BOOL WINAPI WinUsb_ResetPipe(void* InterfaceHandle,
                                                   UCHAR PipeID) {
    if (!InterfaceHandle) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    LongeneWinUsbHandle* h = (LongeneWinUsbHandle*)InterfaceHandle;
    DWORD returned = 0;
    return call_device_ioctl(h->device_handle, LONGENE_IOCTL_WINUSB_RESET_PIPE,
                             &PipeID, 1, NULL, 0, &returned, NULL);
}

__declspec(dllexport) BOOL WINAPI WinUsb_QueryInterfaceSettings(
    void* InterfaceHandle, UCHAR AlternateInterfaceNumber,
    USB_INTERFACE_DESCRIPTOR* UsbAltInterfaceDescriptor) {
    if (!InterfaceHandle || !UsbAltInterfaceDescriptor) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    memset(UsbAltInterfaceDescriptor, 0, sizeof(*UsbAltInterfaceDescriptor));
    UsbAltInterfaceDescriptor->bLength = sizeof(*UsbAltInterfaceDescriptor);
    UsbAltInterfaceDescriptor->bDescriptorType = 4;
    UsbAltInterfaceDescriptor->bInterfaceNumber = 0;
    UsbAltInterfaceDescriptor->bAlternateSetting = AlternateInterfaceNumber;
    UsbAltInterfaceDescriptor->bNumEndpoints = 2;
    UsbAltInterfaceDescriptor->bInterfaceClass = 0xff;
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI WinUsb_QueryPipe(
    void* InterfaceHandle, UCHAR AlternateInterfaceNumber, UCHAR PipeIndex,
    WINUSB_PIPE_INFORMATION* PipeInformation) {
    (void)AlternateInterfaceNumber;
    if (!InterfaceHandle || !PipeInformation || PipeIndex >= 2) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    memset(PipeInformation, 0, sizeof(*PipeInformation));
    PipeInformation->PipeType = 2;  // UsbdPipeTypeBulk
    PipeInformation->PipeId = PipeIndex == 0 ? 0x81 : 0x01;
    PipeInformation->MaximumPacketSize = 64;
    return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst;
    (void)reason;
    (void)reserved;
    return TRUE;
}
