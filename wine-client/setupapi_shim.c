/* PlugWine / Longene-ng SetupAPI Wine shim DLL (setupapi_longene{,32}.dll).
 * Closes Wine's SetupDi device-interface discovery gap so Windows dongle and
 * industrial applications that call SetupDiGetClassDevs ->
 * SetupDiEnumDeviceInterfaces -> SetupDiGetDeviceInterfaceDetail -> CreateFile
 * automatically discover devices served by PlugWine / longened. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LONGENE_IPC_MAGIC   0x4c4f4e47u
#define LONGENE_IPC_VERSION 1u
#define LONGENE_MSG_ENUM_IF 5u
#define LONGENE_RESP_MSG    0x8000u

#define DIGCF_PRESENT         0x00000002u
#define DIGCF_ALLCLASSES      0x00000004u
#define DIGCF_DEVICEINTERFACE 0x00000010u

#define SPINT_ACTIVE 0x00000001u
#define SPDRP_DEVICEDESC 0x00000000u
#define SPDRP_HARDWAREID 0x00000001u

typedef void* HDEVINFO;

typedef struct _SP_DEVINFO_DATA {
    DWORD cbSize;
    GUID ClassGuid;
    DWORD DevInst;
    ULONG_PTR Reserved;
} SP_DEVINFO_DATA, *PSP_DEVINFO_DATA;

typedef struct _SP_DEVICE_INTERFACE_DATA {
    DWORD cbSize;
    GUID InterfaceClassGuid;
    DWORD Flags;
    ULONG_PTR Reserved;
} SP_DEVICE_INTERFACE_DATA, *PSP_DEVICE_INTERFACE_DATA;

typedef struct _SP_DEVICE_INTERFACE_DETAIL_DATA_A {
    DWORD cbSize;
    CHAR DevicePath[1];
} SP_DEVICE_INTERFACE_DETAIL_DATA_A, *PSP_DEVICE_INTERFACE_DETAIL_DATA_A;

typedef struct _SP_DEVICE_INTERFACE_DETAIL_DATA_W {
    DWORD cbSize;
    WCHAR DevicePath[1];
} SP_DEVICE_INTERFACE_DETAIL_DATA_W, *PSP_DEVICE_INTERFACE_DETAIL_DATA_W;

typedef struct PlugWineDeviceEntry {
    char path[260];
    char vidpid[16];
    char guid_str[64];
    char name[128];
    GUID guid;
} PlugWineDeviceEntry;

typedef struct PlugWineDevInfoSet {
    DWORD magic;
    PlugWineDeviceEntry* entries;
    DWORD count;
} PlugWineDevInfoSet;

#define PLUGWINE_DEVINFO_MAGIC 0x50574449u  /* "PWDI" */

static int parse_guid_str(const char* s, GUID* out) {
    unsigned int d1 = 0, d2 = 0, d3 = 0;
    unsigned int b[8] = {0};
    if (!s || !out) return 0;
    if (*s == '{') ++s;
    if (sscanf(s, "%8x-%4x-%4x-%2x%2x-%2x%2x%2x%2x%2x%2x",
               &d1, &d2, &d3, &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &b[6], &b[7]) != 11) {
        return 0;
    }
    out->Data1 = d1;
    out->Data2 = (unsigned short)d2;
    out->Data3 = (unsigned short)d3;
    for (int i = 0; i < 8; ++i) out->Data4[i] = (unsigned char)b[i];
    return 1;
}

static int guids_equal(const GUID* a, const GUID* b) {
    return a && b && memcmp(a, b, sizeof(GUID)) == 0;
}

static int send_all(SOCKET s, const uint8_t* buf, size_t len) {
    while (len > 0) {
        int n = send(s, (const char*)buf, (int)len, 0);
        if (n <= 0) return 0;
        buf += n;
        len -= (size_t)n;
    }
    return 1;
}

static int recv_all(SOCKET s, uint8_t* buf, size_t len) {
    while (len > 0) {
        int n = recv(s, (char*)buf, (int)len, 0);
        if (n <= 0) return 0;
        buf += n;
        len -= (size_t)n;
    }
    return 1;
}

static char* query_broker_interfaces(void) {
    char host_port[128] = {0};
    if (!GetEnvironmentVariableA("LONGENE_BROKER_TCP", host_port, sizeof(host_port)))
        return NULL;
    char* colon = strchr(host_port, ':');
    if (!colon) return NULL;
    *colon = '\0';
    int port = atoi(colon + 1);
    if (port <= 0 || port > 65535) return NULL;

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return NULL;

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        WSACleanup();
        return NULL;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    addr.sin_addr.s_addr = inet_addr(host_port);
    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        closesocket(s);
        WSACleanup();
        return NULL;
    }

    uint8_t hdr[20];
    uint32_t magic = LONGENE_IPC_MAGIC;
    uint16_t ver = LONGENE_IPC_VERSION;
    uint16_t type = LONGENE_MSG_ENUM_IF;
    uint32_t req_id = 1;
    uint32_t code = 0;
    uint32_t plen = 0;
    memcpy(hdr + 0, &magic, 4);
    memcpy(hdr + 4, &ver, 2);
    memcpy(hdr + 6, &type, 2);
    memcpy(hdr + 8, &req_id, 4);
    memcpy(hdr + 12, &code, 4);
    memcpy(hdr + 16, &plen, 4);

    char* result = NULL;
    if (send_all(s, hdr, sizeof(hdr)) && recv_all(s, hdr, sizeof(hdr))) {
        uint16_t rtype = 0;
        uint32_t rlen = 0;
        memcpy(&rtype, hdr + 6, 2);
        memcpy(&rlen, hdr + 16, 4);
        if (rlen > 0 && rlen < 1024u * 1024u) {
            uint8_t* body = (uint8_t*)malloc(rlen + 1);
            if (body) {
                if (recv_all(s, body, rlen)) {
                    body[rlen] = '\0';
                    if (rtype == LONGENE_RESP_MSG && rlen >= 4) {
                        uint32_t dlen = 0;
                        memcpy(&dlen, body, 4);
                        if (4u + dlen <= rlen) {
                            result = (char*)malloc(dlen + 1);
                            if (result) {
                                memcpy(result, body + 4, dlen);
                                result[dlen] = '\0';
                            }
                        }
                    } else {
                        result = (char*)body;
                        body = NULL;
                    }
                }
                if (body) free(body);
            }
        }
    }
    closesocket(s);
    WSACleanup();
    return result;
}

static PlugWineDevInfoSet* build_set(const GUID* filter_guid, DWORD flags) {
    PlugWineDevInfoSet* set = (PlugWineDevInfoSet*)calloc(1, sizeof(PlugWineDevInfoSet));
    if (!set) return NULL;
    set->magic = PLUGWINE_DEVINFO_MAGIC;

    char* raw = query_broker_interfaces();
    if (!raw) return set;

    DWORD cap = 8;
    set->entries = (PlugWineDeviceEntry*)calloc(cap, sizeof(PlugWineDeviceEntry));
    if (!set->entries) {
        free(raw);
        return set;
    }

    char* p = raw;
    while (*p) {
        char* nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        char* f1 = strchr(p, '|');
        char* f2 = f1 ? strchr(f1 + 1, '|') : NULL;
        char* f3 = f2 ? strchr(f2 + 1, '|') : NULL;
        if (f1 && f2 && f3) {
            *f1 = '\0';
            *f2 = '\0';
            *f3 = '\0';
            GUID g;
            memset(&g, 0, sizeof(g));
            parse_guid_str(f2 + 1, &g);
            int match = (!filter_guid || (flags & DIGCF_ALLCLASSES) ||
                         guids_equal(filter_guid, &g));
            if (match) {
                if (set->count >= cap) {
                    cap *= 2;
                    PlugWineDeviceEntry* grown = (PlugWineDeviceEntry*)realloc(
                        set->entries, cap * sizeof(PlugWineDeviceEntry));
                    if (!grown) break;
                    set->entries = grown;
                }
                PlugWineDeviceEntry* e = &set->entries[set->count++];
                memset(e, 0, sizeof(*e));
                snprintf(e->path, sizeof(e->path), "%s", p);
                snprintf(e->vidpid, sizeof(e->vidpid), "%s", f1 + 1);
                snprintf(e->guid_str, sizeof(e->guid_str), "%s", f2 + 1);
                snprintf(e->name, sizeof(e->name), "%s", f3 + 1);
                e->guid = g;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(raw);
    return set;
}

__declspec(dllexport) HDEVINFO WINAPI SetupDiGetClassDevsA(
    const GUID* ClassGuid, PCSTR Enumerator, HWND hwndParent, DWORD Flags) {
    (void)Enumerator;
    (void)hwndParent;
    PlugWineDevInfoSet* set = build_set(ClassGuid, Flags);
    if (!set) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return INVALID_HANDLE_VALUE;
    }
    SetLastError(ERROR_SUCCESS);
    return (HDEVINFO)set;
}

__declspec(dllexport) HDEVINFO WINAPI SetupDiGetClassDevsW(
    const GUID* ClassGuid, PCWSTR Enumerator, HWND hwndParent, DWORD Flags) {
    (void)Enumerator;
    (void)hwndParent;
    return SetupDiGetClassDevsA(ClassGuid, NULL, hwndParent, Flags);
}

__declspec(dllexport) BOOL WINAPI SetupDiDestroyDeviceInfoList(HDEVINFO DeviceInfoSet) {
    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE) return FALSE;
    PlugWineDevInfoSet* set = (PlugWineDevInfoSet*)DeviceInfoSet;
    if (set->magic != PLUGWINE_DEVINFO_MAGIC) return FALSE;
    set->magic = 0;
    free(set->entries);
    free(set);
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI SetupDiEnumDeviceInfo(
    HDEVINFO DeviceInfoSet, DWORD MemberIndex, PSP_DEVINFO_DATA DeviceInfoData) {
    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE || !DeviceInfoData) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PlugWineDevInfoSet* set = (PlugWineDevInfoSet*)DeviceInfoSet;
    if (set->magic != PLUGWINE_DEVINFO_MAGIC || MemberIndex >= set->count) {
        SetLastError(ERROR_NO_MORE_ITEMS);
        return FALSE;
    }
    DeviceInfoData->ClassGuid = set->entries[MemberIndex].guid;
    DeviceInfoData->DevInst = MemberIndex + 1;
    DeviceInfoData->Reserved = (ULONG_PTR)MemberIndex;
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI SetupDiEnumDeviceInterfaces(
    HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData,
    const GUID* InterfaceClassGuid, DWORD MemberIndex,
    PSP_DEVICE_INTERFACE_DATA DeviceInterfaceData) {
    (void)DeviceInfoData;
    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE ||
        !DeviceInterfaceData) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PlugWineDevInfoSet* set = (PlugWineDevInfoSet*)DeviceInfoSet;
    if (set->magic != PLUGWINE_DEVINFO_MAGIC) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    DWORD seen = 0;
    for (DWORD i = 0; i < set->count; ++i) {
        if (InterfaceClassGuid && !guids_equal(InterfaceClassGuid, &set->entries[i].guid))
            continue;
        if (seen == MemberIndex) {
            DeviceInterfaceData->InterfaceClassGuid = set->entries[i].guid;
            DeviceInterfaceData->Flags = SPINT_ACTIVE;
            DeviceInterfaceData->Reserved = (ULONG_PTR)i;
            SetLastError(ERROR_SUCCESS);
            return TRUE;
        }
        ++seen;
    }
    SetLastError(ERROR_NO_MORE_ITEMS);
    return FALSE;
}

__declspec(dllexport) BOOL WINAPI SetupDiGetDeviceInterfaceDetailA(
    HDEVINFO DeviceInfoSet, PSP_DEVICE_INTERFACE_DATA DeviceInterfaceData,
    PSP_DEVICE_INTERFACE_DETAIL_DATA_A DeviceInterfaceDetailData,
    DWORD DeviceInterfaceDetailDataSize, PDWORD RequiredSize,
    PSP_DEVINFO_DATA DeviceInfoData) {
    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE ||
        !DeviceInterfaceData) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PlugWineDevInfoSet* set = (PlugWineDevInfoSet*)DeviceInfoSet;
    DWORD idx = (DWORD)DeviceInterfaceData->Reserved;
    if (set->magic != PLUGWINE_DEVINFO_MAGIC || idx >= set->count) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const PlugWineDeviceEntry* e = &set->entries[idx];
    DWORD needed = (DWORD)(sizeof(DWORD) + strlen(e->path) + 1);
    if (RequiredSize) *RequiredSize = needed;
    if (DeviceInfoData) {
        DeviceInfoData->ClassGuid = e->guid;
        DeviceInfoData->DevInst = idx + 1;
        DeviceInfoData->Reserved = (ULONG_PTR)idx;
    }
    if (!DeviceInterfaceDetailData || DeviceInterfaceDetailDataSize < needed) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memcpy(DeviceInterfaceDetailData->DevicePath, e->path, strlen(e->path) + 1);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI SetupDiGetDeviceInterfaceDetailW(
    HDEVINFO DeviceInfoSet, PSP_DEVICE_INTERFACE_DATA DeviceInterfaceData,
    PSP_DEVICE_INTERFACE_DETAIL_DATA_W DeviceInterfaceDetailData,
    DWORD DeviceInterfaceDetailDataSize, PDWORD RequiredSize,
    PSP_DEVINFO_DATA DeviceInfoData) {
    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE ||
        !DeviceInterfaceData) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PlugWineDevInfoSet* set = (PlugWineDevInfoSet*)DeviceInfoSet;
    DWORD idx = (DWORD)DeviceInterfaceData->Reserved;
    if (set->magic != PLUGWINE_DEVINFO_MAGIC || idx >= set->count) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const PlugWineDeviceEntry* e = &set->entries[idx];
    size_t n = strlen(e->path);
    DWORD needed = (DWORD)(sizeof(DWORD) + (n + 1) * sizeof(WCHAR));
    if (RequiredSize) *RequiredSize = needed;
    if (DeviceInfoData) {
        DeviceInfoData->ClassGuid = e->guid;
        DeviceInfoData->DevInst = idx + 1;
        DeviceInfoData->Reserved = (ULONG_PTR)idx;
    }
    if (!DeviceInterfaceDetailData || DeviceInterfaceDetailDataSize < needed) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    for (size_t i = 0; i <= n; ++i)
        DeviceInterfaceDetailData->DevicePath[i] = (WCHAR)(unsigned char)e->path[i];
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI SetupDiGetDeviceRegistryPropertyA(
    HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData, DWORD Property,
    PDWORD PropertyRegDataType, PBYTE PropertyBuffer, DWORD PropertyBufferSize,
    PDWORD RequiredSize) {
    if (!DeviceInfoSet || DeviceInfoSet == INVALID_HANDLE_VALUE || !DeviceInfoData) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    PlugWineDevInfoSet* set = (PlugWineDevInfoSet*)DeviceInfoSet;
    DWORD idx = (DWORD)DeviceInfoData->Reserved;
    if (set->magic != PLUGWINE_DEVINFO_MAGIC || idx >= set->count) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    const PlugWineDeviceEntry* e = &set->entries[idx];
    char buf[256] = {0};
    DWORD reg_type = REG_SZ;
    DWORD bytes = 0;
    if (Property == SPDRP_HARDWAREID) {
        char vid[8] = "0000", pid[8] = "0000";
        if (strlen(e->vidpid) >= 9) {
            memcpy(vid, e->vidpid, 4); vid[4] = '\0';
            memcpy(pid, e->vidpid + 5, 4); pid[4] = '\0';
        }
        snprintf(buf, sizeof(buf) - 1, "USB\\VID_%s&PID_%s", vid, pid);
        reg_type = REG_MULTI_SZ;
        bytes = (DWORD)(strlen(buf) + 2);
    } else {
        snprintf(buf, sizeof(buf), "%s", e->name);
        reg_type = REG_SZ;
        bytes = (DWORD)(strlen(buf) + 1);
    }
    if (PropertyRegDataType) *PropertyRegDataType = reg_type;
    if (RequiredSize) *RequiredSize = bytes;
    if (!PropertyBuffer || PropertyBufferSize < bytes) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memcpy(PropertyBuffer, buf, bytes);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

__declspec(dllexport) BOOL WINAPI SetupDiGetDeviceRegistryPropertyW(
    HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData, DWORD Property,
    PDWORD PropertyRegDataType, PBYTE PropertyBuffer, DWORD PropertyBufferSize,
    PDWORD RequiredSize) {
    char tmp[256] = {0};
    DWORD abytes = 0;
    if (!SetupDiGetDeviceRegistryPropertyA(DeviceInfoSet, DeviceInfoData, Property,
                                           PropertyRegDataType, (PBYTE)tmp,
                                           sizeof(tmp), &abytes)) {
        return FALSE;
    }
    DWORD wbytes = abytes * sizeof(WCHAR);
    if (RequiredSize) *RequiredSize = wbytes;
    if (!PropertyBuffer || PropertyBufferSize < wbytes) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    WCHAR* wout = (WCHAR*)PropertyBuffer;
    for (DWORD i = 0; i < abytes; ++i) wout[i] = (WCHAR)(unsigned char)tmp[i];
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst;
    (void)reason;
    (void)reserved;
    return TRUE;
}
