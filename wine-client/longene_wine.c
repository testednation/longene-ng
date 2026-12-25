/* Longene-ng Wine-side client DLL (longene_wine.dll).
 * Compiled as a standard 64-bit Windows PE DLL with mingw-w64.
 *
 * When injected into a Windows application under Wine (by longene_launcher.exe
 * via `longenectl run`), installs IAT hooks for CreateFileW/CreateFileA,
 * DeviceIoControl, and CloseHandle. Any `\\.\...` device path recognized by
 * longened is transparently routed over the binary-safe Longene-ng IPC framing
 * (via the localhost loopback bridge set in LONGENE_BROKER_TCP).
 * Normal files, pipes, and non-Longene devices fall through untouched. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LONGENE_MAGIC 0x4c4f4e47u
#define LONGENE_IPC_VERSION 1
#define MSG_OPEN 1
#define MSG_IOCTL 2
#define MSG_CLOSE 3
#define RESP_WITH_MESSAGE 0x8000u

#define MAX_HANDLES 64
#define HANDLE_TAG_BASE ((uintptr_t)0x4c4e0000u)

typedef HANDLE(WINAPI* PFN_CreateFileW)(LPCWSTR, DWORD, DWORD,
                                        LPSECURITY_ATTRIBUTES, DWORD, DWORD,
                                        HANDLE);
typedef HANDLE(WINAPI* PFN_CreateFileA)(LPCSTR, DWORD, DWORD,
                                        LPSECURITY_ATTRIBUTES, DWORD, DWORD,
                                        HANDLE);
typedef BOOL(WINAPI* PFN_DeviceIoControl)(HANDLE, DWORD, LPVOID, DWORD, LPVOID,
                                          DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL(WINAPI* PFN_CloseHandle)(HANDLE);

static PFN_CreateFileW g_real_CreateFileW = NULL;
static PFN_CreateFileA g_real_CreateFileA = NULL;
static PFN_DeviceIoControl g_real_DeviceIoControl = NULL;
static PFN_CloseHandle g_real_CloseHandle = NULL;

static CRITICAL_SECTION g_lock;
static int g_lock_init = 0;
static SOCKET g_sock = INVALID_SOCKET;
static int g_wsa_init = 0;
static uint32_t g_next_req = 1;
static int g_handle_used[MAX_HANDLES];

static void put_u16(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
static uint16_t get_u16(const uint8_t* p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}
static void put_u32(uint8_t* p, uint32_t v) { memcpy(p, &v, 4); }
static uint32_t get_u32(const uint8_t* p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static int send_all(SOCKET s, const void* buf, size_t len) {
    const char* p = (const char*)buf;
    while (len > 0) {
        int n = send(s, p, (int)len, 0);
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int recv_all(SOCKET s, void* buf, size_t len) {
    char* p = (char*)buf;
    while (len > 0) {
        int n = recv(s, p, (int)len, 0);
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int drain_bytes(SOCKET s, size_t n) {
    uint8_t sink[256];
    while (n > 0) {
        size_t chunk = n < sizeof(sink) ? n : sizeof(sink);
        if (recv_all(s, sink, chunk) != 0) return -1;
        n -= chunk;
    }
    return 0;
}

static int ensure_connected_locked(void) {
    if (g_sock != INVALID_SOCKET) return 0;
    char endpoint[128] = {0};
    DWORD n = GetEnvironmentVariableA("LONGENE_BROKER_TCP", endpoint,
                                      sizeof(endpoint));
    if (n == 0 || n >= sizeof(endpoint)) return -1;
    char* colon = strchr(endpoint, ':');
    if (!colon) return -1;
    *colon = '\0';
    int port = atoi(colon + 1);
    if (port <= 0 || port > 65535) return -1;

    if (!g_wsa_init) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
        g_wsa_init = 1;
    }
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = inet_addr(endpoint);
    if (connect(s, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        closesocket(s);
        return -1;
    }
    g_sock = s;
    return 0;
}

static long transact_locked(uint16_t type, uint32_t ioctl_code,
                            const void* payload, uint32_t payload_len,
                            void* out, DWORD out_len, DWORD* bytes_returned) {
    if (ensure_connected_locked() != 0) return -1;
    uint8_t header[20];
    put_u32(header, LONGENE_MAGIC);
    put_u16(header + 4, LONGENE_IPC_VERSION);
    put_u16(header + 6, type);
    put_u32(header + 8, g_next_req++);
    put_u32(header + 12, ioctl_code);
    put_u32(header + 16, payload_len);
    if (send_all(g_sock, header, sizeof(header)) != 0 ||
        (payload_len > 0 && send_all(g_sock, payload, payload_len) != 0)) {
        closesocket(g_sock);
        g_sock = INVALID_SOCKET;
        return -1;
    }
    uint8_t resp[20];
    if (recv_all(g_sock, resp, sizeof(resp)) != 0 ||
        get_u32(resp) != LONGENE_MAGIC) {
        closesocket(g_sock);
        g_sock = INVALID_SOCKET;
        return -1;
    }
    uint16_t resp_type = get_u16(resp + 6);
    long status = (long)(int32_t)get_u32(resp + 12);
    uint32_t resp_len = get_u32(resp + 16);
    if (resp_len > 16u * 1024 * 1024) {
        closesocket(g_sock);
        g_sock = INVALID_SOCKET;
        return -1;
    }
    uint32_t data_len = resp_len;
    uint32_t trailing = 0;
    if (resp_type == RESP_WITH_MESSAGE) {
        if (resp_len < 4) return -1;
        uint8_t lb[4];
        if (recv_all(g_sock, lb, 4) != 0) return -1;
        data_len = get_u32(lb);
        if (4u + data_len > resp_len) return -1;
        trailing = resp_len - 4u - data_len;
    }
    uint32_t to_copy = data_len;
    if (!out) to_copy = 0;
    else if (to_copy > out_len) to_copy = out_len;
    if (to_copy > 0 && recv_all(g_sock, out, to_copy) != 0) return -1;
    if (data_len > to_copy && drain_bytes(g_sock, data_len - to_copy) != 0)
        return -1;
    if (trailing > 0 && drain_bytes(g_sock, trailing) != 0) return -1;
    if (bytes_returned) *bytes_returned = to_copy;
    return status;
}

static int is_device_path_a(const char* path) {
    if (!path) return 0;
    return (path[0] == '\\' && path[1] == '\\' &&
            (path[2] == '.' || path[2] == '?') && path[3] == '\\');
}

static int handle_to_slot(HANDLE h) {
    uintptr_t v = (uintptr_t)h;
    if (v <= HANDLE_TAG_BASE || v >= HANDLE_TAG_BASE + MAX_HANDLES + 1)
        return -1;
    int slot = (int)(v - HANDLE_TAG_BASE - 1);
    return g_handle_used[slot] ? slot : -1;
}

static HANDLE try_open_longene_device(const char* utf8_path) {
    EnterCriticalSection(&g_lock);
    long st = transact_locked(MSG_OPEN, 0, utf8_path,
                              (uint32_t)strlen(utf8_path), NULL, 0, NULL);
    HANDLE result = INVALID_HANDLE_VALUE;
    if (st == 0) {
        for (int i = 0; i < MAX_HANDLES; ++i) {
            if (!g_handle_used[i]) {
                g_handle_used[i] = 1;
                result = (HANDLE)(HANDLE_TAG_BASE + (uintptr_t)i + 1);
                break;
            }
        }
    }
    LeaveCriticalSection(&g_lock);
    return result;
}

static HANDLE WINAPI hook_CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess,
                                      DWORD dwShareMode,
                                      LPSECURITY_ATTRIBUTES lpSec,
                                      DWORD dwCreationDisposition,
                                      DWORD dwFlagsAndAttributes,
                                      HANDLE hTemplateFile) {
    if (lpFileName && lpFileName[0] == L'\\' && lpFileName[1] == L'\\' &&
        (lpFileName[2] == L'.' || lpFileName[2] == L'?') &&
        lpFileName[3] == L'\\') {
        char utf8[512];
        int n = WideCharToMultiByte(CP_UTF8, 0, lpFileName, -1, utf8,
                                    sizeof(utf8), NULL, NULL);
        if (n > 0) {
            HANDLE lh = try_open_longene_device(utf8);
            if (lh != INVALID_HANDLE_VALUE) {
                SetLastError(ERROR_SUCCESS);
                return lh;
            }
        }
    }
    return g_real_CreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSec,
                              dwCreationDisposition, dwFlagsAndAttributes,
                              hTemplateFile);
}

static HANDLE WINAPI hook_CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess,
                                      DWORD dwShareMode,
                                      LPSECURITY_ATTRIBUTES lpSec,
                                      DWORD dwCreationDisposition,
                                      DWORD dwFlagsAndAttributes,
                                      HANDLE hTemplateFile) {
    if (is_device_path_a(lpFileName)) {
        HANDLE lh = try_open_longene_device(lpFileName);
        if (lh != INVALID_HANDLE_VALUE) {
            SetLastError(ERROR_SUCCESS);
            return lh;
        }
    }
    return g_real_CreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSec,
                              dwCreationDisposition, dwFlagsAndAttributes,
                              hTemplateFile);
}

static BOOL WINAPI hook_DeviceIoControl(HANDLE hDevice, DWORD dwIoControlCode,
                                        LPVOID lpInBuffer, DWORD nInBufferSize,
                                        LPVOID lpOutBuffer,
                                        DWORD nOutBufferSize,
                                        LPDWORD lpBytesReturned,
                                        LPOVERLAPPED lpOverlapped) {
    int slot = handle_to_slot(hDevice);
    if (slot < 0) {
        return g_real_DeviceIoControl(hDevice, dwIoControlCode, lpInBuffer,
                                      nInBufferSize, lpOutBuffer,
                                      nOutBufferSize, lpBytesReturned,
                                      lpOverlapped);
    }
    DWORD returned = 0;
    EnterCriticalSection(&g_lock);
    long st = transact_locked(MSG_IOCTL, dwIoControlCode, lpInBuffer,
                              nInBufferSize, lpOutBuffer, nOutBufferSize,
                              &returned);
    LeaveCriticalSection(&g_lock);
    if (lpBytesReturned) *lpBytesReturned = returned;
    if (st == 0) {
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
}

static BOOL WINAPI hook_CloseHandle(HANDLE hObject) {
    int slot = handle_to_slot(hObject);
    if (slot < 0) return g_real_CloseHandle(hObject);
    EnterCriticalSection(&g_lock);
    g_handle_used[slot] = 0;
    transact_locked(MSG_CLOSE, (uint32_t)(slot + 1), NULL, 0, NULL, 0, NULL);
    LeaveCriticalSection(&g_lock);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

typedef HMODULE(WINAPI* PFN_LoadLibraryA)(LPCSTR);
typedef HMODULE(WINAPI* PFN_LoadLibraryW)(LPCWSTR);

static PFN_LoadLibraryA g_real_LoadLibraryA = NULL;
static PFN_LoadLibraryW g_real_LoadLibraryW = NULL;
static HMODULE g_setupapi_shim = NULL;

static HMODULE get_setupapi_shim(void) {
    if (g_setupapi_shim) return g_setupapi_shim;
    char path[512] = {0};
    DWORD n = GetEnvironmentVariableA("PLUGWINE_SETUPAPI_DLL", path, sizeof(path));
    if (n > 0 && n < sizeof(path) && g_real_LoadLibraryA)
        g_setupapi_shim = g_real_LoadLibraryA(path);
    return g_setupapi_shim;
}

static HMODULE WINAPI hook_LoadLibraryA(LPCSTR lpLibFileName) {
    if (lpLibFileName && (_stricmp(lpLibFileName, "setupapi.dll") == 0 ||
                          _stricmp(lpLibFileName, "setupapi") == 0)) {
        HMODULE s = get_setupapi_shim();
        if (s) return s;
    }
    return g_real_LoadLibraryA(lpLibFileName);
}

static HMODULE WINAPI hook_LoadLibraryW(LPCWSTR lpLibFileName) {
    if (lpLibFileName && (_wcsicmp(lpLibFileName, L"setupapi.dll") == 0 ||
                          _wcsicmp(lpLibFileName, L"setupapi") == 0)) {
        HMODULE s = get_setupapi_shim();
        if (s) return s;
    }
    return g_real_LoadLibraryW(lpLibFileName);
}

static int patch_module_iat(HMODULE mod) {
    if (!mod) return 0;
    uint8_t* base = (uint8_t*)mod;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    IMAGE_DATA_DIRECTORY imp_dir =
        nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!imp_dir.VirtualAddress) return 0;

    int patched = 0;
    IMAGE_IMPORT_DESCRIPTOR* desc =
        (IMAGE_IMPORT_DESCRIPTOR*)(base + imp_dir.VirtualAddress);
    for (; desc->Name; ++desc) {
        const char* dll = (const char*)(base + desc->Name);
        int is_setupapi = (_stricmp(dll, "setupapi.dll") == 0);
        int is_kernel =
            (_stricmp(dll, "kernel32.dll") == 0 ||
             _stricmp(dll, "kernelbase.dll") == 0 ||
             _strnicmp(dll, "api-ms-win-core-file-", 21) == 0 ||
             _strnicmp(dll, "api-ms-win-core-io-", 19) == 0 ||
             _strnicmp(dll, "api-ms-win-core-handle-", 23) == 0 ||
             _strnicmp(dll, "api-ms-win-core-libraryloader-", 30) == 0);
        if (!is_kernel && !is_setupapi) continue;
        HMODULE setup_mod = is_setupapi ? get_setupapi_shim() : NULL;
        IMAGE_THUNK_DATA* orig =
            (IMAGE_THUNK_DATA*)(base + (desc->OriginalFirstThunk
                                            ? desc->OriginalFirstThunk
                                            : desc->FirstThunk));
        IMAGE_THUNK_DATA* iat = (IMAGE_THUNK_DATA*)(base + desc->FirstThunk);
        for (; orig->u1.AddressOfData; ++orig, ++iat) {
            if (IMAGE_SNAP_BY_ORDINAL(orig->u1.Ordinal)) continue;
            IMAGE_IMPORT_BY_NAME* ibn =
                (IMAGE_IMPORT_BY_NAME*)(base + orig->u1.AddressOfData);
            const char* fn = (const char*)ibn->Name;
            void* replacement = NULL;
            if (is_kernel) {
                if (strcmp(fn, "CreateFileW") == 0) replacement = (void*)hook_CreateFileW;
                else if (strcmp(fn, "CreateFileA") == 0) replacement = (void*)hook_CreateFileA;
                else if (strcmp(fn, "DeviceIoControl") == 0) replacement = (void*)hook_DeviceIoControl;
                else if (strcmp(fn, "CloseHandle") == 0) replacement = (void*)hook_CloseHandle;
                else if (strcmp(fn, "LoadLibraryA") == 0) replacement = (void*)hook_LoadLibraryA;
                else if (strcmp(fn, "LoadLibraryW") == 0) replacement = (void*)hook_LoadLibraryW;
            } else if (is_setupapi && setup_mod) {
                replacement = (void*)GetProcAddress(setup_mod, fn);
            }
            if (!replacement) continue;
            DWORD old_prot = 0;
            if (VirtualProtect(&iat->u1.Function, sizeof(void*),
                               PAGE_READWRITE, &old_prot)) {
                iat->u1.Function = (ULONG_PTR)replacement;
                VirtualProtect(&iat->u1.Function, sizeof(void*), old_prot,
                               &old_prot);
                ++patched;
            }
        }
    }
    return patched;
}

__declspec(dllexport) int WINAPI LongeneInstallHooks(void) {
    return patch_module_iat(GetModuleHandleW(NULL));
}

__declspec(dllexport) HANDLE WINAPI LongeneOpenDeviceA(const char* path) {
    return try_open_longene_device(path);
}

__declspec(dllexport) BOOL WINAPI LongeneDeviceIoControl(
    HANDLE h, DWORD code, LPVOID in, DWORD in_len, LPVOID out, DWORD out_len,
    LPDWORD returned) {
    return hook_DeviceIoControl(h, code, in, in_len, out, out_len, returned,
                                NULL);
}

__declspec(dllexport) BOOL WINAPI LongeneCloseDevice(HANDLE h) {
    return hook_CloseHandle(h);
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        InitializeCriticalSection(&g_lock);
        g_lock_init = 1;
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32) {
            g_real_CreateFileW =
                (PFN_CreateFileW)(void*)GetProcAddress(k32, "CreateFileW");
            g_real_CreateFileA =
                (PFN_CreateFileA)(void*)GetProcAddress(k32, "CreateFileA");
            g_real_DeviceIoControl =
                (PFN_DeviceIoControl)(void*)GetProcAddress(k32, "DeviceIoControl");
            g_real_CloseHandle =
                (PFN_CloseHandle)(void*)GetProcAddress(k32, "CloseHandle");
            g_real_LoadLibraryA =
                (PFN_LoadLibraryA)(void*)GetProcAddress(k32, "LoadLibraryA");
            g_real_LoadLibraryW =
                (PFN_LoadLibraryW)(void*)GetProcAddress(k32, "LoadLibraryW");
        }
        patch_module_iat(GetModuleHandleW(NULL));
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_sock != INVALID_SOCKET) {
            closesocket(g_sock);
            g_sock = INVALID_SOCKET;
        }
        if (g_wsa_init) WSACleanup();
        if (g_lock_init) DeleteCriticalSection(&g_lock);
    }
    return TRUE;
}
