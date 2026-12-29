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
#include <tlhelp32.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "subsys_shim.h"

#define LONGENE_MAGIC 0x4c4f4e47u
#define LONGENE_IPC_VERSION 1
#define MSG_OPEN 1
#define MSG_IOCTL 2
#define MSG_CLOSE 3
#define MSG_READ 6
#define MSG_WRITE 7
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
typedef BOOL(WINAPI* PFN_ReadFile)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL(WINAPI* PFN_WriteFile)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL(WINAPI* PFN_CancelIo)(HANDLE);
typedef BOOL(WINAPI* PFN_CancelIoEx)(HANDLE, LPOVERLAPPED);
typedef BOOL(WINAPI* PFN_GetOverlappedResult)(HANDLE, LPOVERLAPPED, LPDWORD, BOOL);
typedef BOOL(WINAPI* PFN_CloseHandle)(HANDLE);
typedef HMODULE(WINAPI* PFN_LoadLibraryA)(LPCSTR);
typedef HMODULE(WINAPI* PFN_LoadLibraryW)(LPCWSTR);
typedef HMODULE(WINAPI* PFN_LoadLibraryExA)(LPCSTR, HANDLE, DWORD);
typedef HMODULE(WINAPI* PFN_LoadLibraryExW)(LPCWSTR, HANDLE, DWORD);
typedef FARPROC(WINAPI* PFN_GetProcAddress)(HMODULE, LPCSTR);
typedef BOOL(WINAPI* PFN_CreateProcessA)(LPCSTR, LPSTR, LPSECURITY_ATTRIBUTES,
                                         LPSECURITY_ATTRIBUTES, BOOL, DWORD,
                                         LPVOID, LPCSTR, LPSTARTUPINFOA,
                                         LPPROCESS_INFORMATION);
typedef BOOL(WINAPI* PFN_CreateProcessW)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES,
                                         LPSECURITY_ATTRIBUTES, BOOL, DWORD,
                                         LPVOID, LPCWSTR, LPSTARTUPINFOW,
                                         LPPROCESS_INFORMATION);

static PFN_CreateFileW g_real_CreateFileW = NULL;
static PFN_CreateFileA g_real_CreateFileA = NULL;
static PFN_DeviceIoControl g_real_DeviceIoControl = NULL;
static PFN_ReadFile g_real_ReadFile = NULL;
static PFN_WriteFile g_real_WriteFile = NULL;
static PFN_CancelIo g_real_CancelIo = NULL;
static PFN_CancelIoEx g_real_CancelIoEx = NULL;
static PFN_GetOverlappedResult g_real_GetOverlappedResult = NULL;
static PFN_CloseHandle g_real_CloseHandle = NULL;
static PFN_LoadLibraryA g_real_LoadLibraryA = NULL;
static PFN_LoadLibraryW g_real_LoadLibraryW = NULL;
static PFN_LoadLibraryExA g_real_LoadLibraryExA = NULL;
static PFN_LoadLibraryExW g_real_LoadLibraryExW = NULL;
static PFN_GetProcAddress g_real_GetProcAddress = NULL;
static PFN_CreateProcessA g_real_CreateProcessA = NULL;
static PFN_CreateProcessW g_real_CreateProcessW = NULL;
static HMODULE g_setupapi_shim = NULL;
static HMODULE g_winscard_shim = NULL;
static HMODULE g_self_module = NULL;

static CRITICAL_SECTION g_lock;
static int g_lock_init = 0;
static SOCKET g_sock = INVALID_SOCKET;
static int g_wsa_init = 0;
static uint32_t g_next_req = 1;
static int g_handle_used[MAX_HANDLES];
static DWORD g_last_bytes[MAX_HANDLES];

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

static void complete_overlapped(LPOVERLAPPED ov, DWORD bytes) {
    if (!ov) return;
    ov->Internal = 0;
    ov->InternalHigh = bytes;
    if (ov->hEvent) SetEvent(ov->hEvent);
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
                g_last_bytes[i] = 0;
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
    g_last_bytes[slot] = returned;
    LeaveCriticalSection(&g_lock);
    if (lpBytesReturned) *lpBytesReturned = returned;
    complete_overlapped(lpOverlapped, returned);
    if (st == 0) {
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
}

static BOOL WINAPI hook_ReadFile(HANDLE hFile, LPVOID lpBuffer,
                                 DWORD nNumberOfBytesToRead,
                                 LPDWORD lpNumberOfBytesRead,
                                 LPOVERLAPPED lpOverlapped) {
    int slot = handle_to_slot(hFile);
    if (slot < 0) {
        return g_real_ReadFile(hFile, lpBuffer, nNumberOfBytesToRead,
                               lpNumberOfBytesRead, lpOverlapped);
    }
    DWORD got = 0;
    EnterCriticalSection(&g_lock);
    long st = transact_locked(MSG_READ, nNumberOfBytesToRead, NULL, 0,
                              lpBuffer, nNumberOfBytesToRead, &got);
    g_last_bytes[slot] = got;
    LeaveCriticalSection(&g_lock);
    if (lpNumberOfBytesRead) *lpNumberOfBytesRead = got;
    complete_overlapped(lpOverlapped, got);
    if (st == 0) {
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
}

static BOOL WINAPI hook_WriteFile(HANDLE hFile, LPCVOID lpBuffer,
                                  DWORD nNumberOfBytesToWrite,
                                  LPDWORD lpNumberOfBytesWritten,
                                  LPOVERLAPPED lpOverlapped) {
    int slot = handle_to_slot(hFile);
    if (slot < 0) {
        return g_real_WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite,
                                lpNumberOfBytesWritten, lpOverlapped);
    }
    uint8_t reply[4] = {0};
    DWORD rlen = 0;
    EnterCriticalSection(&g_lock);
    long st = transact_locked(MSG_WRITE, 0, lpBuffer, nNumberOfBytesToWrite,
                              reply, sizeof(reply), &rlen);
    DWORD written = (rlen == 4) ? get_u32(reply) : nNumberOfBytesToWrite;
    g_last_bytes[slot] = written;
    LeaveCriticalSection(&g_lock);
    if (lpNumberOfBytesWritten) *lpNumberOfBytesWritten = (st == 0) ? written : 0;
    complete_overlapped(lpOverlapped, (st == 0) ? written : 0);
    if (st == 0) {
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    SetLastError(ERROR_GEN_FAILURE);
    return FALSE;
}

static BOOL WINAPI hook_CancelIo(HANDLE hFile) {
    if (handle_to_slot(hFile) >= 0) {
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    return g_real_CancelIo ? g_real_CancelIo(hFile) : TRUE;
}

static BOOL WINAPI hook_CancelIoEx(HANDLE hFile, LPOVERLAPPED ov) {
    if (handle_to_slot(hFile) >= 0) {
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    return g_real_CancelIoEx ? g_real_CancelIoEx(hFile, ov) : TRUE;
}

static BOOL WINAPI hook_GetOverlappedResult(HANDLE hFile, LPOVERLAPPED ov,
                                            LPDWORD transferred, BOOL wait) {
    int slot = handle_to_slot(hFile);
    if (slot >= 0) {
        if (transferred) *transferred = ov ? (DWORD)ov->InternalHigh : g_last_bytes[slot];
        SetLastError(ERROR_SUCCESS);
        return TRUE;
    }
    return g_real_GetOverlappedResult(hFile, ov, transferred, wait);
}

static BOOL WINAPI hook_CloseHandle(HANDLE hObject) {
    int slot = handle_to_slot(hObject);
    if (slot < 0) return g_real_CloseHandle(hObject);
    EnterCriticalSection(&g_lock);
    g_handle_used[slot] = 0;
    g_last_bytes[slot] = 0;
    transact_locked(MSG_CLOSE, (uint32_t)(slot + 1), NULL, 0, NULL, 0, NULL);
    LeaveCriticalSection(&g_lock);
    SetLastError(ERROR_SUCCESS);
    return TRUE;
}

static HMODULE get_env_shim(const char* env_name, HMODULE* slot) {
    if (*slot) return *slot;
    char path[512] = {0};
    DWORD n = GetEnvironmentVariableA(env_name, path, sizeof(path));
    if (n > 0 && n < sizeof(path) && g_real_LoadLibraryA)
        *slot = g_real_LoadLibraryA(path);
    return *slot;
}

static int maybe_patch_app_module(HMODULE mod);

static HMODULE WINAPI hook_LoadLibraryA(LPCSTR lpLibFileName) {
    if (lpLibFileName) {
        if (_stricmp(lpLibFileName, "setupapi.dll") == 0 ||
            _stricmp(lpLibFileName, "setupapi") == 0) {
            HMODULE s = get_env_shim("PLUGWINE_SETUPAPI_DLL", &g_setupapi_shim);
            if (s) return s;
        }
        if (_stricmp(lpLibFileName, "winscard.dll") == 0 ||
            _stricmp(lpLibFileName, "winscard") == 0) {
            HMODULE s = get_env_shim("PLUGWINE_WINSCARD_DLL", &g_winscard_shim);
            if (s) return s;
        }
    }
    HMODULE m = g_real_LoadLibraryA(lpLibFileName);
    if (m) {
        pw_subsys_resolve_procs();
        maybe_patch_app_module(m);
    }
    return m;
}

static HMODULE WINAPI hook_LoadLibraryW(LPCWSTR lpLibFileName) {
    if (lpLibFileName) {
        if (_wcsicmp(lpLibFileName, L"setupapi.dll") == 0 ||
            _wcsicmp(lpLibFileName, L"setupapi") == 0) {
            HMODULE s = get_env_shim("PLUGWINE_SETUPAPI_DLL", &g_setupapi_shim);
            if (s) return s;
        }
        if (_wcsicmp(lpLibFileName, L"winscard.dll") == 0 ||
            _wcsicmp(lpLibFileName, L"winscard") == 0) {
            HMODULE s = get_env_shim("PLUGWINE_WINSCARD_DLL", &g_winscard_shim);
            if (s) return s;
        }
    }
    HMODULE m = g_real_LoadLibraryW(lpLibFileName);
    if (m) {
        pw_subsys_resolve_procs();
        maybe_patch_app_module(m);
    }
    return m;
}

static HMODULE WINAPI hook_LoadLibraryExA(LPCSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    DWORD non_exec = LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE | 0x00000040u /* AS_DATAFILE_EXCLUSIVE */;
    if (lpLibFileName && !(dwFlags & non_exec)) {
        if (_stricmp(lpLibFileName, "setupapi.dll") == 0 ||
            _stricmp(lpLibFileName, "setupapi") == 0) {
            HMODULE s = get_env_shim("PLUGWINE_SETUPAPI_DLL", &g_setupapi_shim);
            if (s) return s;
        }
        if (_stricmp(lpLibFileName, "winscard.dll") == 0 ||
            _stricmp(lpLibFileName, "winscard") == 0) {
            HMODULE s = get_env_shim("PLUGWINE_WINSCARD_DLL", &g_winscard_shim);
            if (s) return s;
        }
    }
    HMODULE m = g_real_LoadLibraryExA ? g_real_LoadLibraryExA(lpLibFileName, hFile, dwFlags) : NULL;
    if (m && !(dwFlags & non_exec)) {
        pw_subsys_resolve_procs();
        maybe_patch_app_module(m);
    }
    return m;
}

static HMODULE WINAPI hook_LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags) {
    DWORD non_exec = LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE | 0x00000040u /* AS_DATAFILE_EXCLUSIVE */;
    if (lpLibFileName && !(dwFlags & non_exec)) {
        if (_wcsicmp(lpLibFileName, L"setupapi.dll") == 0 ||
            _wcsicmp(lpLibFileName, L"setupapi") == 0) {
            HMODULE s = get_env_shim("PLUGWINE_SETUPAPI_DLL", &g_setupapi_shim);
            if (s) return s;
        }
        if (_wcsicmp(lpLibFileName, L"winscard.dll") == 0 ||
            _wcsicmp(lpLibFileName, L"winscard") == 0) {
            HMODULE s = get_env_shim("PLUGWINE_WINSCARD_DLL", &g_winscard_shim);
            if (s) return s;
        }
    }
    HMODULE m = g_real_LoadLibraryExW ? g_real_LoadLibraryExW(lpLibFileName, hFile, dwFlags) : NULL;
    if (m && !(dwFlags & non_exec)) {
        pw_subsys_resolve_procs();
        maybe_patch_app_module(m);
    }
    return m;
}

static FARPROC WINAPI hook_GetProcAddress(HMODULE hModule, LPCSTR lpProcName) {
    FARPROC sub = pw_subsys_intercept_getproc(hModule, lpProcName);
    if (sub) return sub;
    return g_real_GetProcAddress ? g_real_GetProcAddress(hModule, lpProcName) : NULL;
}

static int same_bitness_as_self(HANDLE hChild) {
    typedef BOOL(WINAPI* PFN_IsWow64Process)(HANDLE, PBOOL);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    PFN_IsWow64Process pIsWow64 =
        k32 ? (PFN_IsWow64Process)(void*)(g_real_GetProcAddress
                                              ? g_real_GetProcAddress(k32, "IsWow64Process")
                                              : GetProcAddress(k32, "IsWow64Process"))
            : NULL;
    if (!pIsWow64) return 1;
    BOOL self_wow = FALSE, child_wow = FALSE;
    if (!pIsWow64(GetCurrentProcess(), &self_wow)) return 1;
    if (!pIsWow64(hChild, &child_wow)) return 1;
    return self_wow == child_wow;
}

static void inject_self_into_child(HANDLE hProcess) {
    if (!g_self_module || !hProcess) return;
    /* Guard cross-arch spawning (e.g. 32-bit sldIM.exe spawning 64-bit msedgewebview2.exe):
     * injecting a 32-bit DLL into a 64-bit process (or vice versa) would fail/crash. */
    if (!same_bitness_as_self(hProcess)) return;
    char dll_path[MAX_PATH] = {0};
    DWORD len = GetModuleFileNameA(g_self_module, dll_path, sizeof(dll_path));
    if (len == 0 || len >= sizeof(dll_path)) return;
    SIZE_T sz = (SIZE_T)len + 1;
    void* remote = VirtualAllocEx(hProcess, NULL, sz,
                                  MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) return;
    if (WriteProcessMemory(hProcess, remote, dll_path, sz, NULL)) {
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        LPTHREAD_START_ROUTINE load_lib =
            (LPTHREAD_START_ROUTINE)(void*)(g_real_GetProcAddress
                                                ? g_real_GetProcAddress(k32, "LoadLibraryA")
                                                : GetProcAddress(k32, "LoadLibraryA"));
        if (load_lib) {
            HANDLE th = CreateRemoteThread(hProcess, NULL, 0, load_lib, remote, 0, NULL);
            if (th) {
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
        }
    }
    VirtualFreeEx(hProcess, remote, 0, MEM_RELEASE);
}

static BOOL WINAPI hook_CreateProcessA(
    LPCSTR app, LPSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
    BOOL inherit, DWORD flags, LPVOID env, LPCSTR dir, LPSTARTUPINFOA si,
    LPPROCESS_INFORMATION pi) {
    int orig_suspended = (flags & CREATE_SUSPENDED) != 0;
    BOOL ok = g_real_CreateProcessA(app, cmd, pa, ta, inherit,
                                    flags | CREATE_SUSPENDED, env, dir, si, pi);
    if (ok && pi && pi->hProcess) {
        inject_self_into_child(pi->hProcess);
        if (!orig_suspended && pi->hThread) ResumeThread(pi->hThread);
    }
    return ok;
}

static BOOL WINAPI hook_CreateProcessW(
    LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta,
    BOOL inherit, DWORD flags, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si,
    LPPROCESS_INFORMATION pi) {
    int orig_suspended = (flags & CREATE_SUSPENDED) != 0;
    BOOL ok = g_real_CreateProcessW(app, cmd, pa, ta, inherit,
                                    flags | CREATE_SUSPENDED, env, dir, si, pi);
    if (ok && pi && pi->hProcess) {
        inject_self_into_child(pi->hProcess);
        if (!orig_suspended && pi->hThread) ResumeThread(pi->hThread);
    }
    return ok;
}

static int patch_module_iat(HMODULE mod) {
    if (!mod) return 0;
    pw_subsys_resolve_procs();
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
        int is_winscard = (_stricmp(dll, "winscard.dll") == 0);
        int is_kernel =
            (_stricmp(dll, "kernel32.dll") == 0 ||
             _stricmp(dll, "kernelbase.dll") == 0 ||
             _strnicmp(dll, "api-ms-win-core-file-", 21) == 0 ||
             _strnicmp(dll, "api-ms-win-core-io-", 19) == 0 ||
             _strnicmp(dll, "api-ms-win-core-handle-", 23) == 0 ||
             _strnicmp(dll, "api-ms-win-core-libraryloader-", 30) == 0 ||
             _strnicmp(dll, "api-ms-win-core-processthreads-", 31) == 0);
        HMODULE setup_mod = is_setupapi ? get_env_shim("PLUGWINE_SETUPAPI_DLL", &g_setupapi_shim) : NULL;
        HMODULE scard_mod = is_winscard ? get_env_shim("PLUGWINE_WINSCARD_DLL", &g_winscard_shim) : NULL;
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
                else if (strcmp(fn, "ReadFile") == 0) replacement = (void*)hook_ReadFile;
                else if (strcmp(fn, "WriteFile") == 0) replacement = (void*)hook_WriteFile;
                else if (strcmp(fn, "CancelIo") == 0) replacement = (void*)hook_CancelIo;
                else if (strcmp(fn, "CancelIoEx") == 0) replacement = (void*)hook_CancelIoEx;
                else if (strcmp(fn, "GetOverlappedResult") == 0) replacement = (void*)hook_GetOverlappedResult;
                else if (strcmp(fn, "CloseHandle") == 0) replacement = (void*)hook_CloseHandle;
                else if (strcmp(fn, "LoadLibraryA") == 0) replacement = (void*)hook_LoadLibraryA;
                else if (strcmp(fn, "LoadLibraryW") == 0) replacement = (void*)hook_LoadLibraryW;
                else if (strcmp(fn, "LoadLibraryExA") == 0) replacement = (void*)hook_LoadLibraryExA;
                else if (strcmp(fn, "LoadLibraryExW") == 0) replacement = (void*)hook_LoadLibraryExW;
                else if (strcmp(fn, "GetProcAddress") == 0) replacement = (void*)hook_GetProcAddress;
                else if (strcmp(fn, "CreateProcessA") == 0) replacement = (void*)hook_CreateProcessA;
                else if (strcmp(fn, "CreateProcessW") == 0) replacement = (void*)hook_CreateProcessW;
            } else if (is_setupapi && setup_mod) {
                replacement = (void*)(g_real_GetProcAddress
                                          ? g_real_GetProcAddress(setup_mod, fn)
                                          : GetProcAddress(setup_mod, fn));
            } else if (is_winscard && scard_mod) {
                replacement = (void*)(g_real_GetProcAddress
                                          ? g_real_GetProcAddress(scard_mod, fn)
                                          : GetProcAddress(scard_mod, fn));
            }
            if (!replacement) replacement = pw_subsys_lookup_iat(dll, fn);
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

/* Track patched app/runtime modules so every DLL loaded by multi-module apps
 * (CoreCLR coreclr.dll, PaintDotNet.Native, Serif.WinRT, AutoCAD accore.dll)
 * receives PlugWine's subsystem & hardware hooks without touching core Wine
 * system32/syswow64 DLLs or recursing. */
#define PW_MAX_PATCHED_MODS 512
static HMODULE g_patched_mods[PW_MAX_PATCHED_MODS];
static uint32_t g_patched_mod_count = 0;

static int path_contains_ci(const char* hay, const char* needle) {
    if (!hay || !needle || !*needle) return 0;
    size_t nlen = strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int maybe_patch_app_module(HMODULE mod) {
    if (!mod || ((ULONG_PTR)mod & 3u) != 0) return 0;
    if (mod == g_self_module || mod == g_setupapi_shim || mod == g_winscard_shim)
        return 0;

    /* Skip core Wine/Windows system32/syswow64 DLLs (never patch ntdll/kernel32/etc.)
     * while patching the main .exe and all app/runtime DLLs (including coreclr.dll,
     * Microsoft.NET\Framework*\clr.dll, PaintDotNet.Native.x64.dll, Serif.WinRT.dll). */
    HMODULE main_exe = GetModuleHandleW(NULL);
    if (mod != main_exe) {
        char path[MAX_PATH] = {0};
        DWORD n = GetModuleFileNameA(mod, path, sizeof(path));
        if (n == 0 || n >= sizeof(path)) return 0;
        if (path_contains_ci(path, "\\windows\\system32\\") ||
            path_contains_ci(path, "\\windows\\syswow64\\") ||
            path_contains_ci(path, "/windows/system32/") ||
            path_contains_ci(path, "/windows/syswow64/") ||
            path_contains_ci(path, "longene_wine") ||
            path_contains_ci(path, "_longene")) {
            return 0;
        }
    }

    int already = 0;
    if (g_lock_init) EnterCriticalSection(&g_lock);
    for (uint32_t i = 0; i < g_patched_mod_count; ++i) {
        if (g_patched_mods[i] == mod) { already = 1; break; }
    }
    if (!already && g_patched_mod_count < PW_MAX_PATCHED_MODS) {
        g_patched_mods[g_patched_mod_count++] = mod;
    }
    if (g_lock_init) LeaveCriticalSection(&g_lock);
    if (already) return 0;

    return patch_module_iat(mod);
}

static int patch_all_loaded_app_modules(void) {
    int total = maybe_patch_app_module(GetModuleHandleW(NULL));
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32 me;
        memset(&me, 0, sizeof(me));
        me.dwSize = sizeof(me);
        if (Module32First(snap, &me)) {
            do {
                if (me.hModule) total += maybe_patch_app_module(me.hModule);
            } while (Module32Next(snap, &me));
        }
        CloseHandle(snap);
    }
    return total;
}

/* Optional ntdll!LdrRegisterDllNotification listener so DLLs loaded via
 * LdrLoadDll / delayed imports / CoreCLR NativeLibrary also get IAT-patched. */
typedef struct {
    ULONG Flags;
    const void* FullDllName;
    const void* BaseDllName;
    PVOID DllBase;
    ULONG SizeOfImage;
} PW_LDR_DLL_LOADED_DATA;

typedef void(CALLBACK* PW_PLDR_DLL_NOTIFICATION_FUNCTION)(ULONG, const void*, PVOID);
typedef LONG(NTAPI* PFN_LdrRegisterDllNotification)(ULONG, PW_PLDR_DLL_NOTIFICATION_FUNCTION, PVOID, PVOID*);
typedef LONG(NTAPI* PFN_LdrUnregisterDllNotification)(PVOID);
static PVOID g_ldr_cookie = NULL;

static void CALLBACK pw_ldr_dll_notify(ULONG reason, const void* data, PVOID ctx) {
    (void)ctx;
    if (reason == 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */ && data) {
        const PW_LDR_DLL_LOADED_DATA* d = (const PW_LDR_DLL_LOADED_DATA*)data;
        if (d->DllBase) {
            pw_subsys_resolve_procs();
            maybe_patch_app_module((HMODULE)d->DllBase);
        }
    }
}

__declspec(dllexport) int WINAPI LongeneInstallHooks(void) {
    return patch_all_loaded_app_modules();
}

__declspec(dllexport) uint32_t WINAPI LongenePatchedModuleCount(void) {
    return g_patched_mod_count;
}

__declspec(dllexport) uint32_t WINAPI LongeneSubsysGetMask(void) {
    return pw_subsys_get_mask();
}

__declspec(dllexport) uint32_t WINAPI LongeneSubsysGetHits(uint32_t subsys_bit) {
    return pw_subsys_get_hits(subsys_bit);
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

__declspec(dllexport) BOOL WINAPI LongeneBroadcastDeviceChange(int arrival) {
    /* WM_DEVICECHANGE = 0x0219; DBT_DEVICEARRIVAL = 0x8000; DBT_DEVICEREMOVECOMPLETE = 0x8004 */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) u32 = g_real_LoadLibraryA ? g_real_LoadLibraryA("user32.dll") : NULL;
    if (!u32) return FALSE;
    typedef BOOL(WINAPI* PFN_PostMessageW)(HWND, UINT, WPARAM, LPARAM);
    PFN_PostMessageW pPost = (PFN_PostMessageW)(void*)(g_real_GetProcAddress
                                                           ? g_real_GetProcAddress(u32, "PostMessageW")
                                                           : GetProcAddress(u32, "PostMessageW"));
    if (!pPost) return FALSE;
    return pPost((HWND)(ULONG_PTR)0xffff, 0x0219u, arrival ? 0x8000u : 0x8004u, 0);
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_self_module = hinst;
        InitializeCriticalSection(&g_lock);
        g_lock_init = 1;
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        if (k32) {
            g_real_GetProcAddress =
                (PFN_GetProcAddress)(void*)GetProcAddress(k32, "GetProcAddress");
            g_real_CreateFileW =
                (PFN_CreateFileW)(void*)g_real_GetProcAddress(k32, "CreateFileW");
            g_real_CreateFileA =
                (PFN_CreateFileA)(void*)g_real_GetProcAddress(k32, "CreateFileA");
            g_real_DeviceIoControl =
                (PFN_DeviceIoControl)(void*)g_real_GetProcAddress(k32, "DeviceIoControl");
            g_real_ReadFile =
                (PFN_ReadFile)(void*)g_real_GetProcAddress(k32, "ReadFile");
            g_real_WriteFile =
                (PFN_WriteFile)(void*)g_real_GetProcAddress(k32, "WriteFile");
            g_real_CancelIo =
                (PFN_CancelIo)(void*)g_real_GetProcAddress(k32, "CancelIo");
            g_real_CancelIoEx =
                (PFN_CancelIoEx)(void*)g_real_GetProcAddress(k32, "CancelIoEx");
            g_real_GetOverlappedResult =
                (PFN_GetOverlappedResult)(void*)g_real_GetProcAddress(k32, "GetOverlappedResult");
            g_real_CloseHandle =
                (PFN_CloseHandle)(void*)g_real_GetProcAddress(k32, "CloseHandle");
            g_real_LoadLibraryA =
                (PFN_LoadLibraryA)(void*)g_real_GetProcAddress(k32, "LoadLibraryA");
            g_real_LoadLibraryW =
                (PFN_LoadLibraryW)(void*)g_real_GetProcAddress(k32, "LoadLibraryW");
            g_real_LoadLibraryExA =
                (PFN_LoadLibraryExA)(void*)g_real_GetProcAddress(k32, "LoadLibraryExA");
            g_real_LoadLibraryExW =
                (PFN_LoadLibraryExW)(void*)g_real_GetProcAddress(k32, "LoadLibraryExW");
            g_real_CreateProcessA =
                (PFN_CreateProcessA)(void*)g_real_GetProcAddress(k32, "CreateProcessA");
            g_real_CreateProcessW =
                (PFN_CreateProcessW)(void*)g_real_GetProcAddress(k32, "CreateProcessW");
        }
        pw_subsys_init(g_real_GetProcAddress);
        patch_all_loaded_app_modules();
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        if (ntdll && g_real_GetProcAddress) {
            PFN_LdrRegisterDllNotification pReg =
                (PFN_LdrRegisterDllNotification)(void*)g_real_GetProcAddress(
                    ntdll, "LdrRegisterDllNotification");
            if (pReg) pReg(0, pw_ldr_dll_notify, NULL, &g_ldr_cookie);
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_ldr_cookie) {
            HMODULE ntdll = GetModuleHandleA("ntdll.dll");
            if (ntdll && g_real_GetProcAddress) {
                PFN_LdrUnregisterDllNotification pUnreg =
                    (PFN_LdrUnregisterDllNotification)(void*)g_real_GetProcAddress(
                        ntdll, "LdrUnregisterDllNotification");
                if (pUnreg) pUnreg(g_ldr_cookie);
            }
            g_ldr_cookie = NULL;
        }
        pw_subsys_shutdown();
        if (g_sock != INVALID_SOCKET) {
            closesocket(g_sock);
            g_sock = INVALID_SOCKET;
        }
        if (g_wsa_init) WSACleanup();
        if (g_lock_init) DeleteCriticalSection(&g_lock);
    }
    return TRUE;
}
