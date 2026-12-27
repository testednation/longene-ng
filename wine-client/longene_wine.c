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
    return g_real_LoadLibraryA(lpLibFileName);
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
    return g_real_LoadLibraryW(lpLibFileName);
}

static void inject_self_into_child(HANDLE hProcess) {
    if (!g_self_module || !hProcess) return;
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
            (LPTHREAD_START_ROUTINE)(void*)GetProcAddress(k32, "LoadLibraryA");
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

/* ---------------------------------------------------------------------------
 * Wine desktop app compatibility shims (zero extra PE link dependencies):
 * 1) IFileOperation COM implementation: upstream Wine shell32 stubs CopyItem /
 *    MoveItem / DeleteItem with E_NOTIMPL, causing apps like Xara Designer Pro+
 *    and WinMerge to abort on startup or file operations.
 * 2) GDI RoundRect / Polyline guard: upstream Wine win32u dibdrv asserts
 *    `num >= 2` in solid_pen_lines when RoundRect is called with ellipse width
 *    or height < 2 (e.g. Xara's dark theme 1x1 corners). Falling back to
 *    Rectangle matches native Windows GDI and prevents SIGABRT.
 * --------------------------------------------------------------------------- */
typedef struct {
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
} PW_GUID;

static const PW_GUID kPW_CLSID_FileOperation = {
    0x3ad05575u, 0x8857u, 0x4850u,
    {0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09}};
static const PW_GUID kPW_IID_IFileOperation = {
    0x947aab5fu, 0x0a5cu, 0x4c13u,
    {0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8}};
static const PW_GUID kPW_IID_IUnknown = {
    0x00000000u, 0x0000u, 0x0000u,
    {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

static int pw_guid_eq(const void* a, const void* b) {
    return a && b && memcmp(a, b, sizeof(PW_GUID)) == 0;
}

typedef HRESULT(WINAPI* PFN_CoCreateInstance)(const void*, void*, DWORD,
                                              const void*, void**);
typedef void(WINAPI* PFN_CoTaskMemFree)(void*);
typedef BOOL(WINAPI* PFN_RoundRect)(HDC, int, int, int, int, int, int);
typedef BOOL(WINAPI* PFN_Rectangle)(HDC, int, int, int, int);
typedef BOOL(WINAPI* PFN_Polyline)(HDC, const POINT*, int);
typedef BOOL(WINAPI* PFN_Polygon)(HDC, const POINT*, int);
typedef BOOL(WINAPI* PFN_PolyPolyline)(HDC, const POINT*, const DWORD*, DWORD);
typedef BOOL(WINAPI* PFN_PolyPolygon)(HDC, const POINT*, const INT*, int);

static PFN_CoCreateInstance g_real_CoCreateInstance = NULL;
static PFN_CoTaskMemFree g_real_CoTaskMemFree = NULL;
static PFN_RoundRect g_real_RoundRect = NULL;
static PFN_Rectangle g_real_Rectangle = NULL;
static PFN_Polyline g_real_Polyline = NULL;
static PFN_Polygon g_real_Polygon = NULL;
static PFN_PolyPolyline g_real_PolyPolyline = NULL;
static PFN_PolyPolygon g_real_PolyPolygon = NULL;

/* Minimal IShellItem vtable prefix (QI, AddRef, Release, BindToHandler, GetParent, GetDisplayName). */
typedef struct PW_IShellItem PW_IShellItem;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_IShellItem*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_IShellItem*);
    ULONG(WINAPI* Release)(PW_IShellItem*);
    HRESULT(WINAPI* BindToHandler)(PW_IShellItem*, void*, const void*, const void*, void**);
    HRESULT(WINAPI* GetParent)(PW_IShellItem*, PW_IShellItem**);
    HRESULT(WINAPI* GetDisplayName)(PW_IShellItem*, DWORD, LPWSTR*);
} PW_IShellItemVtbl;
struct PW_IShellItem {
    const PW_IShellItemVtbl* lpVtbl;
};

#define PW_SIGDN_FILESYSPATH 0x80058000u

typedef struct PW_FileOp PW_FileOp;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_FileOp*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_FileOp*);
    ULONG(WINAPI* Release)(PW_FileOp*);
    HRESULT(WINAPI* Advise)(PW_FileOp*, void*, DWORD*);
    HRESULT(WINAPI* Unadvise)(PW_FileOp*, DWORD);
    HRESULT(WINAPI* SetOperationFlags)(PW_FileOp*, DWORD);
    HRESULT(WINAPI* SetProgressMessage)(PW_FileOp*, LPCWSTR);
    HRESULT(WINAPI* SetProgressDialog)(PW_FileOp*, void*);
    HRESULT(WINAPI* SetProperties)(PW_FileOp*, void*);
    HRESULT(WINAPI* SetOwnerWindow)(PW_FileOp*, HWND);
    HRESULT(WINAPI* ApplyPropertiesToItem)(PW_FileOp*, PW_IShellItem*);
    HRESULT(WINAPI* ApplyPropertiesToItems)(PW_FileOp*, void*);
    HRESULT(WINAPI* RenameItem)(PW_FileOp*, PW_IShellItem*, LPCWSTR, void*);
    HRESULT(WINAPI* RenameItems)(PW_FileOp*, void*, LPCWSTR);
    HRESULT(WINAPI* MoveItem)(PW_FileOp*, PW_IShellItem*, PW_IShellItem*, LPCWSTR, void*);
    HRESULT(WINAPI* MoveItems)(PW_FileOp*, void*, PW_IShellItem*);
    HRESULT(WINAPI* CopyItem)(PW_FileOp*, PW_IShellItem*, PW_IShellItem*, LPCWSTR, void*);
    HRESULT(WINAPI* CopyItems)(PW_FileOp*, void*, PW_IShellItem*);
    HRESULT(WINAPI* DeleteItem)(PW_FileOp*, PW_IShellItem*, void*);
    HRESULT(WINAPI* DeleteItems)(PW_FileOp*, void*);
    HRESULT(WINAPI* NewItem)(PW_FileOp*, PW_IShellItem*, DWORD, LPCWSTR, LPCWSTR, void*);
    HRESULT(WINAPI* PerformOperations)(PW_FileOp*);
    HRESULT(WINAPI* GetAnyOperationsAborted)(PW_FileOp*, BOOL*);
} PW_FileOpVtbl;

typedef struct {
    int kind; /* 1=copy, 2=move, 3=delete */
    WCHAR src[MAX_PATH * 2];
    WCHAR dst_dir[MAX_PATH * 2];
    WCHAR new_name[MAX_PATH];
} PW_PendingFileOp;

struct PW_FileOp {
    const PW_FileOpVtbl* lpVtbl;
    LONG ref;
    DWORD flags;
    PW_PendingFileOp ops[64];
    int op_count;
};

static void pw_copy_recursive(const WCHAR* src, const WCHAR* dst) {
    DWORD attr = GetFileAttributesW(src);
    if (attr == INVALID_FILE_ATTRIBUTES) return;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        CreateDirectoryW(dst, NULL);
        WCHAR pattern[MAX_PATH * 2];
        _snwprintf(pattern, MAX_PATH * 2 - 1, L"%ls\\*", src);
        pattern[MAX_PATH * 2 - 1] = 0;
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(pattern, &fd);
        if (h == INVALID_HANDLE_VALUE) return;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                continue;
            WCHAR s2[MAX_PATH * 2], d2[MAX_PATH * 2];
            _snwprintf(s2, MAX_PATH * 2 - 1, L"%ls\\%ls", src, fd.cFileName);
            _snwprintf(d2, MAX_PATH * 2 - 1, L"%ls\\%ls", dst, fd.cFileName);
            s2[MAX_PATH * 2 - 1] = 0;
            d2[MAX_PATH * 2 - 1] = 0;
            pw_copy_recursive(s2, d2);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    } else {
        CopyFileW(src, dst, FALSE);
    }
}

static const WCHAR* pw_base_name(const WCHAR* p) {
    const WCHAR* s1 = wcsrchr(p, L'\\');
    const WCHAR* s2 = wcsrchr(p, L'/');
    const WCHAR* s = (s1 > s2) ? s1 : s2;
    return s ? s + 1 : p;
}

static ULONG WINAPI pw_fo_AddRef(PW_FileOp* self) {
    return (ULONG)InterlockedIncrement(&self->ref);
}
static ULONG WINAPI pw_fo_Release(PW_FileOp* self) {
    ULONG r = (ULONG)InterlockedDecrement(&self->ref);
    if (r == 0) free(self);
    return r;
}
static HRESULT WINAPI pw_fo_QueryInterface(PW_FileOp* self, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IFileOperation)) {
        *ppv = self;
        pw_fo_AddRef(self);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI pw_fo_Advise(PW_FileOp* self, void* sink, DWORD* cookie) {
    (void)self; (void)sink;
    if (cookie) *cookie = 1;
    return S_OK;
}
static HRESULT WINAPI pw_fo_Unadvise(PW_FileOp* self, DWORD cookie) {
    (void)self; (void)cookie; return S_OK;
}
static HRESULT WINAPI pw_fo_SetOperationFlags(PW_FileOp* self, DWORD flags) {
    self->flags = flags; return S_OK;
}
static HRESULT WINAPI pw_fo_SetProgressMessage(PW_FileOp* self, LPCWSTR msg) {
    (void)self; (void)msg; return S_OK;
}
static HRESULT WINAPI pw_fo_SetProgressDialog(PW_FileOp* self, void* dlg) {
    (void)self; (void)dlg; return S_OK;
}
static HRESULT WINAPI pw_fo_SetProperties(PW_FileOp* self, void* arr) {
    (void)self; (void)arr; return S_OK;
}
static HRESULT WINAPI pw_fo_SetOwnerWindow(PW_FileOp* self, HWND hwnd) {
    (void)self; (void)hwnd; return S_OK;
}
static HRESULT WINAPI pw_fo_ApplyPropertiesToItem(PW_FileOp* self, PW_IShellItem* item) {
    (void)self; (void)item; return S_OK;
}
static HRESULT WINAPI pw_fo_ApplyPropertiesToItems(PW_FileOp* self, void* items) {
    (void)self; (void)items; return S_OK;
}
static HRESULT WINAPI pw_fo_RenameItem(PW_FileOp* self, PW_IShellItem* item, LPCWSTR name, void* sink) {
    (void)self; (void)item; (void)name; (void)sink; return S_OK;
}
static HRESULT WINAPI pw_fo_RenameItems(PW_FileOp* self, void* items, LPCWSTR name) {
    (void)self; (void)items; (void)name; return S_OK;
}
static HRESULT pw_fo_queue(PW_FileOp* self, int kind, PW_IShellItem* item,
                           PW_IShellItem* folder, LPCWSTR name) {
    if (!item || self->op_count >= 64) return S_OK;
    LPWSTR s = NULL, d = NULL;
    HRESULT hs = item->lpVtbl->GetDisplayName(item, PW_SIGDN_FILESYSPATH, &s);
    HRESULT hd = folder ? folder->lpVtbl->GetDisplayName(folder, PW_SIGDN_FILESYSPATH, &d) : S_OK;
    if (SUCCEEDED(hs) && s && (kind == 3 || (SUCCEEDED(hd) && d))) {
        PW_PendingFileOp* op = &self->ops[self->op_count++];
        op->kind = kind;
        wcsncpy(op->src, s, MAX_PATH * 2 - 1);
        op->src[MAX_PATH * 2 - 1] = 0;
        if (d) {
            wcsncpy(op->dst_dir, d, MAX_PATH * 2 - 1);
            op->dst_dir[MAX_PATH * 2 - 1] = 0;
        } else {
            op->dst_dir[0] = 0;
        }
        if (name) {
            wcsncpy(op->new_name, name, MAX_PATH - 1);
            op->new_name[MAX_PATH - 1] = 0;
        } else {
            op->new_name[0] = 0;
        }
    }
    if (s && g_real_CoTaskMemFree) g_real_CoTaskMemFree(s);
    if (d && g_real_CoTaskMemFree) g_real_CoTaskMemFree(d);
    return S_OK;
}
static HRESULT WINAPI pw_fo_MoveItem(PW_FileOp* self, PW_IShellItem* item, PW_IShellItem* folder, LPCWSTR name, void* sink) {
    (void)sink; return pw_fo_queue(self, 2, item, folder, name);
}
static HRESULT WINAPI pw_fo_MoveItems(PW_FileOp* self, void* items, PW_IShellItem* folder) {
    (void)self; (void)items; (void)folder; return S_OK;
}
static HRESULT WINAPI pw_fo_CopyItem(PW_FileOp* self, PW_IShellItem* item, PW_IShellItem* folder, LPCWSTR name, void* sink) {
    (void)sink; return pw_fo_queue(self, 1, item, folder, name);
}
static HRESULT WINAPI pw_fo_CopyItems(PW_FileOp* self, void* items, PW_IShellItem* folder) {
    (void)self; (void)items; (void)folder; return S_OK;
}
static HRESULT WINAPI pw_fo_DeleteItem(PW_FileOp* self, PW_IShellItem* item, void* sink) {
    (void)sink; return pw_fo_queue(self, 3, item, NULL, NULL);
}
static HRESULT WINAPI pw_fo_DeleteItems(PW_FileOp* self, void* items) {
    (void)self; (void)items; return S_OK;
}
static HRESULT WINAPI pw_fo_NewItem(PW_FileOp* self, PW_IShellItem* folder, DWORD attr, LPCWSTR name, LPCWSTR tpl, void* sink) {
    (void)self; (void)folder; (void)attr; (void)name; (void)tpl; (void)sink; return S_OK;
}
static HRESULT WINAPI pw_fo_PerformOperations(PW_FileOp* self) {
    for (int i = 0; i < self->op_count; ++i) {
        PW_PendingFileOp* op = &self->ops[i];
        if (op->kind == 1 || op->kind == 2) {
            WCHAR dst[MAX_PATH * 2];
            const WCHAR* bn = op->new_name[0] ? op->new_name : pw_base_name(op->src);
            size_t len = wcslen(op->dst_dir);
            if (len > 0 && (op->dst_dir[len - 1] == L'\\' || op->dst_dir[len - 1] == L'/'))
                _snwprintf(dst, MAX_PATH * 2 - 1, L"%ls%ls", op->dst_dir, bn);
            else
                _snwprintf(dst, MAX_PATH * 2 - 1, L"%ls\\%ls", op->dst_dir, bn);
            dst[MAX_PATH * 2 - 1] = 0;
            if (op->kind == 1)
                pw_copy_recursive(op->src, dst);
            else
                MoveFileExW(op->src, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
        } else if (op->kind == 3) {
            DeleteFileW(op->src);
        }
    }
    self->op_count = 0;
    return S_OK;
}
static HRESULT WINAPI pw_fo_GetAnyOperationsAborted(PW_FileOp* self, BOOL* aborted) {
    (void)self;
    if (aborted) *aborted = FALSE;
    return S_OK;
}

static const PW_FileOpVtbl g_pw_fo_vtbl = {
    pw_fo_QueryInterface, pw_fo_AddRef, pw_fo_Release,
    pw_fo_Advise, pw_fo_Unadvise, pw_fo_SetOperationFlags,
    pw_fo_SetProgressMessage, pw_fo_SetProgressDialog,
    pw_fo_SetProperties, pw_fo_SetOwnerWindow,
    pw_fo_ApplyPropertiesToItem, pw_fo_ApplyPropertiesToItems,
    pw_fo_RenameItem, pw_fo_RenameItems,
    pw_fo_MoveItem, pw_fo_MoveItems,
    pw_fo_CopyItem, pw_fo_CopyItems,
    pw_fo_DeleteItem, pw_fo_DeleteItems,
    pw_fo_NewItem, pw_fo_PerformOperations,
    pw_fo_GetAnyOperationsAborted
};

static HRESULT WINAPI hook_CoCreateInstance(const void* rclsid, void* outer,
                                            DWORD ctx, const void* riid,
                                            void** ppv) {
    if (pw_guid_eq(rclsid, &kPW_CLSID_FileOperation)) {
        PW_FileOp* obj = (PW_FileOp*)calloc(1, sizeof(PW_FileOp));
        if (!obj) return E_OUTOFMEMORY;
        obj->lpVtbl = &g_pw_fo_vtbl;
        obj->ref = 1;
        HRESULT hr = pw_fo_QueryInterface(obj, riid, ppv);
        pw_fo_Release(obj);
        return hr;
    }
    return g_real_CoCreateInstance(rclsid, outer, ctx, riid, ppv);
}

static BOOL WINAPI hook_RoundRect(HDC hdc, int l, int t, int r, int b, int w, int h) {
    if (r - l < 2 || b - t < 2) return TRUE;
    if ((w < 2 || h < 2) && g_real_Rectangle) return g_real_Rectangle(hdc, l, t, r, b);
    return g_real_RoundRect(hdc, l, t, r, b, w, h);
}
static BOOL WINAPI hook_Polyline(HDC hdc, const POINT* pts, int cpt) {
    if (!pts || cpt < 2) return TRUE;
    return g_real_Polyline(hdc, pts, cpt);
}
static BOOL WINAPI hook_Polygon(HDC hdc, const POINT* pts, int cpt) {
    if (!pts || cpt < 2) return TRUE;
    return g_real_Polygon(hdc, pts, cpt);
}
static BOOL WINAPI hook_PolyPolyline(HDC hdc, const POINT* pts, const DWORD* cnts, DWORD n) {
    if (!pts || !cnts || n == 0) return TRUE;
    for (DWORD i = 0; i < n; ++i) {
        if (cnts[i] < 2) return TRUE;
    }
    return g_real_PolyPolyline(hdc, pts, cnts, n);
}
static BOOL WINAPI hook_PolyPolygon(HDC hdc, const POINT* pts, const INT* cnts, int n) {
    if (!pts || !cnts || n <= 0) return TRUE;
    for (int i = 0; i < n; ++i) {
        if (cnts[i] < 2) return TRUE;
    }
    return g_real_PolyPolygon(hdc, pts, cnts, n);
}

static void resolve_desktop_compat_procs(void) {
    if (!g_real_CoCreateInstance) {
        HMODULE ole = GetModuleHandleA("ole32.dll");
        if (ole) {
            g_real_CoCreateInstance = (PFN_CoCreateInstance)(void*)GetProcAddress(ole, "CoCreateInstance");
            g_real_CoTaskMemFree = (PFN_CoTaskMemFree)(void*)GetProcAddress(ole, "CoTaskMemFree");
        }
    }
    if (!g_real_RoundRect) {
        HMODULE gdi = GetModuleHandleA("gdi32.dll");
        if (gdi) {
            g_real_RoundRect = (PFN_RoundRect)(void*)GetProcAddress(gdi, "RoundRect");
            g_real_Rectangle = (PFN_Rectangle)(void*)GetProcAddress(gdi, "Rectangle");
            g_real_Polyline = (PFN_Polyline)(void*)GetProcAddress(gdi, "Polyline");
            g_real_Polygon = (PFN_Polygon)(void*)GetProcAddress(gdi, "Polygon");
            g_real_PolyPolyline = (PFN_PolyPolyline)(void*)GetProcAddress(gdi, "PolyPolyline");
            g_real_PolyPolygon = (PFN_PolyPolygon)(void*)GetProcAddress(gdi, "PolyPolygon");
        }
    }
}

static int patch_module_iat(HMODULE mod) {
    if (!mod) return 0;
    resolve_desktop_compat_procs();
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
        int is_ole = (_stricmp(dll, "ole32.dll") == 0 || _stricmp(dll, "combase.dll") == 0);
        int is_gdi = (_stricmp(dll, "gdi32.dll") == 0);
        int is_kernel =
            (_stricmp(dll, "kernel32.dll") == 0 ||
             _stricmp(dll, "kernelbase.dll") == 0 ||
             _strnicmp(dll, "api-ms-win-core-file-", 21) == 0 ||
             _strnicmp(dll, "api-ms-win-core-io-", 19) == 0 ||
             _strnicmp(dll, "api-ms-win-core-handle-", 23) == 0 ||
             _strnicmp(dll, "api-ms-win-core-libraryloader-", 30) == 0 ||
             _strnicmp(dll, "api-ms-win-core-processthreads-", 31) == 0);
        if (!is_kernel && !is_setupapi && !is_winscard && !is_ole && !is_gdi) continue;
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
                else if (strcmp(fn, "CreateProcessA") == 0) replacement = (void*)hook_CreateProcessA;
                else if (strcmp(fn, "CreateProcessW") == 0) replacement = (void*)hook_CreateProcessW;
            } else if (is_ole && g_real_CoCreateInstance) {
                if (strcmp(fn, "CoCreateInstance") == 0) replacement = (void*)hook_CoCreateInstance;
            } else if (is_gdi) {
                if (strcmp(fn, "RoundRect") == 0 && g_real_RoundRect) replacement = (void*)hook_RoundRect;
                else if (strcmp(fn, "Polyline") == 0 && g_real_Polyline) replacement = (void*)hook_Polyline;
                else if (strcmp(fn, "Polygon") == 0 && g_real_Polygon) replacement = (void*)hook_Polygon;
                else if (strcmp(fn, "PolyPolyline") == 0 && g_real_PolyPolyline) replacement = (void*)hook_PolyPolyline;
                else if (strcmp(fn, "PolyPolygon") == 0 && g_real_PolyPolygon) replacement = (void*)hook_PolyPolygon;
            } else if (is_setupapi && setup_mod) {
                replacement = (void*)GetProcAddress(setup_mod, fn);
            } else if (is_winscard && scard_mod) {
                replacement = (void*)GetProcAddress(scard_mod, fn);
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

__declspec(dllexport) BOOL WINAPI LongeneBroadcastDeviceChange(int arrival) {
    /* WM_DEVICECHANGE = 0x0219; DBT_DEVICEARRIVAL = 0x8000; DBT_DEVICEREMOVECOMPLETE = 0x8004 */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) u32 = g_real_LoadLibraryA ? g_real_LoadLibraryA("user32.dll") : NULL;
    if (!u32) return FALSE;
    typedef BOOL(WINAPI* PFN_PostMessageW)(HWND, UINT, WPARAM, LPARAM);
    PFN_PostMessageW pPost = (PFN_PostMessageW)(void*)GetProcAddress(u32, "PostMessageW");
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
            g_real_CreateFileW =
                (PFN_CreateFileW)(void*)GetProcAddress(k32, "CreateFileW");
            g_real_CreateFileA =
                (PFN_CreateFileA)(void*)GetProcAddress(k32, "CreateFileA");
            g_real_DeviceIoControl =
                (PFN_DeviceIoControl)(void*)GetProcAddress(k32, "DeviceIoControl");
            g_real_ReadFile =
                (PFN_ReadFile)(void*)GetProcAddress(k32, "ReadFile");
            g_real_WriteFile =
                (PFN_WriteFile)(void*)GetProcAddress(k32, "WriteFile");
            g_real_CancelIo =
                (PFN_CancelIo)(void*)GetProcAddress(k32, "CancelIo");
            g_real_CancelIoEx =
                (PFN_CancelIoEx)(void*)GetProcAddress(k32, "CancelIoEx");
            g_real_GetOverlappedResult =
                (PFN_GetOverlappedResult)(void*)GetProcAddress(k32, "GetOverlappedResult");
            g_real_CloseHandle =
                (PFN_CloseHandle)(void*)GetProcAddress(k32, "CloseHandle");
            g_real_LoadLibraryA =
                (PFN_LoadLibraryA)(void*)GetProcAddress(k32, "LoadLibraryA");
            g_real_LoadLibraryW =
                (PFN_LoadLibraryW)(void*)GetProcAddress(k32, "LoadLibraryW");
            g_real_CreateProcessA =
                (PFN_CreateProcessA)(void*)GetProcAddress(k32, "CreateProcessA");
            g_real_CreateProcessW =
                (PFN_CreateProcessW)(void*)GetProcAddress(k32, "CreateProcessW");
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
