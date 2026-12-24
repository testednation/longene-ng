/* Longene-ng Wine launcher (longene_launcher.exe).
 * Starts the target Windows .exe suspended, injects longene_wine.dll so IAT
 * hooks for CreateFile/DeviceIoControl/CloseHandle are active before main(),
 * resumes the target, and forwards its exit code. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <wchar.h>

static void append_quoted(wchar_t* dst, size_t cap, const wchar_t* arg) {
    size_t len = wcslen(dst);
    if (len > 0 && len + 1 < cap) dst[len++] = L' ';
    int need_quotes = (arg[0] == L'\0' || wcschr(arg, L' ') != NULL ||
                       wcschr(arg, L'\t') != NULL);
    if (need_quotes && len + 1 < cap) dst[len++] = L'"';
    for (const wchar_t* p = arg; *p && len + 2 < cap; ++p) {
        if (*p == L'"') dst[len++] = L'\\';
        dst[len++] = *p;
    }
    if (need_quotes && len + 1 < cap) dst[len++] = L'"';
    dst[len] = L'\0';
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        fwprintf(stderr,
                 L"Usage: longene_launcher.exe <longene_wine.dll> <app.exe> [args...]\n");
        return 2;
    }
    const wchar_t* dll_path = argv[1];
    wchar_t cmdline[8192];
    cmdline[0] = L'\0';
    for (int i = 2; i < argc; ++i)
        append_quoted(cmdline, sizeof(cmdline) / sizeof(cmdline[0]), argv[i]);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);

    if (!CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, CREATE_SUSPENDED,
                        NULL, NULL, &si, &pi)) {
        fwprintf(stderr, L"longene_launcher: CreateProcessW failed (%lu)\n",
                 GetLastError());
        return 1;
    }

    size_t dll_bytes = (wcslen(dll_path) + 1) * sizeof(wchar_t);
    void* remote_mem = VirtualAllocEx(pi.hProcess, NULL, dll_bytes,
                                      MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote_mem &&
        WriteProcessMemory(pi.hProcess, remote_mem, dll_path, dll_bytes, NULL)) {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        LPTHREAD_START_ROUTINE load_lib =
            (LPTHREAD_START_ROUTINE)(void*)GetProcAddress(k32, "LoadLibraryW");
        if (load_lib) {
            HANDLE rt = CreateRemoteThread(pi.hProcess, NULL, 0, load_lib,
                                           remote_mem, 0, NULL);
            if (rt) {
                WaitForSingleObject(rt, 10000);
                CloseHandle(rt);
            }
        }
    }

    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return (int)exit_code;
}

int main(void) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    int rc = wmain(argc, argv);
    if (argv) LocalFree(argv);
    return rc;
}
