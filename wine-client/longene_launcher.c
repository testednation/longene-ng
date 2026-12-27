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

static int is_dotnet_pe_file(const wchar_t* path) {
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    BYTE hdr[4096];
    DWORD nr = 0;
    int is_clr = 0;
    if (ReadFile(f, hdr, sizeof(hdr), &nr, NULL) && nr >= sizeof(IMAGE_DOS_HEADER)) {
        IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)hdr;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
            (DWORD)dos->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + 240 <= nr) {
            BYTE* nt = hdr + dos->e_lfanew;
            DWORD sig = 0;
            memcpy(&sig, nt, 4);
            if (sig == IMAGE_NT_SIGNATURE) {
                WORD magic = 0;
                memcpy(&magic, nt + 4 + sizeof(IMAGE_FILE_HEADER), 2);
                if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                    IMAGE_NT_HEADERS64* nt64 = (IMAGE_NT_HEADERS64*)nt;
                    if (nt64->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR &&
                        nt64->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0) {
                        is_clr = 1;
                    }
                } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
                    IMAGE_NT_HEADERS32* nt32 = (IMAGE_NT_HEADERS32*)nt;
                    if (nt32->OptionalHeader.NumberOfRvaAndSizes > IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR &&
                        nt32->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR].VirtualAddress != 0) {
                        is_clr = 1;
                    }
                }
            }
        }
    }
    CloseHandle(f);
    return is_clr;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        fwprintf(stderr,
                 L"Usage: longene_launcher.exe <longene_wine.dll> <app.exe> [args...]\n");
        return 2;
    }
    const wchar_t* dll_path = argv[1];
    int skip_inject = is_dotnet_pe_file(argv[2]);
    wchar_t cmdline[8192];
    cmdline[0] = L'\0';
    for (int i = 2; i < argc; ++i)
        append_quoted(cmdline, sizeof(cmdline) / sizeof(cmdline[0]), argv[i]);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);

    DWORD create_flags = skip_inject ? 0 : CREATE_SUSPENDED;
    if (!CreateProcessW(NULL, cmdline, NULL, NULL, TRUE, create_flags,
                        NULL, NULL, &si, &pi)) {
        fwprintf(stderr, L"longene_launcher: CreateProcessW failed (%lu)\n",
                 GetLastError());
        return 1;
    }

    if (!skip_inject) {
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
    }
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
