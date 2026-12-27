/* PlugWine Modular Windows Subsystem Translation Layer (wine-client/subsys_shim.h)
 *
 * Translates missing Windows 10/11 user-space subsystems directly inside Wine
 * processes with ZERO extra PE link dependencies (all Win32/COM/WinRT targets
 * resolved dynamically via GetModuleHandleA + raw GetProcAddress):
 *
 *   bit 0 (0x01) winrt     - combase / api-ms-win-core-winrt-* (RoGetActivationFactory, RoActivateInstance)
 *   bit 1 (0x02) shell     - ole32 IFileOperation (full batch/rename/new/delete), shcore DPI/scale, AppUserModelID
 *   bit 2 (0x04) dwm       - dwmapi (Win10/11 dark mode, Mica, corners, composition), user32 touch/DPI awareness
 *   bit 3 (0x08) gdi       - gdi32 dibdrv RoundRect(w<2||h<2) & degenerate Polyline/Polygon guards
 *   bit 4 (0x10) appmodel  - kernelbase/kernel32 AppModel package identity & AppPolicy APIs
 *   bit 5 (0x20) wts       - wtsapi32/kernel32 Terminal Services / session queries
 */
#ifndef PLUGWINE_SUBSYS_SHIM_H
#define PLUGWINE_SUBSYS_SHIM_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

#define PW_SUBSYS_WINRT     0x01u
#define PW_SUBSYS_SHELL     0x02u
#define PW_SUBSYS_DWM       0x04u
#define PW_SUBSYS_GDI       0x08u
#define PW_SUBSYS_APPMODEL  0x10u
#define PW_SUBSYS_WTS       0x20u
#define PW_SUBSYS_WEBVIEW2  0x40u
#define PW_SUBSYS_ALL       0x7Fu

#define PW_SUBSYS_COUNT     7

typedef FARPROC(WINAPI* PW_PFN_GetProcAddress)(HMODULE, LPCSTR);

/* Initialize subsystem masks (from PLUGWINE_SUBSYS env) and save raw GetProcAddress. */
void pw_subsys_init(PW_PFN_GetProcAddress raw_get_proc_address);

/* Clean up locks/allocations on DLL_PROCESS_DETACH. */
void pw_subsys_shutdown(void);

/* Resolve real target pointers for any currently-loaded subsystem DLLs. */
void pw_subsys_resolve_procs(void);

/* Look up a subsystem replacement function for an imported (dll_name, func_name).
 * Returns NULL if the subsystem is disabled or the API is not translated. */
void* pw_subsys_lookup_iat(const char* dll_name, const char* func_name);

/* Intercept dynamic GetProcAddress(hModule, lpProcName) calls for translated APIs.
 * Returns NULL to fall through to raw_get_proc_address. */
FARPROC pw_subsys_intercept_getproc(HMODULE mod, LPCSTR proc_name);

/* Active bitmask (PW_SUBSYS_*) and per-subsystem live translation hit counters. */
uint32_t pw_subsys_get_mask(void);
uint32_t pw_subsys_get_hits(uint32_t subsys_bit);

#endif /* PLUGWINE_SUBSYS_SHIM_H */
