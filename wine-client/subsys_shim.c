/* PlugWine Modular Windows Subsystem Translation Layer (wine-client/subsys_shim.c)
 *
 * Compiled into both 64-bit longene_wine.dll and 32-bit longene_wine32.dll.
 * Zero extra PE link dependencies: only kernel32.dll and msvcrt.dll are
 * referenced directly; combase/ole32/gdi32/user32/shell32/shcore/dwmapi/wtsapi32
 * are resolved dynamically through the saved raw GetProcAddress pointer.
 *
 * Environment control:
 *   PLUGWINE_SUBSYS=all          (default when unset)
 *   PLUGWINE_SUBSYS=none         (disable all subsystem translators)
 *   PLUGWINE_SUBSYS=winrt,shell  (enable only listed subsystems)
 *   PLUGWINE_SUBSYS=-winrt,-wts  (start from all, disable listed subsystems)
 */
#include "subsys_shim.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/* ---------------------------------------------------------------------------
 * Global state & env-driven mask
 * --------------------------------------------------------------------------- */
static PW_PFN_GetProcAddress g_raw_GetProcAddress = NULL;
static uint32_t g_subsys_mask = PW_SUBSYS_ALL;
static volatile LONG g_subsys_hits[PW_SUBSYS_COUNT] = {0, 0, 0, 0, 0, 0, 0};
static CRITICAL_SECTION g_subsys_lock;
static int g_subsys_lock_init = 0;

static void record_hit(int idx) {
    if (idx >= 0 && idx < PW_SUBSYS_COUNT) InterlockedIncrement(&g_subsys_hits[idx]);
}

static uint32_t name_to_bit(const char* tok) {
    if (_stricmp(tok, "winrt") == 0) return PW_SUBSYS_WINRT;
    if (_stricmp(tok, "shell") == 0 || _stricmp(tok, "shell-fileop") == 0) return PW_SUBSYS_SHELL;
    if (_stricmp(tok, "dwm") == 0 || _stricmp(tok, "dwm-window") == 0) return PW_SUBSYS_DWM;
    if (_stricmp(tok, "gdi") == 0 || _stricmp(tok, "gdi-dibdrv") == 0) return PW_SUBSYS_GDI;
    if (_stricmp(tok, "appmodel") == 0 || _stricmp(tok, "msix") == 0) return PW_SUBSYS_APPMODEL;
    if (_stricmp(tok, "wts") == 0 || _stricmp(tok, "session") == 0) return PW_SUBSYS_WTS;
    if (_stricmp(tok, "webview2") == 0 || _stricmp(tok, "wv2") == 0) return PW_SUBSYS_WEBVIEW2;
    if (_stricmp(tok, "all") == 0) return PW_SUBSYS_ALL;
    return 0;
}

static void parse_subsys_env(void) {
    char buf[256] = {0};
    DWORD n = GetEnvironmentVariableA("PLUGWINE_SUBSYS", buf, sizeof(buf));
    if (n == 0 || n >= sizeof(buf)) {
        g_subsys_mask = PW_SUBSYS_ALL;
        return;
    }
    if (_stricmp(buf, "none") == 0 || _stricmp(buf, "off") == 0 || strcmp(buf, "0") == 0) {
        g_subsys_mask = 0;
        return;
    }
    if (_stricmp(buf, "all") == 0 || _stricmp(buf, "on") == 0 || strcmp(buf, "1") == 0) {
        g_subsys_mask = PW_SUBSYS_ALL;
        return;
    }
    int has_positive = 0;
    char tmp[256];
    strncpy(tmp, buf, sizeof(tmp) - 1);
    tmp[sizeof(tmp) - 1] = '\0';
    for (char* p = tmp; *p;) {
        while (*p == ' ' || *p == ',' || *p == ';') ++p;
        if (!*p) break;
        if (*p != '-') { has_positive = 1; break; }
        while (*p && *p != ',' && *p != ';') ++p;
    }
    uint32_t mask = has_positive ? 0u : PW_SUBSYS_ALL;
    char* p = buf;
    while (*p) {
        while (*p == ' ' || *p == ',' || *p == ';') ++p;
        if (!*p) break;
        char* start = p;
        while (*p && *p != ',' && *p != ';' && *p != ' ') ++p;
        char saved = *p;
        *p = '\0';
        if (start[0] == '-') {
            mask &= ~name_to_bit(start + 1);
        } else {
            mask |= name_to_bit(start);
        }
        *p = saved;
    }
    g_subsys_mask = mask;
}

static FARPROC raw_proc(HMODULE m, const char* name) {
    if (!m || !name) return NULL;
    return g_raw_GetProcAddress ? g_raw_GetProcAddress(m, name)
                                : GetProcAddress(m, name);
}

/* ---------------------------------------------------------------------------
 * Minimal GUID & COM/WinRT helpers (zero ole32/combase link deps)
 * --------------------------------------------------------------------------- */
typedef struct {
    DWORD Data1;
    WORD Data2;
    WORD Data3;
    BYTE Data4[8];
} PW_GUID;

static int pw_guid_eq(const void* a, const void* b) {
    return a && b && memcmp(a, b, sizeof(PW_GUID)) == 0;
}

static const PW_GUID kPW_IID_IUnknown = {
    0x00000000u, 0x0000u, 0x0000u,
    {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const PW_GUID kPW_IID_IInspectable = {
    0xaf86e2e0u, 0xb12du, 0x4c6au,
    {0x9c, 0x5a, 0xd7, 0xaa, 0x65, 0x10, 0x1e, 0x90}};
static const PW_GUID kPW_IID_IActivationFactory = {
    0x00000035u, 0x0000u, 0x0000u,
    {0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const PW_GUID kPW_IID_IAgileObject = {
    0x94ea2b94u, 0xe9ccu, 0x49e0u,
    {0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90}};

static const PW_GUID kPW_CLSID_FileOperation = {
    0x3ad05575u, 0x8857u, 0x4850u,
    {0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09}};
static const PW_GUID kPW_IID_IFileOperation = {
    0x947aab5fu, 0x0a5cu, 0x4c13u,
    {0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8}};
static const PW_GUID kPW_IID_IShellItem = {
    0x43826d1eu, 0xe718u, 0x42eeu,
    {0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe}};
static const PW_GUID kPW_IID_IShellItemArray = {
    0xb63ea76du, 0x1f85u, 0x456fu,
    {0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b}};

/* WinRT interface GUIDs */
static const PW_GUID kPW_IID_IUISettings3 = {
    0x03021be4u, 0x5254u, 0x4781u,
    {0x81, 0x94, 0x51, 0x68, 0xf7, 0xd0, 0x6d, 0x7b}};
static const PW_GUID kPW_IID_IApiInformationStatics = {
    0x997439feu, 0xf681u, 0x4a11u,
    {0xb4, 0x16, 0xc1, 0x3a, 0x47, 0xe8, 0xba, 0x36}};
static const PW_GUID kPW_IID_INetworkInformationStatics = {
    0x5074f851u, 0x950du, 0x4165u,
    {0x9c, 0x15, 0x36, 0x56, 0x19, 0x48, 0x1e, 0xea}};
static const PW_GUID kPW_IID_IConnectionProfile = {
    0x71ba143cu, 0x598eu, 0x49d0u,
    {0x84, 0xeb, 0x8f, 0xeb, 0xae, 0xdc, 0xc1, 0x95}};
static const PW_GUID kPW_IID_IAsyncCausalityTracerStatics = {
    0x50850b26u, 0x267eu, 0x451bu,
    {0xa8, 0x90, 0xab, 0x6a, 0x37, 0x02, 0x45, 0xee}};

typedef void* PW_HSTRING;
typedef const WCHAR*(WINAPI* PFN_WindowsGetStringRawBuffer)(PW_HSTRING, UINT32*);
typedef HRESULT(WINAPI* PFN_WindowsCreateString)(const WCHAR*, UINT32, PW_HSTRING*);
typedef HRESULT(WINAPI* PFN_RoGetActivationFactory)(PW_HSTRING, const void*, void**);
typedef HRESULT(WINAPI* PFN_RoActivateInstance)(PW_HSTRING, void**);
typedef HRESULT(WINAPI* PFN_RoGetParameterizedTypeInstanceIID)(UINT32, const WCHAR**, void*, PW_GUID*, void**);
typedef HRESULT(WINAPI* PFN_CoCreateInstance)(const void*, void*, DWORD, const void*, void**);
typedef void*(WINAPI* PFN_CoTaskMemAlloc)(SIZE_T);
typedef void(WINAPI* PFN_CoTaskMemFree)(void*);

static PFN_WindowsGetStringRawBuffer g_real_WindowsGetStringRawBuffer = NULL;
static PFN_WindowsCreateString g_real_WindowsCreateString = NULL;
static PFN_RoGetActivationFactory g_real_RoGetActivationFactory = NULL;
static PFN_RoActivateInstance g_real_RoActivateInstance = NULL;
static PFN_RoGetParameterizedTypeInstanceIID g_real_RoGetParameterizedTypeInstanceIID = NULL;
static PFN_CoCreateInstance g_real_CoCreateInstance = NULL;
static PFN_CoTaskMemAlloc g_real_CoTaskMemAlloc = NULL;
static PFN_CoTaskMemFree g_real_CoTaskMemFree = NULL;

static const WCHAR* pw_hstring_str(PW_HSTRING hs) {
    if (!hs) return NULL;
    if (g_real_WindowsGetStringRawBuffer) {
        UINT32 len = 0;
        return g_real_WindowsGetStringRawBuffer(hs, &len);
    }
    return NULL;
}

/* ===========================================================================
 * SUBSYSTEM 1: WinRT Runtime & Activation Translator (combase.dll)
 * =========================================================================== */
typedef struct {
    BYTE A;
    BYTE R;
    BYTE G;
    BYTE B;
} PW_UIColor;

/* --- 1A. Windows.UI.ViewManagement.UISettings (IUISettings3) --- */
typedef struct PW_UISettings PW_UISettings;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_UISettings*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_UISettings*);
    ULONG(WINAPI* Release)(PW_UISettings*);
    HRESULT(WINAPI* GetIids)(PW_UISettings*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(PW_UISettings*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(PW_UISettings*, int*);
    HRESULT(WINAPI* GetColorValue)(PW_UISettings*, int, PW_UIColor*);
} PW_UISettingsVtbl;

struct PW_UISettings {
    const PW_UISettingsVtbl* lpVtbl;
    LONG ref;
};

static ULONG WINAPI pw_ui_AddRef(PW_UISettings* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_ui_Release(PW_UISettings* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) free(s);
    return r;
}
static HRESULT WINAPI pw_ui_QueryInterface(PW_UISettings* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) ||
        pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject) ||
        pw_guid_eq(riid, &kPW_IID_IUISettings3)) {
        *ppv = s;
        pw_ui_AddRef(s);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI pw_ui_GetIids(PW_UISettings* s, ULONG* c, void** iids) {
    (void)s; if (c) *c = 0; if (iids) *iids = NULL; return S_OK;
}
static HRESULT WINAPI pw_ui_GetRuntimeClassName(PW_UISettings* s, PW_HSTRING* name) {
    (void)s;
    if (!name) return E_POINTER;
    *name = NULL;
    if (g_real_WindowsCreateString) {
        const WCHAR* cls = L"Windows.UI.ViewManagement.UISettings";
        return g_real_WindowsCreateString(cls, (UINT32)wcslen(cls), name);
    }
    return S_OK;
}
static HRESULT WINAPI pw_ui_GetTrustLevel(PW_UISettings* s, int* lvl) {
    (void)s; if (lvl) *lvl = 0; return S_OK;
}
static HRESULT WINAPI pw_ui_GetColorValue(PW_UISettings* s, int color_type, PW_UIColor* out) {
    (void)s;
    if (!out) return E_POINTER;
    record_hit(0);
    /* Standard Windows 10/11 Light Theme palette (UIColorType enum 0..8) */
    switch (color_type) {
        case 0: /* Background */   out->A = 255; out->R = 255; out->G = 255; out->B = 255; break;
        case 1: /* Foreground */   out->A = 255; out->R = 0;   out->G = 0;   out->B = 0;   break;
        case 2: /* AccentDark3 */  out->A = 255; out->R = 0;   out->G = 57;  out->B = 102; break;
        case 3: /* AccentDark2 */  out->A = 255; out->R = 0;   out->G = 78;  out->B = 140; break;
        case 4: /* AccentDark1 */  out->A = 255; out->R = 0;   out->G = 103; out->B = 184; break;
        case 5: /* Accent */       out->A = 255; out->R = 0;   out->G = 120; out->B = 215; break;
        case 6: /* AccentLight1 */ out->A = 255; out->R = 66;  out->G = 156; out->B = 227; break;
        case 7: /* AccentLight2 */ out->A = 255; out->R = 118; out->G = 185; out->B = 237; break;
        case 8: /* AccentLight3 */ out->A = 255; out->R = 166; out->G = 216; out->B = 255; break;
        default:                   out->A = 255; out->R = 0;   out->G = 120; out->B = 215; break;
    }
    return S_OK;
}
static const PW_UISettingsVtbl g_pw_ui_vtbl = {
    pw_ui_QueryInterface, pw_ui_AddRef, pw_ui_Release,
    pw_ui_GetIids, pw_ui_GetRuntimeClassName, pw_ui_GetTrustLevel,
    pw_ui_GetColorValue
};
static PW_UISettings* pw_create_ui_settings(void) {
    PW_UISettings* u = (PW_UISettings*)calloc(1, sizeof(PW_UISettings));
    if (u) { u->lpVtbl = &g_pw_ui_vtbl; u->ref = 1; }
    return u;
}

/* --- 1B. Windows.Foundation.Metadata.ApiInformation --- */
typedef struct PW_ApiInfo PW_ApiInfo;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_ApiInfo*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_ApiInfo*);
    ULONG(WINAPI* Release)(PW_ApiInfo*);
    HRESULT(WINAPI* GetIids)(PW_ApiInfo*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(PW_ApiInfo*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(PW_ApiInfo*, int*);
    HRESULT(WINAPI* IsTypePresent)(PW_ApiInfo*, PW_HSTRING, BOOLEAN*);
    HRESULT(WINAPI* IsMethodPresent)(PW_ApiInfo*, PW_HSTRING, PW_HSTRING, BOOLEAN*);
    HRESULT(WINAPI* IsMethodPresentWithArity)(PW_ApiInfo*, PW_HSTRING, PW_HSTRING, UINT32, BOOLEAN*);
    HRESULT(WINAPI* IsEventPresent)(PW_ApiInfo*, PW_HSTRING, PW_HSTRING, BOOLEAN*);
    HRESULT(WINAPI* IsPropertyPresent)(PW_ApiInfo*, PW_HSTRING, PW_HSTRING, BOOLEAN*);
    HRESULT(WINAPI* IsReadOnlyPropertyPresent)(PW_ApiInfo*, PW_HSTRING, PW_HSTRING, BOOLEAN*);
    HRESULT(WINAPI* IsWriteablePropertyPresent)(PW_ApiInfo*, PW_HSTRING, PW_HSTRING, BOOLEAN*);
    HRESULT(WINAPI* IsEnumNamedValuePresent)(PW_ApiInfo*, PW_HSTRING, PW_HSTRING, BOOLEAN*);
    HRESULT(WINAPI* IsApiContractPresentByMajor)(PW_ApiInfo*, PW_HSTRING, UINT16, BOOLEAN*);
    HRESULT(WINAPI* IsApiContractPresentByMajorAndMinor)(PW_ApiInfo*, PW_HSTRING, UINT16, UINT16, BOOLEAN*);
} PW_ApiInfoVtbl;

struct PW_ApiInfo {
    const PW_ApiInfoVtbl* lpVtbl;
    LONG ref;
};

static int pw_is_known_winrt_class(const WCHAR* cls) {
    if (!cls) return 0;
    return wcscmp(cls, L"Windows.UI.ViewManagement.UISettings") == 0 ||
           wcscmp(cls, L"Windows.Foundation.Metadata.ApiInformation") == 0 ||
           wcscmp(cls, L"Windows.Networking.Connectivity.NetworkInformation") == 0 ||
           wcscmp(cls, L"Windows.Security.Authentication.Web.Core.WebAuthenticationCoreManager") == 0 ||
           wcscmp(cls, L"Windows.System.Profile.PlatformDiagnosticsAndUsageDataSettings") == 0 ||
           wcscmp(cls, L"Windows.System.Profile.EducationSettings") == 0 ||
           wcscmp(cls, L"Windows.System.Diagnostics.Telemetry.PlatformTelemetryClient") == 0 ||
           wcscmp(cls, L"Windows.Foundation.Diagnostics.AsyncCausalityTracer") == 0 ||
           wcscmp(cls, L"Windows.ApplicationModel.Package") == 0 ||
           wcscmp(cls, L"Windows.Storage.ApplicationData") == 0 ||
           wcscmp(cls, L"Windows.System.Launcher") == 0 ||
           wcscmp(cls, L"Windows.System.DispatcherQueue") == 0 ||
           wcscmp(cls, L"Windows.UI.Composition.Core.CompositorController") == 0 ||
           wcscmp(cls, L"Windows.UI.Composition.Compositor") == 0;
}

static ULONG WINAPI pw_ai_AddRef(PW_ApiInfo* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_ai_Release(PW_ApiInfo* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) free(s);
    return r;
}
static HRESULT WINAPI pw_ai_QueryInterface(PW_ApiInfo* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) ||
        pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject) ||
        pw_guid_eq(riid, &kPW_IID_IApiInformationStatics)) {
        *ppv = s;
        pw_ai_AddRef(s);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI pw_ai_GetIids(PW_ApiInfo* s, ULONG* c, void** iids) {
    (void)s; if (c) *c = 0; if (iids) *iids = NULL; return S_OK;
}
static HRESULT WINAPI pw_ai_GetRuntimeClassName(PW_ApiInfo* s, PW_HSTRING* name) {
    (void)s; if (name) *name = NULL; return S_OK;
}
static HRESULT WINAPI pw_ai_GetTrustLevel(PW_ApiInfo* s, int* lvl) {
    (void)s; if (lvl) *lvl = 0; return S_OK;
}
static HRESULT WINAPI pw_ai_IsTypePresent(PW_ApiInfo* s, PW_HSTRING type_name, BOOLEAN* out) {
    (void)s;
    if (!out) return E_POINTER;
    record_hit(0);
    const WCHAR* w = pw_hstring_str(type_name);
    *out = pw_is_known_winrt_class(w) ? TRUE : FALSE;
    return S_OK;
}
static HRESULT WINAPI pw_ai_IsMethodPresent(PW_ApiInfo* s, PW_HSTRING t, PW_HSTRING m, BOOLEAN* out) {
    (void)s; (void)m;
    if (!out) return E_POINTER;
    record_hit(0);
    *out = pw_is_known_winrt_class(pw_hstring_str(t)) ? TRUE : FALSE;
    return S_OK;
}
static HRESULT WINAPI pw_ai_IsMethodPresentArity(PW_ApiInfo* s, PW_HSTRING t, PW_HSTRING m, UINT32 a, BOOLEAN* out) {
    (void)a; return pw_ai_IsMethodPresent(s, t, m, out);
}
static HRESULT WINAPI pw_ai_IsMemberFalse(PW_ApiInfo* s, PW_HSTRING t, PW_HSTRING m, BOOLEAN* out) {
    (void)s; (void)t; (void)m;
    if (!out) return E_POINTER;
    record_hit(0);
    *out = FALSE;
    return S_OK;
}
static HRESULT WINAPI pw_ai_IsApiContractMajor(PW_ApiInfo* s, PW_HSTRING contract, UINT16 major, BOOLEAN* out) {
    (void)s;
    if (!out) return E_POINTER;
    record_hit(0);
    const WCHAR* w = pw_hstring_str(contract);
    if (w && wcscmp(w, L"Windows.Foundation.UniversalApiContract") == 0 && major <= 10)
        *out = TRUE;
    else
        *out = FALSE;
    return S_OK;
}
static HRESULT WINAPI pw_ai_IsApiContractMajorMinor(PW_ApiInfo* s, PW_HSTRING contract, UINT16 major, UINT16 minor, BOOLEAN* out) {
    (void)minor; return pw_ai_IsApiContractMajor(s, contract, major, out);
}
static const PW_ApiInfoVtbl g_pw_ai_vtbl = {
    pw_ai_QueryInterface, pw_ai_AddRef, pw_ai_Release,
    pw_ai_GetIids, pw_ai_GetRuntimeClassName, pw_ai_GetTrustLevel,
    pw_ai_IsTypePresent, pw_ai_IsMethodPresent, pw_ai_IsMethodPresentArity,
    pw_ai_IsMemberFalse, pw_ai_IsMemberFalse, pw_ai_IsMemberFalse,
    pw_ai_IsMemberFalse, pw_ai_IsMemberFalse,
    pw_ai_IsApiContractMajor, pw_ai_IsApiContractMajorMinor
};

/* --- 1C. Windows.Networking.Connectivity.NetworkInformation + IConnectionProfile --- */
typedef struct PW_ConnProfile PW_ConnProfile;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_ConnProfile*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_ConnProfile*);
    ULONG(WINAPI* Release)(PW_ConnProfile*);
    HRESULT(WINAPI* GetIids)(PW_ConnProfile*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(PW_ConnProfile*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(PW_ConnProfile*, int*);
    HRESULT(WINAPI* get_ProfileName)(PW_ConnProfile*, PW_HSTRING*);
    HRESULT(WINAPI* GetNetworkConnectivityLevel)(PW_ConnProfile*, int*);
} PW_ConnProfileVtbl;
struct PW_ConnProfile { const PW_ConnProfileVtbl* lpVtbl; LONG ref; };

static ULONG WINAPI pw_cp_AddRef(PW_ConnProfile* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_cp_Release(PW_ConnProfile* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) free(s);
    return r;
}
static HRESULT WINAPI pw_cp_QueryInterface(PW_ConnProfile* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) ||
        pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject) ||
        pw_guid_eq(riid, &kPW_IID_IConnectionProfile)) {
        *ppv = s; pw_cp_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_cp_GetIids(PW_ConnProfile* s, ULONG* c, void** iids) {
    (void)s; if (c) *c = 0; if (iids) *iids = NULL; return S_OK;
}
static HRESULT WINAPI pw_cp_GetRuntimeClassName(PW_ConnProfile* s, PW_HSTRING* n) {
    (void)s; if (n) *n = NULL; return S_OK;
}
static HRESULT WINAPI pw_cp_GetTrustLevel(PW_ConnProfile* s, int* l) {
    (void)s; if (l) *l = 0; return S_OK;
}
static HRESULT WINAPI pw_cp_get_ProfileName(PW_ConnProfile* s, PW_HSTRING* out) {
    (void)s;
    if (!out) return E_POINTER;
    *out = NULL;
    if (g_real_WindowsCreateString)
        return g_real_WindowsCreateString(L"PlugWine Ethernet", 17, out);
    return S_OK;
}
static HRESULT WINAPI pw_cp_GetConnectivityLevel(PW_ConnProfile* s, int* out) {
    (void)s;
    if (!out) return E_POINTER;
    *out = 3; /* NetworkConnectivityLevel_InternetAccess */
    return S_OK;
}
static const PW_ConnProfileVtbl g_pw_cp_vtbl = {
    pw_cp_QueryInterface, pw_cp_AddRef, pw_cp_Release,
    pw_cp_GetIids, pw_cp_GetRuntimeClassName, pw_cp_GetTrustLevel,
    pw_cp_get_ProfileName, pw_cp_GetConnectivityLevel
};

typedef struct PW_NetInfo PW_NetInfo;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_NetInfo*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_NetInfo*);
    ULONG(WINAPI* Release)(PW_NetInfo*);
    HRESULT(WINAPI* GetIids)(PW_NetInfo*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(PW_NetInfo*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(PW_NetInfo*, int*);
    HRESULT(WINAPI* GetConnectionProfiles)(PW_NetInfo*, void**);
    HRESULT(WINAPI* GetInternetConnectionProfile)(PW_NetInfo*, PW_ConnProfile**);
    HRESULT(WINAPI* GetLanIdentifiers)(PW_NetInfo*, void**);
    HRESULT(WINAPI* GetHostNames)(PW_NetInfo*, void**);
    HRESULT(WINAPI* GetProxyConfigurationAsync)(PW_NetInfo*, void*, void**);
    HRESULT(WINAPI* GetSortedEndpointPairs)(PW_NetInfo*, void*, int, void**);
    HRESULT(WINAPI* add_NetworkStatusChanged)(PW_NetInfo*, void*, int64_t*);
    HRESULT(WINAPI* remove_NetworkStatusChanged)(PW_NetInfo*, int64_t);
} PW_NetInfoVtbl;
struct PW_NetInfo { const PW_NetInfoVtbl* lpVtbl; LONG ref; };

static ULONG WINAPI pw_ni_AddRef(PW_NetInfo* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_ni_Release(PW_NetInfo* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) free(s);
    return r;
}
static HRESULT WINAPI pw_ni_QueryInterface(PW_NetInfo* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) ||
        pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject) ||
        pw_guid_eq(riid, &kPW_IID_INetworkInformationStatics)) {
        *ppv = s; pw_ni_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_ni_GetIids(PW_NetInfo* s, ULONG* c, void** iids) {
    (void)s; if (c) *c = 0; if (iids) *iids = NULL; return S_OK;
}
static HRESULT WINAPI pw_ni_GetRuntimeClassName(PW_NetInfo* s, PW_HSTRING* n) {
    (void)s; if (n) *n = NULL; return S_OK;
}
static HRESULT WINAPI pw_ni_GetTrustLevel(PW_NetInfo* s, int* l) {
    (void)s; if (l) *l = 0; return S_OK;
}
static HRESULT WINAPI pw_ni_NotImpl1(PW_NetInfo* s, void** out) {
    (void)s; if (out) *out = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI pw_ni_GetInternetConnectionProfile(PW_NetInfo* s, PW_ConnProfile** out) {
    (void)s;
    if (!out) return E_POINTER;
    record_hit(0);
    PW_ConnProfile* cp = (PW_ConnProfile*)calloc(1, sizeof(PW_ConnProfile));
    if (!cp) return E_OUTOFMEMORY;
    cp->lpVtbl = &g_pw_cp_vtbl;
    cp->ref = 1;
    *out = cp;
    return S_OK;
}
static HRESULT WINAPI pw_ni_ProxyAsync(PW_NetInfo* s, void* uri, void** out) {
    (void)s; (void)uri; if (out) *out = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI pw_ni_SortedPairs(PW_NetInfo* s, void* pairs, int opts, void** out) {
    (void)s; (void)pairs; (void)opts; if (out) *out = NULL; return E_NOTIMPL;
}
static HRESULT WINAPI pw_ni_AddChanged(PW_NetInfo* s, void* h, int64_t* tok) {
    (void)s; (void)h; if (tok) *tok = 1; return S_OK;
}
static HRESULT WINAPI pw_ni_RemoveChanged(PW_NetInfo* s, int64_t tok) {
    (void)s; (void)tok; return S_OK;
}
static const PW_NetInfoVtbl g_pw_ni_vtbl = {
    pw_ni_QueryInterface, pw_ni_AddRef, pw_ni_Release,
    pw_ni_GetIids, pw_ni_GetRuntimeClassName, pw_ni_GetTrustLevel,
    pw_ni_NotImpl1, pw_ni_GetInternetConnectionProfile, pw_ni_NotImpl1,
    pw_ni_NotImpl1, pw_ni_ProxyAsync, pw_ni_SortedPairs,
    pw_ni_AddChanged, pw_ni_RemoveChanged
};

/* --- 1D. Generic IActivationFactory / safe IInspectable stub for telemetry/WAM/MSIX --- */
typedef struct PW_WinrtFactory PW_WinrtFactory;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_WinrtFactory*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_WinrtFactory*);
    ULONG(WINAPI* Release)(PW_WinrtFactory*);
    HRESULT(WINAPI* GetIids)(PW_WinrtFactory*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(PW_WinrtFactory*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(PW_WinrtFactory*, int*);
    HRESULT(WINAPI* ActivateInstance)(PW_WinrtFactory*, void**);
    /* Safe padding methods (slots 7..15) so statics calls return clean E_NOTIMPL instead of crashing */
    HRESULT(WINAPI* Slot7)(PW_WinrtFactory*, void*, void*, void*);
    HRESULT(WINAPI* Slot8)(PW_WinrtFactory*, void*, void*, void*);
    HRESULT(WINAPI* Slot9)(PW_WinrtFactory*, void*, void*, void*);
    HRESULT(WINAPI* Slot10)(PW_WinrtFactory*, void*, void*, void*);
    HRESULT(WINAPI* Slot11)(PW_WinrtFactory*, void*, void*, void*);
    HRESULT(WINAPI* Slot12)(PW_WinrtFactory*, void*, void*, void*);
} PW_WinrtFactoryVtbl;

struct PW_WinrtFactory {
    const PW_WinrtFactoryVtbl* lpVtbl;
    LONG ref;
    int kind; /* 1=UISettings factory, 2=generic safe statics/factory */
    PW_GUID accepted_iid;
    WCHAR cls_name[128];
};

static ULONG WINAPI pw_wf_AddRef(PW_WinrtFactory* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_wf_Release(PW_WinrtFactory* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) free(s);
    return r;
}
static HRESULT WINAPI pw_wf_QueryInterface(PW_WinrtFactory* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) ||
        pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject) ||
        pw_guid_eq(riid, &kPW_IID_IActivationFactory) ||
        pw_guid_eq(riid, &s->accepted_iid)) {
        *ppv = s; pw_wf_AddRef(s); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI pw_wf_GetIids(PW_WinrtFactory* s, ULONG* c, void** iids) {
    (void)s; if (c) *c = 0; if (iids) *iids = NULL; return S_OK;
}
static HRESULT WINAPI pw_wf_GetRuntimeClassName(PW_WinrtFactory* s, PW_HSTRING* n) {
    if (!n) return E_POINTER;
    *n = NULL;
    if (g_real_WindowsCreateString && s->cls_name[0])
        return g_real_WindowsCreateString(s->cls_name, (UINT32)wcslen(s->cls_name), n);
    return S_OK;
}
static HRESULT WINAPI pw_wf_GetTrustLevel(PW_WinrtFactory* s, int* l) {
    (void)s; if (l) *l = 0; return S_OK;
}
typedef struct PW_CompObj PW_CompObj;
static PW_CompObj* pw_comp_new(int kind, PW_CompObj* comp);

static HRESULT WINAPI pw_wf_ActivateInstance(PW_WinrtFactory* s, void** out) {
    if (!out) return E_POINTER;
    if (s->kind == 1) {
        PW_UISettings* u = pw_create_ui_settings();
        if (!u) return E_OUTOFMEMORY;
        *out = u;
        return S_OK;
    }
    if (s->kind == 3) {
        PW_CompObj* c = pw_comp_new(1, NULL);
        if (!c) return E_OUTOFMEMORY;
        *out = c;
        return S_OK;
    }
    if (s->kind == 4) {
        PW_CompObj* c = pw_comp_new(2, NULL);
        if (!c) return E_OUTOFMEMORY;
        *out = c;
        return S_OK;
    }
    *out = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI pw_wf_SlotStub(PW_WinrtFactory* s, void* a, void* b, void* c) {
    (void)s; (void)a; (void)b; (void)c;
    return E_NOTIMPL;
}
static const PW_WinrtFactoryVtbl g_pw_wf_vtbl = {
    pw_wf_QueryInterface, pw_wf_AddRef, pw_wf_Release,
    pw_wf_GetIids, pw_wf_GetRuntimeClassName, pw_wf_GetTrustLevel,
    pw_wf_ActivateInstance,
    pw_wf_SlotStub, pw_wf_SlotStub, pw_wf_SlotStub,
    pw_wf_SlotStub, pw_wf_SlotStub, pw_wf_SlotStub
};

/* --- 1E. Windows.Foundation.Diagnostics.AsyncCausalityTracer (IAsyncCausalityTracerStatics) --- */
typedef struct PW_AsyncTracer PW_AsyncTracer;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_AsyncTracer*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_AsyncTracer*);
    ULONG(WINAPI* Release)(PW_AsyncTracer*);
    HRESULT(WINAPI* GetIids)(PW_AsyncTracer*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(PW_AsyncTracer*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(PW_AsyncTracer*, int*);
    HRESULT(WINAPI* TraceOperationCreation)(PW_AsyncTracer*, int, int, PW_GUID, uint64_t, PW_HSTRING, uint64_t);
    HRESULT(WINAPI* TraceOperationCompletion)(PW_AsyncTracer*, int, int, PW_GUID, uint64_t, int);
    HRESULT(WINAPI* TraceOperationRelation)(PW_AsyncTracer*, int, int, PW_GUID, uint64_t, int);
    HRESULT(WINAPI* TraceSynchronousWorkStart)(PW_AsyncTracer*, int, int, PW_GUID, uint64_t, int);
    HRESULT(WINAPI* TraceSynchronousWorkCompletion)(PW_AsyncTracer*, int, int, int);
    HRESULT(WINAPI* add_TracingStatusChanged)(PW_AsyncTracer*, void*, int64_t*);
    HRESULT(WINAPI* remove_TracingStatusChanged)(PW_AsyncTracer*, int64_t);
} PW_AsyncTracerVtbl;

struct PW_AsyncTracer {
    const PW_AsyncTracerVtbl* lpVtbl;
    LONG ref;
};

static ULONG WINAPI pw_at_AddRef(PW_AsyncTracer* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_at_Release(PW_AsyncTracer* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) free(s);
    return r;
}
static HRESULT WINAPI pw_at_QueryInterface(PW_AsyncTracer* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) ||
        pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject) ||
        pw_guid_eq(riid, &kPW_IID_IAsyncCausalityTracerStatics)) {
        *ppv = s; pw_at_AddRef(s); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI pw_at_GetIids(PW_AsyncTracer* s, ULONG* c, void** iids) {
    (void)s; if (c) *c = 0; if (iids) *iids = NULL; return S_OK;
}
static HRESULT WINAPI pw_at_GetRuntimeClassName(PW_AsyncTracer* s, PW_HSTRING* n) {
    (void)s;
    if (!n) return E_POINTER;
    *n = NULL;
    if (g_real_WindowsCreateString) {
        const WCHAR* cls = L"Windows.Foundation.Diagnostics.AsyncCausalityTracer";
        return g_real_WindowsCreateString(cls, (UINT32)wcslen(cls), n);
    }
    return S_OK;
}
static HRESULT WINAPI pw_at_GetTrustLevel(PW_AsyncTracer* s, int* l) {
    (void)s; if (l) *l = 0; return S_OK;
}
static HRESULT WINAPI pw_at_TraceOpCreate(PW_AsyncTracer* s, int tl, int src, PW_GUID pid, uint64_t oid, PW_HSTRING nm, uint64_t rel) {
    (void)s; (void)tl; (void)src; (void)pid; (void)oid; (void)nm; (void)rel;
    record_hit(0);
    return S_OK;
}
static HRESULT WINAPI pw_at_TraceOp5(PW_AsyncTracer* s, int tl, int src, PW_GUID pid, uint64_t oid, int st) {
    (void)s; (void)tl; (void)src; (void)pid; (void)oid; (void)st;
    record_hit(0);
    return S_OK;
}
static HRESULT WINAPI pw_at_TraceSyncEnd(PW_AsyncTracer* s, int tl, int src, int w) {
    (void)s; (void)tl; (void)src; (void)w;
    record_hit(0);
    return S_OK;
}
static HRESULT WINAPI pw_at_AddChanged(PW_AsyncTracer* s, void* h, int64_t* tok) {
    (void)s; (void)h;
    record_hit(0);
    if (tok) *tok = 1;
    return S_OK;
}
static HRESULT WINAPI pw_at_RemoveChanged(PW_AsyncTracer* s, int64_t tok) {
    (void)s; (void)tok;
    record_hit(0);
    return S_OK;
}
static const PW_AsyncTracerVtbl g_pw_at_vtbl = {
    pw_at_QueryInterface, pw_at_AddRef, pw_at_Release,
    pw_at_GetIids, pw_at_GetRuntimeClassName, pw_at_GetTrustLevel,
    pw_at_TraceOpCreate, pw_at_TraceOp5, pw_at_TraceOp5,
    pw_at_TraceOp5, pw_at_TraceSyncEnd,
    pw_at_AddChanged, pw_at_RemoveChanged
};

/* --- 1F. Minimal SHA-1 & WinRT RFC 4122 v5 Parameterized IID synthesis --- */
static uint32_t pw_rol32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

static void pw_sha1_compute(const uint8_t* data, size_t len, uint8_t out[20]) {
    uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu,
             h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
    size_t total = ((len + 9 + 63) / 64) * 64;
    uint8_t* msg = (uint8_t*)calloc(1, total);
    if (!msg) { memset(out, 0, 20); return; }
    if (len) memcpy(msg, data, len);
    msg[len] = 0x80u;
    uint64_t bits = (uint64_t)len * 8u;
    for (int i = 0; i < 8; ++i) msg[total - 1 - i] = (uint8_t)((bits >> (i * 8)) & 0xFFu);

    for (size_t off = 0; off < total; off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) {
            const uint8_t* p = msg + off + i * 4;
            w[i] = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                   ((uint32_t)p[2] << 8) | (uint32_t)p[3];
        }
        for (int i = 16; i < 80; ++i)
            w[i] = pw_rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20)      { f = (b & c) | ((~b) & d);          k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d;                      k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d);   k = 0x8F1BBCDCu; }
            else             { f = b ^ c ^ d;                      k = 0xCA62C1D6u; }
            uint32_t tmp = pw_rol32(a, 5) + f + e + k + w[i];
            e = d; d = c; c = pw_rol32(b, 30); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    free(msg);
    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; ++i) {
        out[i * 4 + 0] = (uint8_t)(hs[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(hs[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(hs[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(hs[i]);
    }
}

static const char* pw_winrt_known_piface_guid(const WCHAR* name) {
    if (!name) return NULL;
    if (wcscmp(name, L"Windows.Foundation.IAsyncOperation`1") == 0)
        return "{9fc2b0bb-e446-44e2-aa61-9cab8f636af2}";
    if (wcscmp(name, L"Windows.Foundation.IAsyncOperationWithProgress`2") == 0)
        return "{b5d036d7-e297-498f-ba60-0289e76e23dd}";
    if (wcscmp(name, L"Windows.Foundation.AsyncOperationCompletedHandler`1") == 0)
        return "{fcdcf02c-e5d8-4478-915a-4d90b74b83a5}";
    if (wcscmp(name, L"Windows.Foundation.TypedEventHandler`2") == 0)
        return "{9de1c534-6ae1-11e0-84e1-18a905bcc53f}";
    if (wcscmp(name, L"Windows.Foundation.EventHandler`1") == 0)
        return "{9de1c535-6ae1-11e0-84e1-18a905bcc53f}";
    if (wcscmp(name, L"Windows.Foundation.IReference`1") == 0)
        return "{61c17706-2d65-11e0-9ae8-d48564015472}";
    if (wcscmp(name, L"Windows.Foundation.Collections.IVector`1") == 0)
        return "{913337e9-11a1-4345-a3a2-4e7f956e222d}";
    if (wcscmp(name, L"Windows.Foundation.Collections.IVectorView`1") == 0)
        return "{bbe1fa4c-b0e3-4583-baef-1f1b2e483e56}";
    if (wcscmp(name, L"Windows.Foundation.Collections.IIterable`1") == 0)
        return "{faa585ea-6214-4217-afda-7f46de5869b3}";
    if (wcscmp(name, L"Windows.Foundation.Collections.IIterator`1") == 0)
        return "{6a79e863-4300-459a-9966-cbb660963ee1}";
    if (wcscmp(name, L"Windows.Foundation.Collections.IMap`2") == 0)
        return "{3c2925fe-8519-45c1-aa79-197b6718c1c1}";
    if (wcscmp(name, L"Windows.Foundation.Collections.IMapView`2") == 0)
        return "{e480ce40-a338-4ada-adcf-272272e48cb9}";
    if (wcscmp(name, L"Windows.Foundation.Collections.IKeyValuePair`2") == 0)
        return "{02b51929-c1c4-4a7e-8940-0312b5c18500}";
    return NULL;
}

static HRESULT WINAPI hook_RoGetParameterizedTypeInstanceIID(UINT32 nameElementCount,
                                                             const WCHAR** nameElements,
                                                             void* metaDataLocator,
                                                             PW_GUID* iid,
                                                             void** pExtra) {
    if (!iid) return E_POINTER;
    if (pExtra) *pExtra = NULL;
    if (g_real_RoGetParameterizedTypeInstanceIID) {
        PW_GUID native_iid = {0};
        HRESULT hr = g_real_RoGetParameterizedTypeInstanceIID(
            nameElementCount, nameElements, metaDataLocator, &native_iid, pExtra);
        static const PW_GUID kZeroGuid = {0};
        if (SUCCEEDED(hr) && memcmp(&native_iid, &kZeroGuid, sizeof(PW_GUID)) != 0) {
            *iid = native_iid;
            return hr;
        }
        if (!(g_subsys_mask & PW_SUBSYS_WINRT)) return hr;
    }
    if (!nameElements || nameElementCount == 0) return E_INVALIDARG;

    record_hit(0);
    /* WinRT parameterized IID namespace UUID (RFC 4122 big-endian network order):
     * {11f47ad5-7b73-42c0-abae-878b1e16adee} */
    static const uint8_t kWinrtNs[16] = {
        0x11, 0xf4, 0x7a, 0xd5, 0x7b, 0x73, 0x42, 0xc0,
        0xab, 0xae, 0x87, 0x8b, 0x1e, 0x16, 0xad, 0xee
    };
    char sig[2048];
    size_t pos = 0;
    memcpy(sig, kWinrtNs, 16);
    pos = 16;

    const char* pfx = "pinterface(";
    size_t plen = strlen(pfx);
    memcpy(sig + pos, pfx, plen);
    pos += plen;

    for (UINT32 i = 0; i < nameElementCount && pos + 64 < sizeof(sig); ++i) {
        if (i > 0) sig[pos++] = ';';
        const WCHAR* elem = nameElements[i] ? nameElements[i] : L"";
        const char* known = (i == 0) ? pw_winrt_known_piface_guid(elem) : NULL;
        if (known) {
            size_t kl = strlen(known);
            if (pos + kl < sizeof(sig) - 2) {
                memcpy(sig + pos, known, kl);
                pos += kl;
            }
        } else {
            for (const WCHAR* w = elem; *w && pos < sizeof(sig) - 2; ++w) {
                sig[pos++] = (*w < 0x80) ? (char)*w : '?';
            }
        }
    }
    sig[pos++] = ')';

    uint8_t digest[20];
    pw_sha1_compute((const uint8_t*)sig, pos, digest);
    digest[6] = (uint8_t)((digest[6] & 0x0Fu) | 0x50u); /* UUID v5 */
    digest[8] = (uint8_t)((digest[8] & 0x3Fu) | 0x80u); /* RFC 4122 variant */

    iid->Data1 = ((DWORD)digest[0] << 24) | ((DWORD)digest[1] << 16) |
                 ((DWORD)digest[2] << 8)  | (DWORD)digest[3];
    iid->Data2 = (WORD)(((WORD)digest[4] << 8) | (WORD)digest[5]);
    iid->Data3 = (WORD)(((WORD)digest[6] << 8) | (WORD)digest[7]);
    memcpy(iid->Data4, digest + 8, 8);
    return S_OK;
}

/* --- 1G. Windows.System.DispatcherQueue (IDispatcherQueueStatics/Queue/Queue2/Timer) --- */
static const PW_GUID kPW_IID_IDispatcherQueueStatics = {
    0xa96d83d7u, 0x9371u, 0x4517u, {0x92, 0x45, 0xd0, 0x82, 0x4a, 0xc1, 0x2c, 0x74}};
static const PW_GUID kPW_IID_IDispatcherQueue = {
    0x603e88e4u, 0xa338u, 0x4ffeu, {0xa4, 0x57, 0xa5, 0xcf, 0xb9, 0xce, 0xb8, 0x99}};
static const PW_GUID kPW_IID_IDispatcherQueue2 = {
    0xc822c647u, 0x30efu, 0x506eu, {0xbd, 0x1e, 0xa6, 0x47, 0xae, 0x66, 0x75, 0xff}};
static const PW_GUID kPW_IID_IDispatcherQueueTimer = {
    0x5feabb1du, 0xa31cu, 0x4727u, {0xb1, 0xac, 0x37, 0x45, 0x46, 0x49, 0xd5, 0x6a}};

typedef struct PW_DQTimer PW_DQTimer;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_DQTimer*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_DQTimer*);
    ULONG(WINAPI* Release)(PW_DQTimer*);
    HRESULT(WINAPI* GetIids)(PW_DQTimer*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(PW_DQTimer*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(PW_DQTimer*, int*);
    HRESULT(WINAPI* get_Interval)(PW_DQTimer*, int64_t*);
    HRESULT(WINAPI* put_Interval)(PW_DQTimer*, int64_t);
    HRESULT(WINAPI* get_IsRunning)(PW_DQTimer*, BOOLEAN*);
    HRESULT(WINAPI* get_IsRepeating)(PW_DQTimer*, BOOLEAN*);
    HRESULT(WINAPI* put_IsRepeating)(PW_DQTimer*, BOOLEAN);
    HRESULT(WINAPI* Start)(PW_DQTimer*);
    HRESULT(WINAPI* Stop)(PW_DQTimer*);
    HRESULT(WINAPI* add_Tick)(PW_DQTimer*, void*, int64_t*);
    HRESULT(WINAPI* remove_Tick)(PW_DQTimer*, int64_t);
} PW_DQTimerVtbl;
struct PW_DQTimer {
    const PW_DQTimerVtbl* lpVtbl;
    LONG ref;
    int64_t interval;
    BOOLEAN running;
    BOOLEAN repeating;
};
static ULONG WINAPI pw_dqt_AddRef(PW_DQTimer* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_dqt_Release(PW_DQTimer* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref); if (r == 0) free(s); return r;
}
static HRESULT WINAPI pw_dqt_QI(PW_DQTimer* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject) || pw_guid_eq(riid, &kPW_IID_IDispatcherQueueTimer)) {
        *ppv = s; pw_dqt_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_dqt_GetIids(PW_DQTimer* s, ULONG* c, void** i) { (void)s; if (c) *c = 0; if (i) *i = NULL; return S_OK; }
static HRESULT WINAPI pw_dqt_GetName(PW_DQTimer* s, PW_HSTRING* n) {
    (void)s; if (!n) return E_POINTER; *n = NULL;
    if (g_real_WindowsCreateString) { const WCHAR* c = L"Windows.System.DispatcherQueueTimer"; return g_real_WindowsCreateString(c, (UINT32)wcslen(c), n); }
    return S_OK;
}
static HRESULT WINAPI pw_dqt_GetTrust(PW_DQTimer* s, int* l) { (void)s; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI pw_dqt_GetInt(PW_DQTimer* s, int64_t* v) { if (!v) return E_POINTER; *v = s->interval; return S_OK; }
static HRESULT WINAPI pw_dqt_PutInt(PW_DQTimer* s, int64_t v) { s->interval = v; return S_OK; }
static HRESULT WINAPI pw_dqt_GetRun(PW_DQTimer* s, BOOLEAN* v) { if (!v) return E_POINTER; *v = s->running; return S_OK; }
static HRESULT WINAPI pw_dqt_GetRep(PW_DQTimer* s, BOOLEAN* v) { if (!v) return E_POINTER; *v = s->repeating; return S_OK; }
static HRESULT WINAPI pw_dqt_PutRep(PW_DQTimer* s, BOOLEAN v) { s->repeating = v; return S_OK; }
static HRESULT WINAPI pw_dqt_Start(PW_DQTimer* s) { s->running = TRUE; return S_OK; }
static HRESULT WINAPI pw_dqt_Stop(PW_DQTimer* s) { s->running = FALSE; return S_OK; }
static HRESULT WINAPI pw_dqt_AddTick(PW_DQTimer* s, void* h, int64_t* t) { (void)s; (void)h; if (t) *t = 1; return S_OK; }
static HRESULT WINAPI pw_dqt_RemTick(PW_DQTimer* s, int64_t t) { (void)s; (void)t; return S_OK; }
static const PW_DQTimerVtbl g_pw_dqt_vtbl = {
    pw_dqt_QI, pw_dqt_AddRef, pw_dqt_Release,
    pw_dqt_GetIids, pw_dqt_GetName, pw_dqt_GetTrust,
    pw_dqt_GetInt, pw_dqt_PutInt, pw_dqt_GetRun, pw_dqt_GetRep, pw_dqt_PutRep,
    pw_dqt_Start, pw_dqt_Stop, pw_dqt_AddTick, pw_dqt_RemTick
};

typedef struct PW_DispatcherQ PW_DispatcherQ;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* GetIids)(void*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(void*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(void*, int*);
    HRESULT(WINAPI* CreateTimer)(void*, void**);
    HRESULT(WINAPI* TryEnqueue)(void*, void*, BOOLEAN*);
    HRESULT(WINAPI* TryEnqueueWithPriority)(void*, int, void*, BOOLEAN*);
    HRESULT(WINAPI* add_ShutdownStarting)(void*, void*, int64_t*);
    HRESULT(WINAPI* remove_ShutdownStarting)(void*, int64_t);
    HRESULT(WINAPI* add_ShutdownCompleted)(void*, void*, int64_t*);
    HRESULT(WINAPI* remove_ShutdownCompleted)(void*, int64_t);
} PW_DQVtbl;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* GetIids)(void*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(void*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(void*, int*);
    HRESULT(WINAPI* get_HasThreadAccess)(void*, BOOLEAN*);
} PW_DQ2Vtbl;
struct PW_DispatcherQ {
    const PW_DQVtbl* lpVtbl;
    const PW_DQ2Vtbl* lpVtbl2;
    LONG ref;
    DWORD thread_id;
};
static ULONG WINAPI pw_dq_AddRef(void* p) { PW_DispatcherQ* s = (PW_DispatcherQ*)p; return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_dq_Release(void* p) {
    PW_DispatcherQ* s = (PW_DispatcherQ*)p; ULONG r = (ULONG)InterlockedDecrement(&s->ref); if (r == 0) free(s); return r;
}
static HRESULT WINAPI pw_dq_QI(void* p, const void* riid, void** ppv) {
    PW_DispatcherQ* s = (PW_DispatcherQ*)p;
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject) || pw_guid_eq(riid, &kPW_IID_IDispatcherQueue)) {
        *ppv = s; pw_dq_AddRef(s); return S_OK;
    }
    if (pw_guid_eq(riid, &kPW_IID_IDispatcherQueue2)) {
        *ppv = &s->lpVtbl2; pw_dq_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_dq_GetIids(void* p, ULONG* c, void** i) { (void)p; if (c) *c = 0; if (i) *i = NULL; return S_OK; }
static HRESULT WINAPI pw_dq_GetName(void* p, PW_HSTRING* n) {
    (void)p; if (!n) return E_POINTER; *n = NULL;
    if (g_real_WindowsCreateString) { const WCHAR* c = L"Windows.System.DispatcherQueue"; return g_real_WindowsCreateString(c, (UINT32)wcslen(c), n); }
    return S_OK;
}
static HRESULT WINAPI pw_dq_GetTrust(void* p, int* l) { (void)p; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI pw_dq_CreateTimer(void* p, void** out) {
    (void)p; if (!out) return E_POINTER;
    PW_DQTimer* t = (PW_DQTimer*)calloc(1, sizeof(PW_DQTimer));
    if (!t) return E_OUTOFMEMORY;
    t->lpVtbl = &g_pw_dqt_vtbl; t->ref = 1; t->repeating = TRUE;
    *out = t; return S_OK;
}
static HRESULT WINAPI pw_dq_TryEnqueue(void* p, void* cb, BOOLEAN* res) {
    (void)p;
    if (res) *res = TRUE;
    if (cb) {
        typedef HRESULT(WINAPI* PFN_Invoke)(void*);
        void** vtbl = *(void***)cb;
        if (vtbl && vtbl[3]) ((PFN_Invoke)vtbl[3])(cb);
    }
    return S_OK;
}
static HRESULT WINAPI pw_dq_TryEnqueuePri(void* p, int pri, void* cb, BOOLEAN* res) {
    (void)pri; return pw_dq_TryEnqueue(p, cb, res);
}
static HRESULT WINAPI pw_dq_AddEv(void* p, void* h, int64_t* t) { (void)p; (void)h; if (t) *t = 1; return S_OK; }
static HRESULT WINAPI pw_dq_RemEv(void* p, int64_t t) { (void)p; (void)t; return S_OK; }
static const PW_DQVtbl g_pw_dq_vtbl = {
    pw_dq_QI, pw_dq_AddRef, pw_dq_Release,
    pw_dq_GetIids, pw_dq_GetName, pw_dq_GetTrust,
    pw_dq_CreateTimer, pw_dq_TryEnqueue, pw_dq_TryEnqueuePri,
    pw_dq_AddEv, pw_dq_RemEv, pw_dq_AddEv, pw_dq_RemEv
};
static PW_DispatcherQ* pw_dq2_parent(void* p) {
    return (PW_DispatcherQ*)((char*)p - offsetof(PW_DispatcherQ, lpVtbl2));
}
static HRESULT WINAPI pw_dq2_QI(void* p, const void* r, void** o) { return pw_dq_QI(pw_dq2_parent(p), r, o); }
static ULONG WINAPI pw_dq2_AddRef(void* p) { return pw_dq_AddRef(pw_dq2_parent(p)); }
static ULONG WINAPI pw_dq2_Release(void* p) { return pw_dq_Release(pw_dq2_parent(p)); }
static HRESULT WINAPI pw_dq2_GetIids(void* p, ULONG* c, void** i) { return pw_dq_GetIids(pw_dq2_parent(p), c, i); }
static HRESULT WINAPI pw_dq2_GetName(void* p, PW_HSTRING* n) { return pw_dq_GetName(pw_dq2_parent(p), n); }
static HRESULT WINAPI pw_dq2_GetTrust(void* p, int* l) { return pw_dq_GetTrust(pw_dq2_parent(p), l); }
static HRESULT WINAPI pw_dq2_HasAccess(void* p, BOOLEAN* out) {
    PW_DispatcherQ* s = pw_dq2_parent(p);
    if (!out) return E_POINTER;
    *out = (GetCurrentThreadId() == s->thread_id) ? TRUE : FALSE;
    return S_OK;
}
static const PW_DQ2Vtbl g_pw_dq2_vtbl = {
    pw_dq2_QI, pw_dq2_AddRef, pw_dq2_Release,
    pw_dq2_GetIids, pw_dq2_GetName, pw_dq2_GetTrust,
    pw_dq2_HasAccess
};

typedef struct PW_DQStatics PW_DQStatics;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_DQStatics*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_DQStatics*);
    ULONG(WINAPI* Release)(PW_DQStatics*);
    HRESULT(WINAPI* GetIids)(PW_DQStatics*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(PW_DQStatics*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(PW_DQStatics*, int*);
    HRESULT(WINAPI* GetForCurrentThread)(PW_DQStatics*, void**);
} PW_DQStaticsVtbl;
struct PW_DQStatics { const PW_DQStaticsVtbl* lpVtbl; LONG ref; };
static ULONG WINAPI pw_dqs_AddRef(PW_DQStatics* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_dqs_Release(PW_DQStatics* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref); if (r == 0) free(s); return r;
}
static HRESULT WINAPI pw_dqs_QI(PW_DQStatics* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject) || pw_guid_eq(riid, &kPW_IID_IDispatcherQueueStatics)) {
        *ppv = s; pw_dqs_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_dqs_GetIids(PW_DQStatics* s, ULONG* c, void** i) { (void)s; if (c) *c = 0; if (i) *i = NULL; return S_OK; }
static HRESULT WINAPI pw_dqs_GetName(PW_DQStatics* s, PW_HSTRING* n) {
    (void)s; if (!n) return E_POINTER; *n = NULL;
    if (g_real_WindowsCreateString) { const WCHAR* c = L"Windows.System.DispatcherQueue"; return g_real_WindowsCreateString(c, (UINT32)wcslen(c), n); }
    return S_OK;
}
static HRESULT WINAPI pw_dqs_GetTrust(PW_DQStatics* s, int* l) { (void)s; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI pw_dqs_GetForCurThread(PW_DQStatics* s, void** out) {
    (void)s;
    if (!out) return E_POINTER;
    record_hit(0);
    PW_DispatcherQ* q = (PW_DispatcherQ*)calloc(1, sizeof(PW_DispatcherQ));
    if (!q) return E_OUTOFMEMORY;
    q->lpVtbl = &g_pw_dq_vtbl;
    q->lpVtbl2 = &g_pw_dq2_vtbl;
    q->ref = 1;
    q->thread_id = GetCurrentThreadId();
    *out = q;
    return S_OK;
}
static const PW_DQStaticsVtbl g_pw_dqs_vtbl = {
    pw_dqs_QI, pw_dqs_AddRef, pw_dqs_Release,
    pw_dqs_GetIids, pw_dqs_GetName, pw_dqs_GetTrust,
    pw_dqs_GetForCurThread
};

/* --- 1H. Windows.UI.Composition (CompositorController, Compositor, DesktopWindowTarget, Visuals, Surface/Brush) --- */
static const PW_GUID kPW_IID_IClosable = {
    0x30d5a829u, 0x7fa4u, 0x4026u, {0x83, 0xbb, 0xd7, 0x5b, 0xae, 0x4e, 0xa9, 0x9e}};
static const PW_GUID kPW_IID_ICompositorController = {
    0x2d75f35au, 0x70a7u, 0x4395u, {0xba, 0x2d, 0xce, 0xf0, 0xb1, 0x83, 0x99, 0xf9}};
static const PW_GUID kPW_IID_ICompositor = {
    0xb403ca50u, 0x7f8cu, 0x4e83u, {0x98, 0x5f, 0xcc, 0x45, 0x06, 0x00, 0x36, 0xd8}};
static const PW_GUID kPW_IID_ICompositorDesktopInterop = {
    0x29e691fau, 0x4567u, 0x4dcau, {0xb3, 0x19, 0xd0, 0xf2, 0x07, 0xeb, 0x68, 0x07}};
static const PW_GUID kPW_IID_ICompositorInterop = {
    0x25297d5cu, 0x3ad4u, 0x4c9cu, {0xb5, 0xcf, 0xe3, 0x6a, 0x38, 0x51, 0x23, 0x30}};
static const PW_GUID kPW_IID_IDesktopWindowTarget = {
    0x6329d6cau, 0x3366u, 0x490eu, {0x9d, 0xb3, 0x25, 0x31, 0x29, 0x29, 0xac, 0x51}};
static const PW_GUID kPW_IID_ICompositionTarget = {
    0xa1bea8bau, 0xd726u, 0x4663u, {0x81, 0x29, 0x6b, 0x5e, 0x79, 0x27, 0xff, 0xa6}};
static const PW_GUID kPW_IID_ICompositionObject = {
    0xbcb4ad45u, 0x7609u, 0x4550u, {0x93, 0x4f, 0x16, 0x00, 0x2a, 0x68, 0xfd, 0xed}};
static const PW_GUID kPW_IID_ICompositionSurface = {
    0x1527540du, 0x42c7u, 0x47a6u, {0xa4, 0x08, 0x66, 0x8f, 0x79, 0xa9, 0x0d, 0xfb}};
static const PW_GUID kPW_IID_ICompositionBrush = {
    0xab0d7608u, 0x30c0u, 0x40e9u, {0xb5, 0x68, 0xb6, 0x0a, 0x6b, 0xd1, 0xfb, 0x46}};
static const PW_GUID kPW_IID_ICompositionSurfaceBrush = {
    0xad016d79u, 0x1e4cu, 0x4c0du, {0x9c, 0x29, 0x83, 0x33, 0x8c, 0x87, 0xc1, 0x62}};
static const PW_GUID kPW_IID_IVisual = {
    0x117e202du, 0xa859u, 0x4c89u, {0x87, 0x3b, 0xc2, 0xaa, 0x56, 0x67, 0x88, 0xe3}};
static const PW_GUID kPW_IID_IContainerVisual = {
    0x02f6bc74u, 0xed20u, 0x4773u, {0xaf, 0xe6, 0xd4, 0x9b, 0x4a, 0x93, 0xdb, 0x32}};
static const PW_GUID kPW_IID_ISpriteVisual = {
    0x08e05581u, 0x1ad1u, 0x4f97u, {0x97, 0x57, 0x40, 0x2d, 0x76, 0xe4, 0x23, 0x3b}};
static const PW_GUID kPW_IID_IVisualCollection = {
    0x8b745505u, 0xfd3eu, 0x4a98u, {0x84, 0xa8, 0xe9, 0x49, 0x46, 0x8c, 0x6b, 0xcb}};

/* Lightweight multi-interface Composition object supporting IClosable + CompositionObject +
 * specific WinRT interfaces (Compositor, DesktopWindowTarget, Visuals, Surface, Brush). */
typedef struct PW_CompObj PW_CompObj;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* GetIids)(void*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(void*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(void*, int*);
    HRESULT(WINAPI* Close)(void*);
} PW_ClosableVtbl;

typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* GetIids)(void*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(void*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(void*, int*);
    HRESULT(WINAPI* get_Compositor)(void*, void**);
    HRESULT(WINAPI* get_Dispatcher)(void*, void**);
    HRESULT(WINAPI* get_Properties)(void*, void**);
    HRESULT(WINAPI* StartAnimation)(void*, PW_HSTRING, void*);
    HRESULT(WINAPI* StopAnimation)(void*, PW_HSTRING);
} PW_CompObjectVtbl;

typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* GetIids)(void*, ULONG*, void**);
    HRESULT(WINAPI* GetRuntimeClassName)(void*, PW_HSTRING*);
    HRESULT(WINAPI* GetTrustLevel)(void*, int*);
    HRESULT(WINAPI* m[36])(void*, void*, void*, void*);
} PW_CompGenericVtbl;

typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* CreateDesktopWindowTarget)(void*, HWND, BOOL, void**);
    HRESULT(WINAPI* EnsureOnThread)(void*, DWORD);
} PW_CompDeskInteropVtbl;

typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* CreateCompositionSurfaceForHandle)(void*, HANDLE, void**);
    HRESULT(WINAPI* CreateCompositionSurfaceForSwapChain)(void*, void*, void**);
    HRESULT(WINAPI* CreateGraphicsDevice)(void*, void*, void**);
} PW_CompInteropVtbl;

struct PW_CompObj {
    const void* vtbl_primary;
    const void* vtbl_closable;
    const void* vtbl_compobj;
    const void* vtbl_extra1; /* Compositor: DeskInterop | Target: ICompositionTarget | Visual: IContainerVisual/ISpriteVisual | Brush: ICompositionBrush */
    const void* vtbl_extra2; /* Compositor: CompInterop | Visual: IVisual */
    const void* vtbl_extra3; /* Visual: ISpriteVisual */
    LONG ref;
    int kind; /* 1=Controller, 2=Compositor, 3=Target, 4=Visual, 5=VisualColl, 6=Surface, 7=SurfaceBrush */
    PW_CompObj* compositor;
    void* aux1; /* root/brush/surface/swapchain */
    void* aux2; /* children collection */
    HWND hwnd;
    BOOL topmost;
    float ox, oy, oz;
    float sx, sy;
    float opacity;
    BOOLEAN visible;
    int stretch;
    int interp;
};

static PW_CompObj* pw_comp_new(int kind, PW_CompObj* comp);
static void pw_comp_release_ptr(void** p) {
    if (p && *p) {
        typedef ULONG(WINAPI* PFN_Rel)(void*);
        ((PFN_Rel)(*(void***)(*p))[2])(*p);
        *p = NULL;
    }
}
static ULONG WINAPI pw_comp_AddRef(void* p) { return (ULONG)InterlockedIncrement(&((PW_CompObj*)p)->ref); }
static ULONG WINAPI pw_comp_Release(void* p) {
    PW_CompObj* s = (PW_CompObj*)p;
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->compositor && s->compositor != s) pw_comp_Release(s->compositor);
        pw_comp_release_ptr(&s->aux1);
        pw_comp_release_ptr(&s->aux2);
        free(s);
    }
    return r;
}
static HRESULT WINAPI pw_comp_QI(void* p, const void* riid, void** ppv) {
    PW_CompObj* s = (PW_CompObj*)p;
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IInspectable) ||
        pw_guid_eq(riid, &kPW_IID_IAgileObject)) {
        *ppv = s; pw_comp_AddRef(s); return S_OK;
    }
    if (pw_guid_eq(riid, &kPW_IID_IClosable)) {
        *ppv = &s->vtbl_closable; pw_comp_AddRef(s); return S_OK;
    }
    if (s->kind >= 3 && pw_guid_eq(riid, &kPW_IID_ICompositionObject)) {
        *ppv = &s->vtbl_compobj; pw_comp_AddRef(s); return S_OK;
    }
    if (s->kind == 1 && pw_guid_eq(riid, &kPW_IID_ICompositorController)) {
        *ppv = s; pw_comp_AddRef(s); return S_OK;
    }
    if (s->kind == 2) {
        if (pw_guid_eq(riid, &kPW_IID_ICompositor)) { *ppv = s; pw_comp_AddRef(s); return S_OK; }
        if (pw_guid_eq(riid, &kPW_IID_ICompositorDesktopInterop)) { *ppv = &s->vtbl_extra1; pw_comp_AddRef(s); return S_OK; }
        if (pw_guid_eq(riid, &kPW_IID_ICompositorInterop)) { *ppv = &s->vtbl_extra2; pw_comp_AddRef(s); return S_OK; }
    }
    if (s->kind == 3) {
        if (pw_guid_eq(riid, &kPW_IID_IDesktopWindowTarget)) { *ppv = s; pw_comp_AddRef(s); return S_OK; }
        if (pw_guid_eq(riid, &kPW_IID_ICompositionTarget)) { *ppv = &s->vtbl_extra1; pw_comp_AddRef(s); return S_OK; }
    }
    if (s->kind == 4) {
        if (pw_guid_eq(riid, &kPW_IID_IVisual)) { *ppv = &s->vtbl_extra2; pw_comp_AddRef(s); return S_OK; }
        if (pw_guid_eq(riid, &kPW_IID_IContainerVisual)) { *ppv = &s->vtbl_extra1; pw_comp_AddRef(s); return S_OK; }
        if (pw_guid_eq(riid, &kPW_IID_ISpriteVisual)) { *ppv = &s->vtbl_extra3; pw_comp_AddRef(s); return S_OK; }
    }
    if (s->kind == 5 && pw_guid_eq(riid, &kPW_IID_IVisualCollection)) {
        *ppv = s; pw_comp_AddRef(s); return S_OK;
    }
    if (s->kind == 6 && pw_guid_eq(riid, &kPW_IID_ICompositionSurface)) {
        *ppv = s; pw_comp_AddRef(s); return S_OK;
    }
    if (s->kind == 7) {
        if (pw_guid_eq(riid, &kPW_IID_ICompositionSurfaceBrush)) { *ppv = s; pw_comp_AddRef(s); return S_OK; }
        if (pw_guid_eq(riid, &kPW_IID_ICompositionBrush)) { *ppv = &s->vtbl_extra1; pw_comp_AddRef(s); return S_OK; }
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI pw_comp_GetIids(void* p, ULONG* c, void** i) { (void)p; if (c) *c = 0; if (i) *i = NULL; return S_OK; }
static HRESULT WINAPI pw_comp_GetName(void* p, PW_HSTRING* n) {
    PW_CompObj* s = (PW_CompObj*)p;
    if (!n) return E_POINTER;
    *n = NULL;
    if (g_real_WindowsCreateString) {
        const WCHAR* nm = L"Windows.UI.Composition.CompositionObject";
        if (s->kind == 1) nm = L"Windows.UI.Composition.Core.CompositorController";
        else if (s->kind == 2) nm = L"Windows.UI.Composition.Compositor";
        else if (s->kind == 3) nm = L"Windows.UI.Composition.Desktop.DesktopWindowTarget";
        else if (s->kind == 4) nm = L"Windows.UI.Composition.SpriteVisual";
        else if (s->kind == 5) nm = L"Windows.UI.Composition.VisualCollection";
        else if (s->kind == 6) nm = L"Windows.UI.Composition.CompositionSurface";
        else if (s->kind == 7) nm = L"Windows.UI.Composition.CompositionSurfaceBrush";
        return g_real_WindowsCreateString(nm, (UINT32)wcslen(nm), n);
    }
    return S_OK;
}
static HRESULT WINAPI pw_comp_GetTrust(void* p, int* l) { (void)p; if (l) *l = 0; return S_OK; }

/* Tear-off thunk helpers for secondary interfaces inside PW_CompObj */
#define PW_COMP_UNK_TEAROFF(PREFIX, FIELD) \
    static PW_CompObj* PREFIX##_self(void* p) { return (PW_CompObj*)((char*)p - offsetof(PW_CompObj, FIELD)); } \
    static HRESULT WINAPI PREFIX##_QI(void* p, const void* r, void** o) { return pw_comp_QI(PREFIX##_self(p), r, o); } \
    static ULONG WINAPI PREFIX##_AddRef(void* p) { return pw_comp_AddRef(PREFIX##_self(p)); } \
    static ULONG WINAPI PREFIX##_Release(void* p) { return pw_comp_Release(PREFIX##_self(p)); }

#define PW_COMP_TEAROFF(PREFIX, FIELD) \
    PW_COMP_UNK_TEAROFF(PREFIX, FIELD) \
    static HRESULT WINAPI PREFIX##_GetIids(void* p, ULONG* c, void** i) { return pw_comp_GetIids(PREFIX##_self(p), c, i); } \
    static HRESULT WINAPI PREFIX##_GetName(void* p, PW_HSTRING* n) { return pw_comp_GetName(PREFIX##_self(p), n); } \
    static HRESULT WINAPI PREFIX##_GetTrust(void* p, int* l) { return pw_comp_GetTrust(PREFIX##_self(p), l); }

PW_COMP_TEAROFF(pw_cls, vtbl_closable)
static HRESULT WINAPI pw_cls_Close(void* p) { (void)p; return S_OK; }
static const PW_ClosableVtbl g_pw_cls_vtbl = {
    pw_cls_QI, pw_cls_AddRef, pw_cls_Release,
    pw_cls_GetIids, pw_cls_GetName, pw_cls_GetTrust, pw_cls_Close
};

PW_COMP_TEAROFF(pw_co, vtbl_compobj)
static HRESULT WINAPI pw_co_GetComp(void* p, void** out) {
    PW_CompObj* s = pw_co_self(p);
    if (!out) return E_POINTER;
    *out = s->compositor;
    if (s->compositor) pw_comp_AddRef(s->compositor);
    return S_OK;
}
static HRESULT WINAPI pw_co_GetNull(void* p, void** out) { (void)p; if (out) *out = NULL; return S_OK; }
static HRESULT WINAPI pw_co_AnimOk(void* p, PW_HSTRING n, void* a) { (void)p; (void)n; (void)a; return S_OK; }
static HRESULT WINAPI pw_co_StopOk(void* p, PW_HSTRING n) { (void)p; (void)n; return S_OK; }
static const PW_CompObjectVtbl g_pw_co_vtbl = {
    pw_co_QI, pw_co_AddRef, pw_co_Release,
    pw_co_GetIids, pw_co_GetName, pw_co_GetTrust,
    pw_co_GetComp, pw_co_GetNull, pw_co_GetNull, pw_co_AnimOk, pw_co_StopOk
};

/* ICompositorController (kind=1) */
static HRESULT WINAPI pw_cc_GetComp(void* p, void** out) {
    PW_CompObj* s = (PW_CompObj*)p;
    if (!out) return E_POINTER;
    if (!s->compositor) s->compositor = pw_comp_new(2, NULL);
    *out = s->compositor;
    if (s->compositor) pw_comp_AddRef(s->compositor);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI pw_cc_Commit(void* p) { (void)p; return S_OK; }
static HRESULT WINAPI pw_cc_EnsureAsync(void* p, void** out) { (void)p; if (out) *out = NULL; return E_NOTIMPL; }
static HRESULT WINAPI pw_cc_AddCommit(void* p, void* h, int64_t* tok) { (void)p; (void)h; if (tok) *tok = 1; return S_OK; }
static HRESULT WINAPI pw_cc_RemCommit(void* p, int64_t tok) { (void)p; (void)tok; return S_OK; }
typedef struct {
    HRESULT(WINAPI* QI)(void*, const void*, void**); ULONG(WINAPI* AR)(void*); ULONG(WINAPI* RL)(void*);
    HRESULT(WINAPI* GI)(void*, ULONG*, void**); HRESULT(WINAPI* GN)(void*, PW_HSTRING*); HRESULT(WINAPI* GT)(void*, int*);
    HRESULT(WINAPI* get_Compositor)(void*, void**);
    HRESULT(WINAPI* Commit)(void*);
    HRESULT(WINAPI* EnsurePreviousCommitCompletedAsync)(void*, void**);
    HRESULT(WINAPI* add_CommitNeeded)(void*, void*, int64_t*);
    HRESULT(WINAPI* remove_CommitNeeded)(void*, int64_t);
} PW_CCVtbl;
static const PW_CCVtbl g_pw_cc_vtbl = {
    pw_comp_QI, pw_comp_AddRef, pw_comp_Release,
    pw_comp_GetIids, pw_comp_GetName, pw_comp_GetTrust,
    pw_cc_GetComp, pw_cc_Commit, pw_cc_EnsureAsync, pw_cc_AddCommit, pw_cc_RemCommit
};

/* ICompositorDesktopInterop + ICompositorInterop + ICompositor (kind=2) */
static HWND g_pw_last_comp_hwnd = NULL;

PW_COMP_UNK_TEAROFF(pw_cdi, vtbl_extra1)
static HRESULT WINAPI pw_cdi_CreateTarget(void* p, HWND hwnd, BOOL topmost, void** out) {
    PW_CompObj* comp = pw_cdi_self(p);
    if (!out) return E_POINTER;
    record_hit(0);
    if (hwnd) g_pw_last_comp_hwnd = hwnd;
    PW_CompObj* t = pw_comp_new(3, comp);
    if (!t) return E_OUTOFMEMORY;
    t->hwnd = hwnd; t->topmost = topmost;
    *out = t;
    return S_OK;
}
static HRESULT WINAPI pw_cdi_Ensure(void* p, DWORD tid) { (void)p; (void)tid; return S_OK; }
static const PW_CompDeskInteropVtbl g_pw_cdi_vtbl = {
    pw_cdi_QI, pw_cdi_AddRef, pw_cdi_Release, pw_cdi_CreateTarget, pw_cdi_Ensure
};

PW_COMP_UNK_TEAROFF(pw_ci, vtbl_extra2)
static HRESULT WINAPI pw_ci_SurfHandle(void* p, HANDLE h, void** out) {
    (void)h; PW_CompObj* comp = pw_ci_self(p);
    if (!out) return E_POINTER;
    record_hit(0);
    *out = pw_comp_new(6, comp);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI pw_ci_SurfSwap(void* p, void* sc, void** out) {
    PW_CompObj* comp = pw_ci_self(p);
    if (!out) return E_POINTER;
    record_hit(0);
    PW_CompObj* sf = pw_comp_new(6, comp);
    if (!sf) return E_OUTOFMEMORY;
    if (sc) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)sc)[1])(sc); sf->aux1 = sc; }
    *out = sf;
    return S_OK;
}
static HRESULT WINAPI pw_ci_GfxDev(void* p, void* dev, void** out) {
    (void)p; (void)dev; if (out) *out = NULL; return E_NOTIMPL;
}
static const PW_CompInteropVtbl g_pw_ci_vtbl = {
    pw_ci_QI, pw_ci_AddRef, pw_ci_Release, pw_ci_SurfHandle, pw_ci_SurfSwap, pw_ci_GfxDev
};

static HRESULT WINAPI pw_cm_CreateVis(void* p, void** out) {
    PW_CompObj* comp = (PW_CompObj*)p;
    if (!out) return E_POINTER;
    PW_CompObj* v = pw_comp_new(4, comp);
    if (!v) return E_OUTOFMEMORY;
    *out = &v->vtbl_extra1; /* IContainerVisual / ISpriteVisual QI works from any ptr */
    return S_OK;
}
static HRESULT WINAPI pw_cm_CreateSprite(void* p, void** out) {
    PW_CompObj* comp = (PW_CompObj*)p;
    if (!out) return E_POINTER;
    PW_CompObj* v = pw_comp_new(4, comp);
    if (!v) return E_OUTOFMEMORY;
    *out = &v->vtbl_extra3; /* ISpriteVisual* */
    return S_OK;
}
static HRESULT WINAPI pw_cm_CreateSurfBrush(void* p, void** out) {
    PW_CompObj* comp = (PW_CompObj*)p;
    if (!out) return E_POINTER;
    *out = pw_comp_new(7, comp);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI pw_cm_CreateSurfBrushWith(void* p, void* surf, void** out) {
    PW_CompObj* comp = (PW_CompObj*)p;
    if (!out) return E_POINTER;
    PW_CompObj* b = pw_comp_new(7, comp);
    if (!b) return E_OUTOFMEMORY;
    if (surf) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)surf)[1])(surf); b->aux1 = surf; }
    *out = b;
    return S_OK;
}
static HRESULT WINAPI pw_cm_CreateBrushColor(void* p, PW_UIColor c, void** out) {
    (void)c; return pw_cm_CreateSurfBrush(p, out);
}
static HRESULT WINAPI pw_cm_Stub(void* p, void* a, void* b, void* c) {
    (void)p; (void)a; (void)b; (void)c; return E_NOTIMPL;
}
static const void* g_pw_cm_vtbl[30] = {
    (void*)pw_comp_QI, (void*)pw_comp_AddRef, (void*)pw_comp_Release,
    (void*)pw_comp_GetIids, (void*)pw_comp_GetName, (void*)pw_comp_GetTrust,
    (void*)pw_cm_Stub,                /* 6 CreateColorKeyFrameAnimation */
    (void*)pw_cm_CreateSurfBrush,     /* 7 CreateColorBrush */
    (void*)pw_cm_CreateBrushColor,    /* 8 CreateColorBrushWithColor */
    (void*)pw_cm_CreateVis,           /* 9 CreateContainerVisual */
    (void*)pw_cm_Stub, (void*)pw_cm_Stub, (void*)pw_cm_Stub, (void*)pw_cm_Stub,
    (void*)pw_cm_Stub, (void*)pw_cm_Stub, (void*)pw_cm_Stub, (void*)pw_cm_Stub,
    (void*)pw_cm_Stub, (void*)pw_cm_Stub, (void*)pw_cm_Stub, (void*)pw_cm_Stub,
    (void*)pw_cm_CreateSprite,        /* 22 CreateSpriteVisual */
    (void*)pw_cm_CreateSurfBrush,     /* 23 CreateSurfaceBrush */
    (void*)pw_cm_CreateSurfBrushWith, /* 24 CreateSurfaceBrushWithSurface */
    (void*)pw_cm_Stub, (void*)pw_cm_Stub, (void*)pw_cm_Stub, (void*)pw_cm_Stub,
    (void*)pw_cm_Stub
};

/* IDesktopWindowTarget + ICompositionTarget (kind=3) */
static HRESULT WINAPI pw_dwt_GetTopmost(void* p, BOOLEAN* out) {
    PW_CompObj* s = (PW_CompObj*)p; if (!out) return E_POINTER; *out = s->topmost ? TRUE : FALSE; return S_OK;
}
static const void* g_pw_dwt_vtbl[7] = {
    (void*)pw_comp_QI, (void*)pw_comp_AddRef, (void*)pw_comp_Release,
    (void*)pw_comp_GetIids, (void*)pw_comp_GetName, (void*)pw_comp_GetTrust,
    (void*)pw_dwt_GetTopmost
};
PW_COMP_TEAROFF(pw_ct, vtbl_extra1)
static HRESULT WINAPI pw_ct_GetRoot(void* p, void** out) {
    PW_CompObj* s = pw_ct_self(p); if (!out) return E_POINTER;
    *out = s->aux1;
    if (s->aux1) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)s->aux1)[1])(s->aux1); }
    return S_OK;
}
static HRESULT WINAPI pw_ct_PutRoot(void* p, void* v) {
    PW_CompObj* s = pw_ct_self(p);
    if (v) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)v)[1])(v); }
    pw_comp_release_ptr(&s->aux1);
    s->aux1 = v;
    return S_OK;
}
static const void* g_pw_ct_vtbl[8] = {
    (void*)pw_ct_QI, (void*)pw_ct_AddRef, (void*)pw_ct_Release,
    (void*)pw_ct_GetIids, (void*)pw_ct_GetName, (void*)pw_ct_GetTrust,
    (void*)pw_ct_GetRoot, (void*)pw_ct_PutRoot
};

/* VisualCollection (kind=5) */
static HRESULT WINAPI pw_vc_GetCount(void* p, INT32* out) { (void)p; if (!out) return E_POINTER; *out = 0; return S_OK; }
static HRESULT WINAPI pw_vc_Ok2(void* p, void* a, void* b) { (void)p; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI pw_vc_Ok1(void* p, void* a) { (void)p; (void)a; return S_OK; }
static HRESULT WINAPI pw_vc_Ok0(void* p) { (void)p; return S_OK; }
static const void* g_pw_vc_vtbl[13] = {
    (void*)pw_comp_QI, (void*)pw_comp_AddRef, (void*)pw_comp_Release,
    (void*)pw_comp_GetIids, (void*)pw_comp_GetName, (void*)pw_comp_GetTrust,
    (void*)pw_vc_GetCount, (void*)pw_vc_Ok2, (void*)pw_vc_Ok1, (void*)pw_vc_Ok1,
    (void*)pw_vc_Ok2, (void*)pw_vc_Ok1, (void*)pw_vc_Ok0
};

/* IContainerVisual (extra1), IVisual (extra2), ISpriteVisual (extra3) (kind=4) */
PW_COMP_TEAROFF(pw_cv, vtbl_extra1)
static HRESULT WINAPI pw_cv_GetChildren(void* p, void** out) {
    PW_CompObj* s = pw_cv_self(p); if (!out) return E_POINTER;
    if (!s->aux2) s->aux2 = pw_comp_new(5, s->compositor);
    *out = s->aux2;
    if (s->aux2) pw_comp_AddRef(s->aux2);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static const void* g_pw_cv_vtbl[7] = {
    (void*)pw_cv_QI, (void*)pw_cv_AddRef, (void*)pw_cv_Release,
    (void*)pw_cv_GetIids, (void*)pw_cv_GetName, (void*)pw_cv_GetTrust,
    (void*)pw_cv_GetChildren
};

PW_COMP_TEAROFF(pw_vis, vtbl_extra2)
typedef struct { float x, y; } PW_Vec2;
typedef struct { float x, y, z; } PW_Vec3;
static HRESULT WINAPI pw_vis_GetV2(void* p, PW_Vec2* out) { (void)p; if (out) { out->x = 0.0f; out->y = 0.0f; } return S_OK; }
static HRESULT WINAPI pw_vis_PutV2(void* p, PW_Vec2 v) { (void)p; (void)v; return S_OK; }
static HRESULT WINAPI pw_vis_GetV3(void* p, PW_Vec3* out) { (void)p; if (out) { out->x = 0.0f; out->y = 0.0f; out->z = 0.0f; } return S_OK; }
static HRESULT WINAPI pw_vis_PutV3(void* p, PW_Vec3 v) { (void)p; (void)v; return S_OK; }
static HRESULT WINAPI pw_vis_GetSize(void* p, PW_Vec2* out) { PW_CompObj* s = pw_vis_self(p); if (out) { out->x = s->sx; out->y = s->sy; } return S_OK; }
static HRESULT WINAPI pw_vis_PutSize(void* p, PW_Vec2 v) { PW_CompObj* s = pw_vis_self(p); s->sx = v.x; s->sy = v.y; return S_OK; }
static HRESULT WINAPI pw_vis_GetOff(void* p, PW_Vec3* out) { PW_CompObj* s = pw_vis_self(p); if (out) { out->x = s->ox; out->y = s->oy; out->z = s->oz; } return S_OK; }
static HRESULT WINAPI pw_vis_PutOff(void* p, PW_Vec3 v) { PW_CompObj* s = pw_vis_self(p); s->ox = v.x; s->oy = v.y; s->oz = v.z; return S_OK; }
static HRESULT WINAPI pw_vis_GetInt(void* p, int* out) { (void)p; if (out) *out = 0; return S_OK; }
static HRESULT WINAPI pw_vis_PutInt(void* p, int v) { (void)p; (void)v; return S_OK; }
static HRESULT WINAPI pw_vis_GetVis(void* p, BOOLEAN* out) { PW_CompObj* s = pw_vis_self(p); if (out) *out = s->visible; return S_OK; }
static HRESULT WINAPI pw_vis_PutVis(void* p, BOOLEAN v) { PW_CompObj* s = pw_vis_self(p); s->visible = v; return S_OK; }
static HRESULT WINAPI pw_vis_GetFlt(void* p, float* out) { PW_CompObj* s = pw_vis_self(p); if (out) *out = s->opacity; return S_OK; }
static HRESULT WINAPI pw_vis_PutFlt(void* p, float v) { PW_CompObj* s = pw_vis_self(p); s->opacity = v; return S_OK; }
static HRESULT WINAPI pw_vis_GetPtr(void* p, void** out) { (void)p; if (out) *out = NULL; return S_OK; }
static HRESULT WINAPI pw_vis_PutPtr(void* p, void* v) { (void)p; (void)v; return S_OK; }
static const void* g_pw_vis_vtbl[39] = {
    (void*)pw_vis_QI, (void*)pw_vis_AddRef, (void*)pw_vis_Release,
    (void*)pw_vis_GetIids, (void*)pw_vis_GetName, (void*)pw_vis_GetTrust,
    (void*)pw_vis_GetV2, (void*)pw_vis_PutV2,   /* 6,7 AnchorPoint */
    (void*)pw_vis_GetInt, (void*)pw_vis_PutInt, /* 8,9 BackfaceVisibility */
    (void*)pw_vis_GetInt, (void*)pw_vis_PutInt, /* 10,11 BorderMode */
    (void*)pw_vis_GetV3, (void*)pw_vis_PutV3,   /* 12,13 CenterPoint */
    (void*)pw_vis_GetPtr, (void*)pw_vis_PutPtr, /* 14,15 Clip */
    (void*)pw_vis_GetInt, (void*)pw_vis_PutInt, /* 16,17 CompositeMode */
    (void*)pw_vis_GetVis, (void*)pw_vis_PutVis, /* 18,19 IsVisible */
    (void*)pw_vis_GetOff, (void*)pw_vis_PutOff, /* 20,21 Offset */
    (void*)pw_vis_GetFlt, (void*)pw_vis_PutFlt, /* 22,23 Opacity */
    (void*)pw_vis_GetPtr, (void*)pw_vis_PutPtr, /* 24,25 Orientation */
    (void*)pw_vis_GetPtr,                       /* 26 Parent */
    (void*)pw_vis_GetFlt, (void*)pw_vis_PutFlt, /* 27,28 RotationAngle */
    (void*)pw_vis_GetFlt, (void*)pw_vis_PutFlt, /* 29,30 RotationAngleInDegrees */
    (void*)pw_vis_GetV3, (void*)pw_vis_PutV3,   /* 31,32 RotationAxis */
    (void*)pw_vis_GetV3, (void*)pw_vis_PutV3,   /* 33,34 Scale */
    (void*)pw_vis_GetSize, (void*)pw_vis_PutSize, /* 35,36 Size */
    (void*)pw_vis_GetPtr, (void*)pw_vis_PutPtr  /* 37,38 TransformMatrix */
};

PW_COMP_TEAROFF(pw_sv, vtbl_extra3)
static HRESULT WINAPI pw_sv_GetBrush(void* p, void** out) {
    PW_CompObj* s = pw_sv_self(p); if (!out) return E_POINTER;
    *out = s->aux1;
    if (s->aux1) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)s->aux1)[1])(s->aux1); }
    return S_OK;
}
static HRESULT WINAPI pw_sv_PutBrush(void* p, void* b) {
    PW_CompObj* s = pw_sv_self(p);
    if (b) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)b)[1])(b); }
    pw_comp_release_ptr(&s->aux1);
    s->aux1 = b;
    return S_OK;
}
static const void* g_pw_sv_vtbl[8] = {
    (void*)pw_sv_QI, (void*)pw_sv_AddRef, (void*)pw_sv_Release,
    (void*)pw_sv_GetIids, (void*)pw_sv_GetName, (void*)pw_sv_GetTrust,
    (void*)pw_sv_GetBrush, (void*)pw_sv_PutBrush
};

/* ICompositionSurface (kind=6) & ICompositionSurfaceBrush (kind=7) */
static const void* g_pw_sf_vtbl[6] = {
    (void*)pw_comp_QI, (void*)pw_comp_AddRef, (void*)pw_comp_Release,
    (void*)pw_comp_GetIids, (void*)pw_comp_GetName, (void*)pw_comp_GetTrust
};
PW_COMP_TEAROFF(pw_cb, vtbl_extra1)
static const void* g_pw_cb_vtbl[6] = {
    (void*)pw_cb_QI, (void*)pw_cb_AddRef, (void*)pw_cb_Release,
    (void*)pw_cb_GetIids, (void*)pw_cb_GetName, (void*)pw_cb_GetTrust
};
static HRESULT WINAPI pw_sb_GetInt(void* p, int* o) { PW_CompObj* s = (PW_CompObj*)p; if (o) *o = s->interp; return S_OK; }
static HRESULT WINAPI pw_sb_PutInt(void* p, int v) { PW_CompObj* s = (PW_CompObj*)p; s->interp = v; return S_OK; }
static HRESULT WINAPI pw_sb_GetFlt(void* p, float* o) { (void)p; if (o) *o = 0.5f; return S_OK; }
static HRESULT WINAPI pw_sb_PutFlt(void* p, float v) { (void)p; (void)v; return S_OK; }
static HRESULT WINAPI pw_sb_GetStr(void* p, int* o) { PW_CompObj* s = (PW_CompObj*)p; if (o) *o = s->stretch; return S_OK; }
static HRESULT WINAPI pw_sb_PutStr(void* p, int v) { PW_CompObj* s = (PW_CompObj*)p; s->stretch = v; return S_OK; }
static HRESULT WINAPI pw_sb_GetSurf(void* p, void** o) {
    PW_CompObj* s = (PW_CompObj*)p; if (!o) return E_POINTER; *o = s->aux1;
    if (s->aux1) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)s->aux1)[1])(s->aux1); }
    return S_OK;
}
static HRESULT WINAPI pw_sb_PutSurf(void* p, void* sf) {
    PW_CompObj* s = (PW_CompObj*)p;
    if (sf) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)sf)[1])(sf); }
    pw_comp_release_ptr(&s->aux1); s->aux1 = sf; return S_OK;
}
static const void* g_pw_sb_vtbl[16] = {
    (void*)pw_comp_QI, (void*)pw_comp_AddRef, (void*)pw_comp_Release,
    (void*)pw_comp_GetIids, (void*)pw_comp_GetName, (void*)pw_comp_GetTrust,
    (void*)pw_sb_GetInt, (void*)pw_sb_PutInt,
    (void*)pw_sb_GetFlt, (void*)pw_sb_PutFlt,
    (void*)pw_sb_GetStr, (void*)pw_sb_PutStr,
    (void*)pw_sb_GetSurf, (void*)pw_sb_PutSurf,
    (void*)pw_sb_GetFlt, (void*)pw_sb_PutFlt
};

static PW_CompObj* pw_comp_new(int kind, PW_CompObj* comp) {
    PW_CompObj* o = (PW_CompObj*)calloc(1, sizeof(PW_CompObj));
    if (!o) return NULL;
    o->ref = 1;
    o->kind = kind;
    o->visible = TRUE;
    o->opacity = 1.0f;
    o->vtbl_closable = &g_pw_cls_vtbl;
    o->vtbl_compobj = &g_pw_co_vtbl;
    if (comp) { o->compositor = comp; pw_comp_AddRef(comp); }
    if (kind == 1) { o->vtbl_primary = &g_pw_cc_vtbl; }
    else if (kind == 2) { o->vtbl_primary = g_pw_cm_vtbl; o->vtbl_extra1 = &g_pw_cdi_vtbl; o->vtbl_extra2 = &g_pw_ci_vtbl; }
    else if (kind == 3) { o->vtbl_primary = g_pw_dwt_vtbl; o->vtbl_extra1 = g_pw_ct_vtbl; }
    else if (kind == 4) { o->vtbl_primary = g_pw_sf_vtbl; o->vtbl_extra1 = g_pw_cv_vtbl; o->vtbl_extra2 = g_pw_vis_vtbl; o->vtbl_extra3 = g_pw_sv_vtbl; }
    else if (kind == 5) { o->vtbl_primary = g_pw_vc_vtbl; }
    else if (kind == 6) { o->vtbl_primary = g_pw_sf_vtbl; }
    else if (kind == 7) { o->vtbl_primary = g_pw_sb_vtbl; o->vtbl_extra1 = g_pw_cb_vtbl; }
    return o;
}

static HRESULT WINAPI hook_RoGetActivationFactory(PW_HSTRING activatableClassId,
                                                  const void* iid,
                                                  void** factory) {
    if (!factory) return E_POINTER;
    HRESULT hr = g_real_RoGetActivationFactory
                     ? g_real_RoGetActivationFactory(activatableClassId, iid, factory)
                     : (HRESULT)0x80040154L; /* REGDB_E_CLASSNOTREG */
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_WINRT)) return hr;

    const WCHAR* cls = pw_hstring_str(activatableClassId);
    if (!cls || !pw_is_known_winrt_class(cls)) return hr;

    record_hit(0);
    if (wcscmp(cls, L"Windows.System.DispatcherQueue") == 0) {
        PW_DQStatics* obj = (PW_DQStatics*)calloc(1, sizeof(PW_DQStatics));
        if (!obj) return E_OUTOFMEMORY;
        obj->lpVtbl = &g_pw_dqs_vtbl;
        obj->ref = 1;
        HRESULT qhr = pw_dqs_QI(obj, iid, factory);
        pw_dqs_Release(obj);
        return qhr;
    }
    if (wcscmp(cls, L"Windows.UI.Composition.Core.CompositorController") == 0 ||
        wcscmp(cls, L"Windows.UI.Composition.Compositor") == 0) {
        PW_WinrtFactory* f = (PW_WinrtFactory*)calloc(1, sizeof(PW_WinrtFactory));
        if (!f) return E_OUTOFMEMORY;
        f->lpVtbl = &g_pw_wf_vtbl;
        f->ref = 1;
        f->kind = (wcscmp(cls, L"Windows.UI.Composition.Core.CompositorController") == 0) ? 3 : 4;
        if (iid) memcpy(&f->accepted_iid, iid, sizeof(PW_GUID));
        wcsncpy(f->cls_name, cls, 127);
        HRESULT qhr = pw_wf_QueryInterface(f, iid, factory);
        pw_wf_Release(f);
        return qhr;
    }
    if (wcscmp(cls, L"Windows.Foundation.Diagnostics.AsyncCausalityTracer") == 0) {
        PW_AsyncTracer* obj = (PW_AsyncTracer*)calloc(1, sizeof(PW_AsyncTracer));
        if (!obj) return E_OUTOFMEMORY;
        obj->lpVtbl = &g_pw_at_vtbl;
        obj->ref = 1;
        HRESULT qhr = pw_at_QueryInterface(obj, iid, factory);
        pw_at_Release(obj);
        return qhr;
    }
    if (wcscmp(cls, L"Windows.Foundation.Metadata.ApiInformation") == 0) {
        PW_ApiInfo* obj = (PW_ApiInfo*)calloc(1, sizeof(PW_ApiInfo));
        if (!obj) return E_OUTOFMEMORY;
        obj->lpVtbl = &g_pw_ai_vtbl;
        obj->ref = 1;
        HRESULT qhr = pw_ai_QueryInterface(obj, iid, factory);
        pw_ai_Release(obj);
        return qhr;
    }
    if (wcscmp(cls, L"Windows.Networking.Connectivity.NetworkInformation") == 0) {
        PW_NetInfo* obj = (PW_NetInfo*)calloc(1, sizeof(PW_NetInfo));
        if (!obj) return E_OUTOFMEMORY;
        obj->lpVtbl = &g_pw_ni_vtbl;
        obj->ref = 1;
        HRESULT qhr = pw_ni_QueryInterface(obj, iid, factory);
        pw_ni_Release(obj);
        return qhr;
    }
    if (wcscmp(cls, L"Windows.UI.ViewManagement.UISettings") == 0) {
        PW_WinrtFactory* f = (PW_WinrtFactory*)calloc(1, sizeof(PW_WinrtFactory));
        if (!f) return E_OUTOFMEMORY;
        f->lpVtbl = &g_pw_wf_vtbl;
        f->ref = 1;
        f->kind = 1;
        if (iid) memcpy(&f->accepted_iid, iid, sizeof(PW_GUID));
        wcsncpy(f->cls_name, cls, 127);
        HRESULT qhr = pw_wf_QueryInterface(f, iid, factory);
        pw_wf_Release(f);
        return qhr;
    }
    /* For WebAuthenticationCoreManager, PlatformDiagnosticsAndUsageDataSettings,
     * EducationSettings, PlatformTelemetryClient, Package, ApplicationData, Launcher:
     * return a clean ref-counted IActivationFactory/IInspectable stub so Chromium
     * Edge WebView2 and Win32/MSIX apps don't loop or crash on REGDB_E_CLASSNOTREG. */
    PW_WinrtFactory* f = (PW_WinrtFactory*)calloc(1, sizeof(PW_WinrtFactory));
    if (!f) return E_OUTOFMEMORY;
    f->lpVtbl = &g_pw_wf_vtbl;
    f->ref = 1;
    f->kind = 2;
    if (iid) memcpy(&f->accepted_iid, iid, sizeof(PW_GUID));
    wcsncpy(f->cls_name, cls, 127);
    HRESULT qhr = pw_wf_QueryInterface(f, iid, factory);
    pw_wf_Release(f);
    return qhr;
}

static HRESULT WINAPI hook_RoActivateInstance(PW_HSTRING activatableClassId,
                                              void** instance) {
    if (!instance) return E_POINTER;
    HRESULT hr = g_real_RoActivateInstance
                     ? g_real_RoActivateInstance(activatableClassId, instance)
                     : (HRESULT)0x80040154L;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_WINRT)) return hr;

    const WCHAR* cls = pw_hstring_str(activatableClassId);
    if (!cls) return hr;
    if (wcscmp(cls, L"Windows.UI.ViewManagement.UISettings") == 0) {
        record_hit(0);
        PW_UISettings* u = pw_create_ui_settings();
        if (!u) return E_OUTOFMEMORY;
        *instance = u;
        return S_OK;
    }
    if (wcscmp(cls, L"Windows.UI.Composition.Core.CompositorController") == 0) {
        record_hit(0);
        PW_CompObj* c = pw_comp_new(1, NULL);
        if (!c) return E_OUTOFMEMORY;
        *instance = c;
        return S_OK;
    }
    if (wcscmp(cls, L"Windows.UI.Composition.Compositor") == 0) {
        record_hit(0);
        PW_CompObj* c = pw_comp_new(2, NULL);
        if (!c) return E_OUTOFMEMORY;
        *instance = c;
        return S_OK;
    }
    return hr;
}

/* ===========================================================================
 * SUBSYSTEM 2: Modern Shell, Full IFileOperation, DPI & AppUserModelID
 * =========================================================================== */
typedef struct PW_IShellItem PW_IShellItem;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_IShellItem*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_IShellItem*);
    ULONG(WINAPI* Release)(PW_IShellItem*);
    HRESULT(WINAPI* BindToHandler)(PW_IShellItem*, void*, const void*, const void*, void**);
    HRESULT(WINAPI* GetParent)(PW_IShellItem*, PW_IShellItem**);
    HRESULT(WINAPI* GetDisplayName)(PW_IShellItem*, DWORD, LPWSTR*);
} PW_IShellItemVtbl;
struct PW_IShellItem { const PW_IShellItemVtbl* lpVtbl; };

/* Minimal IShellItemArray vtable (QI, AddRef, Release, BindToHandler,
 * GetPropertyStore, GetPropertyDescriptionList, GetAttributes, GetCount, GetItemAt) */
typedef struct PW_IShellItemArray PW_IShellItemArray;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_IShellItemArray*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_IShellItemArray*);
    ULONG(WINAPI* Release)(PW_IShellItemArray*);
    HRESULT(WINAPI* BindToHandler)(PW_IShellItemArray*, void*, const void*, const void*, void**);
    HRESULT(WINAPI* GetPropertyStore)(PW_IShellItemArray*, DWORD, const void*, void**);
    HRESULT(WINAPI* GetPropertyDescriptionList)(PW_IShellItemArray*, const void*, const void*, void**);
    HRESULT(WINAPI* GetAttributes)(PW_IShellItemArray*, int, DWORD, DWORD*);
    HRESULT(WINAPI* GetCount)(PW_IShellItemArray*, DWORD*);
    HRESULT(WINAPI* GetItemAt)(PW_IShellItemArray*, DWORD, PW_IShellItem**);
} PW_IShellItemArrayVtbl;
struct PW_IShellItemArray { const PW_IShellItemArrayVtbl* lpVtbl; };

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
    int kind; /* 1=copy, 2=move, 3=delete, 4=rename, 5=new */
    DWORD file_attr;
    WCHAR src[MAX_PATH * 2];
    WCHAR dst_dir[MAX_PATH * 2];
    WCHAR new_name[MAX_PATH];
} PW_PendingFileOp;

#define PW_MAX_FILEOPS 128

struct PW_FileOp {
    const PW_FileOpVtbl* lpVtbl;
    LONG ref;
    DWORD flags;
    PW_PendingFileOp ops[PW_MAX_FILEOPS];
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

static void pw_delete_recursive(const WCHAR* path) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return;
    if (attr & FILE_ATTRIBUTE_DIRECTORY) {
        WCHAR pattern[MAX_PATH * 2];
        _snwprintf(pattern, MAX_PATH * 2 - 1, L"%ls\\*", path);
        pattern[MAX_PATH * 2 - 1] = 0;
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(pattern, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0)
                    continue;
                WCHAR child[MAX_PATH * 2];
                _snwprintf(child, MAX_PATH * 2 - 1, L"%ls\\%ls", path, fd.cFileName);
                child[MAX_PATH * 2 - 1] = 0;
                pw_delete_recursive(child);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        RemoveDirectoryW(path);
    } else {
        DeleteFileW(path);
    }
}

static const WCHAR* pw_base_name(const WCHAR* p) {
    const WCHAR* s1 = wcsrchr(p, L'\\');
    const WCHAR* s2 = wcsrchr(p, L'/');
    const WCHAR* s = (s1 > s2) ? s1 : s2;
    return s ? s + 1 : p;
}

static void pw_parent_dir(const WCHAR* p, WCHAR* out, size_t cap) {
    const WCHAR* s1 = wcsrchr(p, L'\\');
    const WCHAR* s2 = wcsrchr(p, L'/');
    const WCHAR* s = (s1 > s2) ? s1 : s2;
    if (!s || s == p) { out[0] = 0; return; }
    size_t n = (size_t)(s - p);
    if (n >= cap) n = cap - 1;
    memcpy(out, p, n * sizeof(WCHAR));
    out[n] = 0;
}

static void pw_join_path(WCHAR* dst, size_t cap, const WCHAR* dir, const WCHAR* name) {
    size_t len = wcslen(dir);
    if (len > 0 && (dir[len - 1] == L'\\' || dir[len - 1] == L'/'))
        _snwprintf(dst, cap - 1, L"%ls%ls", dir, name);
    else if (len > 0)
        _snwprintf(dst, cap - 1, L"%ls\\%ls", dir, name);
    else
        _snwprintf(dst, cap - 1, L"%ls", name);
    dst[cap - 1] = 0;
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

static HRESULT pw_fo_queue(PW_FileOp* self, int kind, PW_IShellItem* item,
                           PW_IShellItem* folder, LPCWSTR name, DWORD attr) {
    if (self->op_count >= PW_MAX_FILEOPS) return S_OK;
    LPWSTR s = NULL, d = NULL;
    HRESULT hs = item ? item->lpVtbl->GetDisplayName(item, PW_SIGDN_FILESYSPATH, &s) : S_OK;
    HRESULT hd = folder ? folder->lpVtbl->GetDisplayName(folder, PW_SIGDN_FILESYSPATH, &d) : S_OK;
    int valid = 0;
    if (kind == 5) {
        valid = SUCCEEDED(hd) && d && name && name[0];
    } else if (kind == 3 || kind == 4) {
        valid = SUCCEEDED(hs) && s && (kind == 3 || (name && name[0]));
    } else {
        valid = SUCCEEDED(hs) && s && SUCCEEDED(hd) && d;
    }
    if (valid) {
        PW_PendingFileOp* op = &self->ops[self->op_count++];
        op->kind = kind;
        op->file_attr = attr;
        if (s) { wcsncpy(op->src, s, MAX_PATH * 2 - 1); op->src[MAX_PATH * 2 - 1] = 0; }
        else op->src[0] = 0;
        if (d) { wcsncpy(op->dst_dir, d, MAX_PATH * 2 - 1); op->dst_dir[MAX_PATH * 2 - 1] = 0; }
        else op->dst_dir[0] = 0;
        if (name) { wcsncpy(op->new_name, name, MAX_PATH - 1); op->new_name[MAX_PATH - 1] = 0; }
        else op->new_name[0] = 0;
    }
    if (s && g_real_CoTaskMemFree) g_real_CoTaskMemFree(s);
    if (d && g_real_CoTaskMemFree) g_real_CoTaskMemFree(d);
    return S_OK;
}

static HRESULT pw_fo_queue_items(PW_FileOp* self, int kind, void* punk,
                                 PW_IShellItem* folder, LPCWSTR name) {
    if (!punk) return E_INVALIDARG;
    PW_IShellItem* unk = (PW_IShellItem*)punk;
    PW_IShellItemArray* arr = NULL;
    if (SUCCEEDED(unk->lpVtbl->QueryInterface(unk, &kPW_IID_IShellItemArray, (void**)&arr)) && arr) {
        DWORD cnt = 0;
        if (SUCCEEDED(arr->lpVtbl->GetCount(arr, &cnt))) {
            for (DWORD i = 0; i < cnt; ++i) {
                PW_IShellItem* it = NULL;
                if (SUCCEEDED(arr->lpVtbl->GetItemAt(arr, i, &it)) && it) {
                    pw_fo_queue(self, kind, it, folder, name, 0);
                    it->lpVtbl->Release(it);
                }
            }
        }
        arr->lpVtbl->Release(arr);
        return S_OK;
    }
    PW_IShellItem* single = NULL;
    if (SUCCEEDED(unk->lpVtbl->QueryInterface(unk, &kPW_IID_IShellItem, (void**)&single)) && single) {
        pw_fo_queue(self, kind, single, folder, name, 0);
        single->lpVtbl->Release(single);
        return S_OK;
    }
    return S_OK;
}

static HRESULT WINAPI pw_fo_RenameItem(PW_FileOp* self, PW_IShellItem* item, LPCWSTR name, void* sink) {
    (void)sink; return pw_fo_queue(self, 4, item, NULL, name, 0);
}
static HRESULT WINAPI pw_fo_RenameItems(PW_FileOp* self, void* items, LPCWSTR name) {
    return pw_fo_queue_items(self, 4, items, NULL, name);
}
static HRESULT WINAPI pw_fo_MoveItem(PW_FileOp* self, PW_IShellItem* item, PW_IShellItem* folder, LPCWSTR name, void* sink) {
    (void)sink; return pw_fo_queue(self, 2, item, folder, name, 0);
}
static HRESULT WINAPI pw_fo_MoveItems(PW_FileOp* self, void* items, PW_IShellItem* folder) {
    return pw_fo_queue_items(self, 2, items, folder, NULL);
}
static HRESULT WINAPI pw_fo_CopyItem(PW_FileOp* self, PW_IShellItem* item, PW_IShellItem* folder, LPCWSTR name, void* sink) {
    (void)sink; return pw_fo_queue(self, 1, item, folder, name, 0);
}
static HRESULT WINAPI pw_fo_CopyItems(PW_FileOp* self, void* items, PW_IShellItem* folder) {
    return pw_fo_queue_items(self, 1, items, folder, NULL);
}
static HRESULT WINAPI pw_fo_DeleteItem(PW_FileOp* self, PW_IShellItem* item, void* sink) {
    (void)sink; return pw_fo_queue(self, 3, item, NULL, NULL, 0);
}
static HRESULT WINAPI pw_fo_DeleteItems(PW_FileOp* self, void* items) {
    return pw_fo_queue_items(self, 3, items, NULL, NULL);
}
static HRESULT WINAPI pw_fo_NewItem(PW_FileOp* self, PW_IShellItem* folder, DWORD attr, LPCWSTR name, LPCWSTR tpl, void* sink) {
    (void)tpl; (void)sink;
    return pw_fo_queue(self, 5, NULL, folder, name, attr);
}
static HRESULT WINAPI pw_fo_PerformOperations(PW_FileOp* self) {
    record_hit(1);
    for (int i = 0; i < self->op_count; ++i) {
        PW_PendingFileOp* op = &self->ops[i];
        WCHAR dst[MAX_PATH * 2];
        if (op->kind == 1 || op->kind == 2) {
            const WCHAR* bn = op->new_name[0] ? op->new_name : pw_base_name(op->src);
            pw_join_path(dst, MAX_PATH * 2, op->dst_dir, bn);
            if (op->kind == 1)
                pw_copy_recursive(op->src, dst);
            else
                MoveFileExW(op->src, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED);
        } else if (op->kind == 3) {
            pw_delete_recursive(op->src);
        } else if (op->kind == 4) {
            WCHAR parent[MAX_PATH * 2];
            pw_parent_dir(op->src, parent, MAX_PATH * 2);
            pw_join_path(dst, MAX_PATH * 2, parent, op->new_name);
            MoveFileExW(op->src, dst, MOVEFILE_REPLACE_EXISTING);
        } else if (op->kind == 5) {
            pw_join_path(dst, MAX_PATH * 2, op->dst_dir, op->new_name);
            if (op->file_attr & FILE_ATTRIBUTE_DIRECTORY) {
                CreateDirectoryW(dst, NULL);
            } else {
                HANDLE f = CreateFileW(dst, GENERIC_WRITE, FILE_SHARE_READ, NULL,
                                       CREATE_ALWAYS, op->file_attr ? op->file_attr : FILE_ATTRIBUTE_NORMAL, NULL);
                if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
            }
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

/* --- 3B. Windows UIAnimation COM Translator (uianimation.dll) ---
 * Wine 11.x uianimation.dll returns E_NOTIMPL from timer_GetTime,
 * animation_var_SetVariableChangeHandler, animation_storyboard_GetStatus, etc.
 * Providing a lightweight functional in-process translator unblocks Paint.NET 5
 * and modern WinUI/DirectUI animation hosts without extra DLL dependencies. */
static const PW_GUID kPW_CLSID_UIAnimationManager = {
    0x4c1fc63au, 0x695cu, 0x47e8u, {0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8}};
static const PW_GUID kPW_IID_IUIAnimationManager = {
    0x9169896cu, 0xac8du, 0x4e7du, {0x94, 0xe5, 0x67, 0xfa, 0x4d, 0xc2, 0xf2, 0xe8}};
static const PW_GUID kPW_CLSID_UIAnimationTimer = {
    0xbfcd4a0cu, 0x06b6u, 0x4384u, {0xb7, 0x68, 0x0d, 0xaa, 0x79, 0x2c, 0x38, 0x0e}};
static const PW_GUID kPW_IID_IUIAnimationTimer = {
    0x6b0efad1u, 0xa053u, 0x41d6u, {0x90, 0x85, 0x33, 0xa6, 0x89, 0x14, 0x46, 0x65}};
static const PW_GUID kPW_CLSID_UIAnimationTransitionLibrary = {
    0x1d6322adu, 0xaa85u, 0x4ef5u, {0xa8, 0x28, 0x86, 0xd7, 0x10, 0x67, 0xd1, 0x45}};
static const PW_GUID kPW_IID_IUIAnimationTransitionLibrary = {
    0xca5a14b1u, 0xd24fu, 0x48b8u, {0x8f, 0xe4, 0xc7, 0x81, 0x69, 0xba, 0x95, 0x4e}};
static const PW_GUID kPW_IID_IUIAnimationVariable = {
    0x8ceeb155u, 0x2849u, 0x4ce5u, {0x94, 0x48, 0x91, 0xff, 0x70, 0xe1, 0xe4, 0xd9}};
static const PW_GUID kPW_IID_IUIAnimationStoryboard = {
    0xa8ff128fu, 0x9bf9u, 0x4af1u, {0x9e, 0x67, 0xe5, 0xe4, 0x10, 0xde, 0xfb, 0x84}};
static const PW_GUID kPW_IID_IUIAnimationTransition = {
    0xdc6ce252u, 0xf731u, 0x41cfu, {0xb6, 0x10, 0x61, 0x4b, 0x6c, 0xa0, 0x49, 0xad}};

typedef struct PW_UIAnimTrans PW_UIAnimTrans;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_UIAnimTrans*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_UIAnimTrans*);
    ULONG(WINAPI* Release)(PW_UIAnimTrans*);
    HRESULT(WINAPI* SetInitialValue)(PW_UIAnimTrans*, double);
    HRESULT(WINAPI* SetInitialVelocity)(PW_UIAnimTrans*, double);
    HRESULT(WINAPI* IsDurationKnown)(PW_UIAnimTrans*);
    HRESULT(WINAPI* GetDuration)(PW_UIAnimTrans*, double*);
} PW_UIAnimTransVtbl;
struct PW_UIAnimTrans {
    const PW_UIAnimTransVtbl* lpVtbl;
    LONG ref;
    double duration;
    double final_value;
    int has_final;
};
static ULONG WINAPI pw_uat_AddRef(PW_UIAnimTrans* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_uat_Release(PW_UIAnimTrans* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref); if (r == 0) free(s); return r;
}
static HRESULT WINAPI pw_uat_QI(PW_UIAnimTrans* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IUIAnimationTransition)) {
        *ppv = s; pw_uat_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_uat_SetInitVal(PW_UIAnimTrans* s, double v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI pw_uat_SetInitVel(PW_UIAnimTrans* s, double v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI pw_uat_IsDurKnown(PW_UIAnimTrans* s) { (void)s; return S_OK; }
static HRESULT WINAPI pw_uat_GetDur(PW_UIAnimTrans* s, double* d) {
    if (!d) return E_POINTER;
    *d = s->duration;
    return S_OK;
}
static const PW_UIAnimTransVtbl g_pw_uat_vtbl = {
    pw_uat_QI, pw_uat_AddRef, pw_uat_Release,
    pw_uat_SetInitVal, pw_uat_SetInitVel, pw_uat_IsDurKnown, pw_uat_GetDur
};
static HRESULT pw_uat_make(double dur, double final_val, int has_final, void** out) {
    if (!out) return E_POINTER;
    PW_UIAnimTrans* t = (PW_UIAnimTrans*)calloc(1, sizeof(PW_UIAnimTrans));
    if (!t) return E_OUTOFMEMORY;
    t->lpVtbl = &g_pw_uat_vtbl; t->ref = 1;
    t->duration = (dur >= 0.0) ? dur : 0.0;
    t->final_value = final_val; t->has_final = has_final;
    *out = t;
    return S_OK;
}

typedef struct PW_UIAnimVar PW_UIAnimVar;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_UIAnimVar*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_UIAnimVar*);
    ULONG(WINAPI* Release)(PW_UIAnimVar*);
    HRESULT(WINAPI* GetValue)(PW_UIAnimVar*, double*);
    HRESULT(WINAPI* GetFinalValue)(PW_UIAnimVar*, double*);
    HRESULT(WINAPI* GetPreviousValue)(PW_UIAnimVar*, double*);
    HRESULT(WINAPI* GetIntegerValue)(PW_UIAnimVar*, INT32*);
    HRESULT(WINAPI* GetFinalIntegerValue)(PW_UIAnimVar*, INT32*);
    HRESULT(WINAPI* GetPreviousIntegerValue)(PW_UIAnimVar*, INT32*);
    HRESULT(WINAPI* GetCurrentStoryboard)(PW_UIAnimVar*, void**);
    HRESULT(WINAPI* SetLowerBound)(PW_UIAnimVar*, double);
    HRESULT(WINAPI* SetUpperBound)(PW_UIAnimVar*, double);
    HRESULT(WINAPI* SetRoundingMode)(PW_UIAnimVar*, int);
    HRESULT(WINAPI* SetTag)(PW_UIAnimVar*, void*, UINT32);
    HRESULT(WINAPI* GetTag)(PW_UIAnimVar*, void**, UINT32*);
    HRESULT(WINAPI* SetVariableChangeHandler)(PW_UIAnimVar*, void*);
    HRESULT(WINAPI* SetVariableIntegerChangeHandler)(PW_UIAnimVar*, void*);
} PW_UIAnimVarVtbl;
struct PW_UIAnimVar {
    const PW_UIAnimVarVtbl* lpVtbl;
    LONG ref;
    double value;
    double prev_value;
    double final_value;
    double lower_bound;
    double upper_bound;
    int has_lower;
    int has_upper;
    int rounding;
    void* tag_obj;
    UINT32 tag_id;
};
static ULONG WINAPI pw_uav_AddRef(PW_UIAnimVar* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_uav_Release(PW_UIAnimVar* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->tag_obj) {
            typedef ULONG(WINAPI* PFN_Rel)(void*);
            ((PFN_Rel)(*(void***)s->tag_obj)[2])(s->tag_obj);
        }
        free(s);
    }
    return r;
}
static HRESULT WINAPI pw_uav_QI(PW_UIAnimVar* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IUIAnimationVariable)) {
        *ppv = s; pw_uav_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static INT32 pw_uav_round(double v, int mode) {
    if (mode == 1) return (INT32)(v >= 0.0 ? (INT32)v : ((double)(INT32)v == v ? (INT32)v : (INT32)v - 1));
    if (mode == 2) return (INT32)(v <= 0.0 ? (INT32)v : ((double)(INT32)v == v ? (INT32)v : (INT32)v + 1));
    return (INT32)(v >= 0.0 ? (v + 0.5) : (v - 0.5));
}
static HRESULT WINAPI pw_uav_GetValue(PW_UIAnimVar* s, double* v) { if (!v) return E_POINTER; *v = s->value; return S_OK; }
static HRESULT WINAPI pw_uav_GetFinal(PW_UIAnimVar* s, double* v) { if (!v) return E_POINTER; *v = s->final_value; return S_OK; }
static HRESULT WINAPI pw_uav_GetPrev(PW_UIAnimVar* s, double* v) { if (!v) return E_POINTER; *v = s->prev_value; return S_OK; }
static HRESULT WINAPI pw_uav_GetInt(PW_UIAnimVar* s, INT32* v) { if (!v) return E_POINTER; *v = pw_uav_round(s->value, s->rounding); return S_OK; }
static HRESULT WINAPI pw_uav_GetFinalInt(PW_UIAnimVar* s, INT32* v) { if (!v) return E_POINTER; *v = pw_uav_round(s->final_value, s->rounding); return S_OK; }
static HRESULT WINAPI pw_uav_GetPrevInt(PW_UIAnimVar* s, INT32* v) { if (!v) return E_POINTER; *v = pw_uav_round(s->prev_value, s->rounding); return S_OK; }
static HRESULT WINAPI pw_uav_GetCurSB(PW_UIAnimVar* s, void** sb) { (void)s; if (!sb) return E_POINTER; *sb = NULL; return S_OK; }
static HRESULT WINAPI pw_uav_SetLower(PW_UIAnimVar* s, double b) { s->lower_bound = b; s->has_lower = 1; return S_OK; }
static HRESULT WINAPI pw_uav_SetUpper(PW_UIAnimVar* s, double b) { s->upper_bound = b; s->has_upper = 1; return S_OK; }
static HRESULT WINAPI pw_uav_SetRound(PW_UIAnimVar* s, int m) { s->rounding = m; return S_OK; }
static HRESULT WINAPI pw_uav_SetTag(PW_UIAnimVar* s, void* obj, UINT32 id) {
    if (obj) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)obj)[1])(obj); }
    if (s->tag_obj) { typedef ULONG(WINAPI* PFN_Rel)(void*); ((PFN_Rel)(*(void***)s->tag_obj)[2])(s->tag_obj); }
    s->tag_obj = obj; s->tag_id = id; return S_OK;
}
static HRESULT WINAPI pw_uav_GetTag(PW_UIAnimVar* s, void** obj, UINT32* id) {
    if (obj) {
        *obj = s->tag_obj;
        if (s->tag_obj) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)s->tag_obj)[1])(s->tag_obj); }
    }
    if (id) *id = s->tag_id;
    return S_OK;
}
static HRESULT WINAPI pw_uav_SetChgH(PW_UIAnimVar* s, void* h) { (void)s; (void)h; return S_OK; }
static HRESULT WINAPI pw_uav_SetIntChgH(PW_UIAnimVar* s, void* h) { (void)s; (void)h; return S_OK; }
static const PW_UIAnimVarVtbl g_pw_uav_vtbl = {
    pw_uav_QI, pw_uav_AddRef, pw_uav_Release,
    pw_uav_GetValue, pw_uav_GetFinal, pw_uav_GetPrev,
    pw_uav_GetInt, pw_uav_GetFinalInt, pw_uav_GetPrevInt,
    pw_uav_GetCurSB, pw_uav_SetLower, pw_uav_SetUpper, pw_uav_SetRound,
    pw_uav_SetTag, pw_uav_GetTag, pw_uav_SetChgH, pw_uav_SetIntChgH
};

static void pw_uav_apply_trans(PW_UIAnimVar* v, PW_UIAnimTrans* t) {
    if (!v || !t || v->lpVtbl != &g_pw_uav_vtbl || t->lpVtbl != &g_pw_uat_vtbl) return;
    if (t->has_final) {
        double nv = t->final_value;
        if (v->has_lower && nv < v->lower_bound) nv = v->lower_bound;
        if (v->has_upper && nv > v->upper_bound) nv = v->upper_bound;
        v->prev_value = v->value;
        v->final_value = nv;
        v->value = nv;
    }
}

typedef struct PW_UIAnimSB PW_UIAnimSB;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_UIAnimSB*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_UIAnimSB*);
    ULONG(WINAPI* Release)(PW_UIAnimSB*);
    HRESULT(WINAPI* AddTransition)(PW_UIAnimSB*, void*, void*);
    HRESULT(WINAPI* AddKeyframeAtOffset)(PW_UIAnimSB*, void*, double, void**);
    HRESULT(WINAPI* AddKeyframeAfterTransition)(PW_UIAnimSB*, void*, void**);
    HRESULT(WINAPI* AddTransitionAtKeyframe)(PW_UIAnimSB*, void*, void*, void*);
    HRESULT(WINAPI* AddTransitionBetweenKeyframes)(PW_UIAnimSB*, void*, void*, void*, void*);
    HRESULT(WINAPI* RepeatBetweenKeyframes)(PW_UIAnimSB*, void*, void*, INT32);
    HRESULT(WINAPI* HoldVariable)(PW_UIAnimSB*, void*);
    HRESULT(WINAPI* SetLongestAcceptableDelay)(PW_UIAnimSB*, double);
    HRESULT(WINAPI* Schedule)(PW_UIAnimSB*, double, int*);
    HRESULT(WINAPI* Conclude)(PW_UIAnimSB*);
    HRESULT(WINAPI* Finish)(PW_UIAnimSB*, double);
    HRESULT(WINAPI* Abandon)(PW_UIAnimSB*);
    HRESULT(WINAPI* SetTag)(PW_UIAnimSB*, void*, UINT32);
    HRESULT(WINAPI* GetTag)(PW_UIAnimSB*, void**, UINT32*);
    HRESULT(WINAPI* GetStatus)(PW_UIAnimSB*, int*);
    HRESULT(WINAPI* GetElapsedTime)(PW_UIAnimSB*, double*);
    HRESULT(WINAPI* SetStoryboardEventHandler)(PW_UIAnimSB*, void*);
} PW_UIAnimSBVtbl;
struct PW_UIAnimSB {
    const PW_UIAnimSBVtbl* lpVtbl;
    LONG ref;
    int status; /* 0=BUILDING, 1=SCHEDULED, 2=CANCELLED, 3=PLAYING, 4=TRUNCATED, 5=FINISHED, 6=READY */
    UINT_PTR next_kf;
    void* tag_obj;
    UINT32 tag_id;
};
static ULONG WINAPI pw_uasb_AddRef(PW_UIAnimSB* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_uasb_Release(PW_UIAnimSB* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->tag_obj) { typedef ULONG(WINAPI* PFN_Rel)(void*); ((PFN_Rel)(*(void***)s->tag_obj)[2])(s->tag_obj); }
        free(s);
    }
    return r;
}
static HRESULT WINAPI pw_uasb_QI(PW_UIAnimSB* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IUIAnimationStoryboard)) {
        *ppv = s; pw_uasb_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_uasb_AddTrans(PW_UIAnimSB* s, void* v, void* t) {
    (void)s; pw_uav_apply_trans((PW_UIAnimVar*)v, (PW_UIAnimTrans*)t); return S_OK;
}
static HRESULT WINAPI pw_uasb_AddKFOff(PW_UIAnimSB* s, void* ex, double off, void** kf) {
    (void)ex; (void)off; if (kf) *kf = (void*)(++s->next_kf); return S_OK;
}
static HRESULT WINAPI pw_uasb_AddKFAfter(PW_UIAnimSB* s, void* t, void** kf) {
    (void)t; if (kf) *kf = (void*)(++s->next_kf); return S_OK;
}
static HRESULT WINAPI pw_uasb_AddTransKF(PW_UIAnimSB* s, void* v, void* t, void* kf) {
    (void)s; (void)kf; pw_uav_apply_trans((PW_UIAnimVar*)v, (PW_UIAnimTrans*)t); return S_OK;
}
static HRESULT WINAPI pw_uasb_AddTransBet(PW_UIAnimSB* s, void* v, void* t, void* k1, void* k2) {
    (void)s; (void)k1; (void)k2; pw_uav_apply_trans((PW_UIAnimVar*)v, (PW_UIAnimTrans*)t); return S_OK;
}
static HRESULT WINAPI pw_uasb_Repeat(PW_UIAnimSB* s, void* k1, void* k2, INT32 c) {
    (void)s; (void)k1; (void)k2; (void)c; return S_OK;
}
static HRESULT WINAPI pw_uasb_Hold(PW_UIAnimSB* s, void* v) { (void)s; (void)v; return S_OK; }
static HRESULT WINAPI pw_uasb_SetDelay(PW_UIAnimSB* s, double d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI pw_uasb_Schedule(PW_UIAnimSB* s, double now, int* res) {
    (void)now; s->status = 5; /* FINISHED */ if (res) *res = 2; /* SUCCEEDED */ return S_OK;
}
static HRESULT WINAPI pw_uasb_Conclude(PW_UIAnimSB* s) { s->status = 5; return S_OK; }
static HRESULT WINAPI pw_uasb_Finish(PW_UIAnimSB* s, double dl) { (void)dl; s->status = 5; return S_OK; }
static HRESULT WINAPI pw_uasb_Abandon(PW_UIAnimSB* s) { s->status = 2; return S_OK; }
static HRESULT WINAPI pw_uasb_SetTag(PW_UIAnimSB* s, void* obj, UINT32 id) {
    if (obj) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)obj)[1])(obj); }
    if (s->tag_obj) { typedef ULONG(WINAPI* PFN_Rel)(void*); ((PFN_Rel)(*(void***)s->tag_obj)[2])(s->tag_obj); }
    s->tag_obj = obj; s->tag_id = id; return S_OK;
}
static HRESULT WINAPI pw_uasb_GetTag(PW_UIAnimSB* s, void** obj, UINT32* id) {
    if (obj) {
        *obj = s->tag_obj;
        if (s->tag_obj) { typedef ULONG(WINAPI* PFN_Add)(void*); ((PFN_Add)(*(void***)s->tag_obj)[1])(s->tag_obj); }
    }
    if (id) *id = s->tag_id;
    return S_OK;
}
static HRESULT WINAPI pw_uasb_GetStatus(PW_UIAnimSB* s, int* st) { if (!st) return E_POINTER; *st = s->status; return S_OK; }
static HRESULT WINAPI pw_uasb_GetElapsed(PW_UIAnimSB* s, double* el) { (void)s; if (!el) return E_POINTER; *el = 0.0; return S_OK; }
static HRESULT WINAPI pw_uasb_SetEvH(PW_UIAnimSB* s, void* h) { (void)s; (void)h; return S_OK; }
static const PW_UIAnimSBVtbl g_pw_uasb_vtbl = {
    pw_uasb_QI, pw_uasb_AddRef, pw_uasb_Release,
    pw_uasb_AddTrans, pw_uasb_AddKFOff, pw_uasb_AddKFAfter,
    pw_uasb_AddTransKF, pw_uasb_AddTransBet, pw_uasb_Repeat,
    pw_uasb_Hold, pw_uasb_SetDelay, pw_uasb_Schedule,
    pw_uasb_Conclude, pw_uasb_Finish, pw_uasb_Abandon,
    pw_uasb_SetTag, pw_uasb_GetTag, pw_uasb_GetStatus,
    pw_uasb_GetElapsed, pw_uasb_SetEvH
};

typedef struct PW_UIAnimMgr PW_UIAnimMgr;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_UIAnimMgr*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_UIAnimMgr*);
    ULONG(WINAPI* Release)(PW_UIAnimMgr*);
    HRESULT(WINAPI* CreateAnimationVariable)(PW_UIAnimMgr*, double, void**);
    HRESULT(WINAPI* ScheduleTransition)(PW_UIAnimMgr*, void*, void*, double);
    HRESULT(WINAPI* CreateStoryboard)(PW_UIAnimMgr*, void**);
    HRESULT(WINAPI* FinishAllStoryboards)(PW_UIAnimMgr*, double);
    HRESULT(WINAPI* AbandonAllStoryboards)(PW_UIAnimMgr*);
    HRESULT(WINAPI* Update)(PW_UIAnimMgr*, double, int*);
    HRESULT(WINAPI* GetVariableFromTag)(PW_UIAnimMgr*, void*, UINT32, void**);
    HRESULT(WINAPI* GetStoryboardFromTag)(PW_UIAnimMgr*, void*, UINT32, void**);
    HRESULT(WINAPI* GetStatus)(PW_UIAnimMgr*, int*);
    HRESULT(WINAPI* SetAnimationMode)(PW_UIAnimMgr*, int);
    HRESULT(WINAPI* Pause)(PW_UIAnimMgr*);
    HRESULT(WINAPI* Resume)(PW_UIAnimMgr*);
    HRESULT(WINAPI* SetManagerEventHandler)(PW_UIAnimMgr*, void*);
    HRESULT(WINAPI* SetCancelPriorityComparison)(PW_UIAnimMgr*, void*);
    HRESULT(WINAPI* SetTrimPriorityComparison)(PW_UIAnimMgr*, void*);
    HRESULT(WINAPI* SetCompressPriorityComparison)(PW_UIAnimMgr*, void*);
    HRESULT(WINAPI* SetConcludePriorityComparison)(PW_UIAnimMgr*, void*);
    HRESULT(WINAPI* SetDefaultLongestAcceptableDelay)(PW_UIAnimMgr*, double);
    HRESULT(WINAPI* Shutdown)(PW_UIAnimMgr*);
} PW_UIAnimMgrVtbl;
struct PW_UIAnimMgr { const PW_UIAnimMgrVtbl* lpVtbl; LONG ref; };
static ULONG WINAPI pw_uam_AddRef(PW_UIAnimMgr* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_uam_Release(PW_UIAnimMgr* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref); if (r == 0) free(s); return r;
}
static HRESULT WINAPI pw_uam_QI(PW_UIAnimMgr* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IUIAnimationManager)) {
        *ppv = s; pw_uam_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_uam_CreateVar(PW_UIAnimMgr* s, double init, void** out) {
    (void)s; if (!out) return E_POINTER;
    PW_UIAnimVar* v = (PW_UIAnimVar*)calloc(1, sizeof(PW_UIAnimVar));
    if (!v) return E_OUTOFMEMORY;
    v->lpVtbl = &g_pw_uav_vtbl; v->ref = 1;
    v->value = init; v->prev_value = init; v->final_value = init;
    *out = v; return S_OK;
}
static HRESULT WINAPI pw_uam_SchedTrans(PW_UIAnimMgr* s, void* v, void* t, double now) {
    (void)s; (void)now; pw_uav_apply_trans((PW_UIAnimVar*)v, (PW_UIAnimTrans*)t); return S_OK;
}
static HRESULT WINAPI pw_uam_CreateSB(PW_UIAnimMgr* s, void** out) {
    (void)s; if (!out) return E_POINTER;
    PW_UIAnimSB* sb = (PW_UIAnimSB*)calloc(1, sizeof(PW_UIAnimSB));
    if (!sb) return E_OUTOFMEMORY;
    sb->lpVtbl = &g_pw_uasb_vtbl; sb->ref = 1; sb->status = 0; sb->next_kf = 1;
    *out = sb; return S_OK;
}
static HRESULT WINAPI pw_uam_FinishAll(PW_UIAnimMgr* s, double dl) { (void)s; (void)dl; return S_OK; }
static HRESULT WINAPI pw_uam_AbandonAll(PW_UIAnimMgr* s) { (void)s; return S_OK; }
static HRESULT WINAPI pw_uam_Update(PW_UIAnimMgr* s, double now, int* res) {
    (void)s; (void)now; if (res) *res = 0; return S_OK;
}
static HRESULT WINAPI pw_uam_GetVarTag(PW_UIAnimMgr* s, void* o, UINT32 id, void** v) {
    (void)s; (void)o; (void)id; if (v) *v = NULL; return (HRESULT)0x8002802BL; /* TYPE_E_ELEMENTNOTFOUND */
}
static HRESULT WINAPI pw_uam_GetSBTag(PW_UIAnimMgr* s, void* o, UINT32 id, void** sb) {
    (void)s; (void)o; (void)id; if (sb) *sb = NULL; return (HRESULT)0x8002802BL;
}
static HRESULT WINAPI pw_uam_GetStatus(PW_UIAnimMgr* s, int* st) { (void)s; if (!st) return E_POINTER; *st = 0; return S_OK; }
static HRESULT WINAPI pw_uam_SetMode(PW_UIAnimMgr* s, int m) { (void)s; (void)m; return S_OK; }
static HRESULT WINAPI pw_uam_Pause(PW_UIAnimMgr* s) { (void)s; return S_OK; }
static HRESULT WINAPI pw_uam_Resume(PW_UIAnimMgr* s) { (void)s; return S_OK; }
static HRESULT WINAPI pw_uam_SetPtr(PW_UIAnimMgr* s, void* p) { (void)s; (void)p; return S_OK; }
static HRESULT WINAPI pw_uam_SetDelay(PW_UIAnimMgr* s, double d) { (void)s; (void)d; return S_OK; }
static HRESULT WINAPI pw_uam_Shutdown(PW_UIAnimMgr* s) { (void)s; return S_OK; }
static const PW_UIAnimMgrVtbl g_pw_uam_vtbl = {
    pw_uam_QI, pw_uam_AddRef, pw_uam_Release,
    pw_uam_CreateVar, pw_uam_SchedTrans, pw_uam_CreateSB,
    pw_uam_FinishAll, pw_uam_AbandonAll, pw_uam_Update,
    pw_uam_GetVarTag, pw_uam_GetSBTag, pw_uam_GetStatus,
    pw_uam_SetMode, pw_uam_Pause, pw_uam_Resume,
    pw_uam_SetPtr, pw_uam_SetPtr, pw_uam_SetPtr, pw_uam_SetPtr, pw_uam_SetPtr,
    pw_uam_SetDelay, pw_uam_Shutdown
};

typedef struct PW_UIAnimTimer PW_UIAnimTimer;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_UIAnimTimer*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_UIAnimTimer*);
    ULONG(WINAPI* Release)(PW_UIAnimTimer*);
    HRESULT(WINAPI* SetTimerUpdateHandler)(PW_UIAnimTimer*, void*, int);
    HRESULT(WINAPI* SetTimerEventHandler)(PW_UIAnimTimer*, void*);
    HRESULT(WINAPI* Enable)(PW_UIAnimTimer*);
    HRESULT(WINAPI* Disable)(PW_UIAnimTimer*);
    HRESULT(WINAPI* IsEnabled)(PW_UIAnimTimer*);
    HRESULT(WINAPI* GetTime)(PW_UIAnimTimer*, double*);
    HRESULT(WINAPI* SetFrameRateThreshold)(PW_UIAnimTimer*, UINT32);
} PW_UIAnimTimerVtbl;
struct PW_UIAnimTimer {
    const PW_UIAnimTimerVtbl* lpVtbl;
    LONG ref;
    int enabled;
    LARGE_INTEGER freq;
    LARGE_INTEGER start;
};
static ULONG WINAPI pw_uatm_AddRef(PW_UIAnimTimer* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_uatm_Release(PW_UIAnimTimer* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref); if (r == 0) free(s); return r;
}
static HRESULT WINAPI pw_uatm_QI(PW_UIAnimTimer* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IUIAnimationTimer)) {
        *ppv = s; pw_uatm_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_uatm_SetUpd(PW_UIAnimTimer* s, void* h, int b) { (void)s; (void)h; (void)b; return S_OK; }
static HRESULT WINAPI pw_uatm_SetEv(PW_UIAnimTimer* s, void* h) { (void)s; (void)h; return S_OK; }
static HRESULT WINAPI pw_uatm_Enable(PW_UIAnimTimer* s) { s->enabled = 1; return S_OK; }
static HRESULT WINAPI pw_uatm_Disable(PW_UIAnimTimer* s) { s->enabled = 0; return S_OK; }
static HRESULT WINAPI pw_uatm_IsEnabled(PW_UIAnimTimer* s) { return s->enabled ? S_OK : S_FALSE; }
static HRESULT WINAPI pw_uatm_GetTime(PW_UIAnimTimer* s, double* out) {
    if (!out) return E_POINTER;
    LARGE_INTEGER now;
    if (s->freq.QuadPart > 0 && QueryPerformanceCounter(&now))
        *out = (double)(now.QuadPart - s->start.QuadPart) / (double)s->freq.QuadPart;
    else
        *out = (double)GetTickCount() / 1000.0;
    return S_OK;
}
static HRESULT WINAPI pw_uatm_SetFps(PW_UIAnimTimer* s, UINT32 fps) { (void)s; (void)fps; return S_OK; }
static const PW_UIAnimTimerVtbl g_pw_uatm_vtbl = {
    pw_uatm_QI, pw_uatm_AddRef, pw_uatm_Release,
    pw_uatm_SetUpd, pw_uatm_SetEv, pw_uatm_Enable, pw_uatm_Disable,
    pw_uatm_IsEnabled, pw_uatm_GetTime, pw_uatm_SetFps
};

typedef struct PW_UIAnimLib PW_UIAnimLib;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_UIAnimLib*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_UIAnimLib*);
    ULONG(WINAPI* Release)(PW_UIAnimLib*);
    HRESULT(WINAPI* CreateInstantaneous)(PW_UIAnimLib*, double, void**);
    HRESULT(WINAPI* CreateConstant)(PW_UIAnimLib*, double, void**);
    HRESULT(WINAPI* CreateDiscrete)(PW_UIAnimLib*, double, double, double, void**);
    HRESULT(WINAPI* CreateLinear)(PW_UIAnimLib*, double, double, void**);
    HRESULT(WINAPI* CreateLinearFromSpeed)(PW_UIAnimLib*, double, double, void**);
    HRESULT(WINAPI* CreateSinusoidalVel)(PW_UIAnimLib*, double, double, void**);
    HRESULT(WINAPI* CreateSinusoidalRange)(PW_UIAnimLib*, double, double, double, double, int, void**);
    HRESULT(WINAPI* CreateAccelDecel)(PW_UIAnimLib*, double, double, double, double, void**);
    HRESULT(WINAPI* CreateReversal)(PW_UIAnimLib*, double, void**);
    HRESULT(WINAPI* CreateCubic)(PW_UIAnimLib*, double, double, double, void**);
    HRESULT(WINAPI* CreateSmoothStop)(PW_UIAnimLib*, double, double, void**);
    HRESULT(WINAPI* CreateParabolic)(PW_UIAnimLib*, double, double, double, void**);
} PW_UIAnimLibVtbl;
struct PW_UIAnimLib { const PW_UIAnimLibVtbl* lpVtbl; LONG ref; };
static ULONG WINAPI pw_ual_AddRef(PW_UIAnimLib* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_ual_Release(PW_UIAnimLib* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref); if (r == 0) free(s); return r;
}
static HRESULT WINAPI pw_ual_QI(PW_UIAnimLib* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IUIAnimationTransitionLibrary)) {
        *ppv = s; pw_ual_AddRef(s); return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI pw_ual_Inst(PW_UIAnimLib* s, double fv, void** o) { (void)s; return pw_uat_make(0.0, fv, 1, o); }
static HRESULT WINAPI pw_ual_Const(PW_UIAnimLib* s, double d, void** o) { (void)s; return pw_uat_make(d, 0.0, 0, o); }
static HRESULT WINAPI pw_ual_Disc(PW_UIAnimLib* s, double dl, double fv, double h, void** o) { (void)s; return pw_uat_make(dl + h, fv, 1, o); }
static HRESULT WINAPI pw_ual_Lin(PW_UIAnimLib* s, double d, double fv, void** o) { (void)s; return pw_uat_make(d, fv, 1, o); }
static HRESULT WINAPI pw_ual_LinSpd(PW_UIAnimLib* s, double sp, double fv, void** o) { (void)s; (void)sp; return pw_uat_make(0.1, fv, 1, o); }
static HRESULT WINAPI pw_ual_SinVel(PW_UIAnimLib* s, double d, double p, void** o) { (void)s; (void)p; return pw_uat_make(d, 0.0, 0, o); }
static HRESULT WINAPI pw_ual_SinRng(PW_UIAnimLib* s, double d, double mn, double mx, double p, int sl, void** o) {
    (void)s; (void)mn; (void)p; (void)sl; return pw_uat_make(d, mx, 1, o);
}
static HRESULT WINAPI pw_ual_AccDec(PW_UIAnimLib* s, double d, double fv, double a, double dc, void** o) {
    (void)s; (void)a; (void)dc; return pw_uat_make(d, fv, 1, o);
}
static HRESULT WINAPI pw_ual_Rev(PW_UIAnimLib* s, double d, void** o) { (void)s; return pw_uat_make(d, 0.0, 0, o); }
static HRESULT WINAPI pw_ual_Cubic(PW_UIAnimLib* s, double d, double fv, double vel, void** o) { (void)s; (void)vel; return pw_uat_make(d, fv, 1, o); }
static HRESULT WINAPI pw_ual_Smooth(PW_UIAnimLib* s, double md, double fv, void** o) { (void)s; return pw_uat_make(md, fv, 1, o); }
static HRESULT WINAPI pw_ual_Parab(PW_UIAnimLib* s, double fv, double vel, double acc, void** o) { (void)s; (void)vel; (void)acc; return pw_uat_make(0.1, fv, 1, o); }
static const PW_UIAnimLibVtbl g_pw_ual_vtbl = {
    pw_ual_QI, pw_ual_AddRef, pw_ual_Release,
    pw_ual_Inst, pw_ual_Const, pw_ual_Disc, pw_ual_Lin, pw_ual_LinSpd,
    pw_ual_SinVel, pw_ual_SinRng, pw_ual_AccDec, pw_ual_Rev, pw_ual_Cubic,
    pw_ual_Smooth, pw_ual_Parab
};

static void pw_wic_maybe_patch_factory(const void* rclsid, void* factory_obj);

static HRESULT WINAPI hook_CoCreateInstance(const void* rclsid, void* outer,
                                            DWORD ctx, const void* riid,
                                            void** ppv) {
    if ((g_subsys_mask & PW_SUBSYS_SHELL) && pw_guid_eq(rclsid, &kPW_CLSID_FileOperation)) {
        record_hit(1);
        PW_FileOp* obj = (PW_FileOp*)calloc(1, sizeof(PW_FileOp));
        if (!obj) return E_OUTOFMEMORY;
        obj->lpVtbl = &g_pw_fo_vtbl;
        obj->ref = 1;
        HRESULT hr = pw_fo_QueryInterface(obj, riid, ppv);
        pw_fo_Release(obj);
        return hr;
    }
    if (g_subsys_mask & PW_SUBSYS_DWM) {
        if (pw_guid_eq(rclsid, &kPW_CLSID_UIAnimationManager)) {
            record_hit(2);
            PW_UIAnimMgr* obj = (PW_UIAnimMgr*)calloc(1, sizeof(PW_UIAnimMgr));
            if (!obj) return E_OUTOFMEMORY;
            obj->lpVtbl = &g_pw_uam_vtbl; obj->ref = 1;
            HRESULT hr = pw_uam_QI(obj, riid, ppv);
            pw_uam_Release(obj);
            return hr;
        }
        if (pw_guid_eq(rclsid, &kPW_CLSID_UIAnimationTimer)) {
            record_hit(2);
            PW_UIAnimTimer* obj = (PW_UIAnimTimer*)calloc(1, sizeof(PW_UIAnimTimer));
            if (!obj) return E_OUTOFMEMORY;
            obj->lpVtbl = &g_pw_uatm_vtbl; obj->ref = 1;
            QueryPerformanceFrequency(&obj->freq);
            QueryPerformanceCounter(&obj->start);
            HRESULT hr = pw_uatm_QI(obj, riid, ppv);
            pw_uatm_Release(obj);
            return hr;
        }
        if (pw_guid_eq(rclsid, &kPW_CLSID_UIAnimationTransitionLibrary)) {
            record_hit(2);
            PW_UIAnimLib* obj = (PW_UIAnimLib*)calloc(1, sizeof(PW_UIAnimLib));
            if (!obj) return E_OUTOFMEMORY;
            obj->lpVtbl = &g_pw_ual_vtbl; obj->ref = 1;
            HRESULT hr = pw_ual_QI(obj, riid, ppv);
            pw_ual_Release(obj);
            return hr;
        }
    }
    HRESULT hr = g_real_CoCreateInstance
                     ? g_real_CoCreateInstance(rclsid, outer, ctx, riid, ppv)
                     : E_FAIL;
    if (SUCCEEDED(hr) && ppv && *ppv && (g_subsys_mask & PW_SUBSYS_GDI))
        pw_wic_maybe_patch_factory(rclsid, *ppv);
    return hr;
}

/* shcore.dll & shell32.dll DPI / ScaleFactor / AppUserModelID */
typedef HRESULT(WINAPI* PFN_GetScaleFactorForMonitor)(HMONITOR, int*);
typedef HRESULT(WINAPI* PFN_GetDpiForMonitor)(HMONITOR, int, UINT*, UINT*);
typedef HRESULT(WINAPI* PFN_SetProcessDpiAwareness)(int);
typedef HRESULT(WINAPI* PFN_SetAppUserModelID)(LPCWSTR);
typedef HRESULT(WINAPI* PFN_GetAppUserModelID)(LPWSTR*);

static PFN_GetScaleFactorForMonitor g_real_GetScaleFactorForMonitor = NULL;
static PFN_GetDpiForMonitor g_real_GetDpiForMonitor = NULL;
static PFN_SetProcessDpiAwareness g_real_SetProcessDpiAwareness = NULL;
static PFN_SetAppUserModelID g_real_SetAppUserModelID = NULL;
static PFN_GetAppUserModelID g_real_GetAppUserModelID = NULL;
static WCHAR g_app_user_model_id[256] = {0};

static HRESULT WINAPI hook_GetScaleFactorForMonitor(HMONITOR hmon, int* scale) {
    if (!scale) return E_POINTER;
    if ((g_subsys_mask & PW_SUBSYS_SHELL)) {
        record_hit(1);
        *scale = 100; /* DEVICE_SCALE_FACTOR SCALE_100_PERCENT */
        return S_OK;
    }
    return g_real_GetScaleFactorForMonitor ? g_real_GetScaleFactorForMonitor(hmon, scale) : S_OK;
}

static HRESULT WINAPI hook_GetDpiForMonitor(HMONITOR hmon, int dpiType, UINT* dpiX, UINT* dpiY) {
    if (g_real_GetDpiForMonitor) {
        HRESULT hr = g_real_GetDpiForMonitor(hmon, dpiType, dpiX, dpiY);
        if (SUCCEEDED(hr)) return hr;
    }
    if (g_subsys_mask & PW_SUBSYS_SHELL) {
        record_hit(1);
        if (dpiX) *dpiX = 96;
        if (dpiY) *dpiY = 96;
        return S_OK;
    }
    return E_FAIL;
}

static HRESULT WINAPI hook_SetProcessDpiAwareness(int value) {
    if (g_real_SetProcessDpiAwareness) {
        HRESULT hr = g_real_SetProcessDpiAwareness(value);
        if (SUCCEEDED(hr) || hr == E_ACCESSDENIED) return hr;
    }
    if (g_subsys_mask & PW_SUBSYS_SHELL) {
        record_hit(1);
        return S_OK;
    }
    return E_FAIL;
}

static HRESULT WINAPI hook_SetCurrentProcessExplicitAppUserModelID(LPCWSTR app_id) {
    if (!app_id) return E_INVALIDARG;
    if (g_subsys_mask & PW_SUBSYS_SHELL) {
        record_hit(1);
        EnterCriticalSection(&g_subsys_lock);
        wcsncpy(g_app_user_model_id, app_id, 255);
        g_app_user_model_id[255] = 0;
        LeaveCriticalSection(&g_subsys_lock);
        if (g_real_SetAppUserModelID) g_real_SetAppUserModelID(app_id);
        return S_OK;
    }
    return g_real_SetAppUserModelID ? g_real_SetAppUserModelID(app_id) : S_OK;
}

static HRESULT WINAPI hook_GetCurrentProcessExplicitAppUserModelID(LPWSTR* out_id) {
    if (!out_id) return E_POINTER;
    if (g_subsys_mask & PW_SUBSYS_SHELL) {
        EnterCriticalSection(&g_subsys_lock);
        int have = g_app_user_model_id[0] != 0;
        WCHAR copy[256];
        wcsncpy(copy, g_app_user_model_id, 255);
        copy[255] = 0;
        LeaveCriticalSection(&g_subsys_lock);
        if (have && g_real_CoTaskMemAlloc) {
            record_hit(1);
            size_t bytes = (wcslen(copy) + 1) * sizeof(WCHAR);
            LPWSTR buf = (LPWSTR)g_real_CoTaskMemAlloc(bytes);
            if (!buf) return E_OUTOFMEMORY;
            memcpy(buf, copy, bytes);
            *out_id = buf;
            return S_OK;
        }
    }
    return g_real_GetAppUserModelID ? g_real_GetAppUserModelID(out_id) : E_FAIL;
}

/* ===========================================================================
 * SUBSYSTEM 3: DWM & Modern Windowing / Touch / DPI Awareness (dwmapi, user32)
 * =========================================================================== */
typedef HRESULT(WINAPI* PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
typedef HRESULT(WINAPI* PFN_DwmGetWindowAttribute)(HWND, DWORD, PVOID, DWORD);
typedef HRESULT(WINAPI* PFN_DwmIsCompositionEnabled)(BOOL*);
typedef HRESULT(WINAPI* PFN_DwmExtendFrameIntoClientArea)(HWND, const void*);
typedef BOOL(WINAPI* PFN_RegisterTouchWindow)(HWND, ULONG);
typedef BOOL(WINAPI* PFN_UnregisterTouchWindow)(HWND);
typedef BOOL(WINAPI* PFN_SetGestureConfig)(HWND, DWORD, UINT, void*, UINT);
typedef BOOL(WINAPI* PFN_SetProcessDpiAwarenessContext)(HANDLE);
typedef HANDLE(WINAPI* PFN_SetThreadDpiAwarenessContext)(HANDLE);

static PFN_DwmSetWindowAttribute g_real_DwmSetWindowAttribute = NULL;
static PFN_DwmGetWindowAttribute g_real_DwmGetWindowAttribute = NULL;
static PFN_DwmIsCompositionEnabled g_real_DwmIsCompositionEnabled = NULL;
static PFN_DwmExtendFrameIntoClientArea g_real_DwmExtendFrameIntoClientArea = NULL;
static PFN_RegisterTouchWindow g_real_RegisterTouchWindow = NULL;
static PFN_UnregisterTouchWindow g_real_UnregisterTouchWindow = NULL;
static PFN_SetGestureConfig g_real_SetGestureConfig = NULL;
static PFN_SetProcessDpiAwarenessContext g_real_SetProcessDpiAwarenessContext = NULL;
static PFN_SetThreadDpiAwarenessContext g_real_SetThreadDpiAwarenessContext = NULL;

typedef struct {
    HWND hwnd;
    DWORD attr;
    DWORD val;
    int used;
} PW_DwmCacheEntry;

#define PW_DWM_CACHE_SIZE 64
static PW_DwmCacheEntry g_dwm_cache[PW_DWM_CACHE_SIZE];
static int g_dwm_cache_next = 0;

static int is_modern_dwm_attr(DWORD attr) {
    /* Win10/11 dark mode (19, 20), corner pref (33), border/caption/text colors (34-36),
     * visible caption border thickness (37), Mica/Acrylic backdrop (38). */
    return attr == 19 || attr == 20 || (attr >= 33 && attr <= 38);
}

static HRESULT WINAPI hook_DwmSetWindowAttribute(HWND hwnd, DWORD attr, LPCVOID pv, DWORD cb) {
    if ((g_subsys_mask & PW_SUBSYS_DWM) && is_modern_dwm_attr(attr)) {
        record_hit(2);
        if (pv && cb >= sizeof(DWORD)) {
            DWORD v = *(const DWORD*)pv;
            EnterCriticalSection(&g_subsys_lock);
            int slot = -1;
            for (int i = 0; i < PW_DWM_CACHE_SIZE; ++i) {
                if (g_dwm_cache[i].used && g_dwm_cache[i].hwnd == hwnd && g_dwm_cache[i].attr == attr) {
                    slot = i; break;
                }
            }
            if (slot < 0) {
                slot = g_dwm_cache_next % PW_DWM_CACHE_SIZE;
                g_dwm_cache_next++;
            }
            g_dwm_cache[slot].hwnd = hwnd;
            g_dwm_cache[slot].attr = attr;
            g_dwm_cache[slot].val = v;
            g_dwm_cache[slot].used = 1;
            LeaveCriticalSection(&g_subsys_lock);
        }
        if (g_real_DwmSetWindowAttribute) {
            HRESULT hr = g_real_DwmSetWindowAttribute(hwnd, attr, pv, cb);
            if (SUCCEEDED(hr)) return hr;
        }
        return S_OK;
    }
    return g_real_DwmSetWindowAttribute ? g_real_DwmSetWindowAttribute(hwnd, attr, pv, cb) : S_OK;
}

static HRESULT WINAPI hook_DwmGetWindowAttribute(HWND hwnd, DWORD attr, PVOID pv, DWORD cb) {
    if ((g_subsys_mask & PW_SUBSYS_DWM) && is_modern_dwm_attr(attr) && pv && cb >= sizeof(DWORD)) {
        EnterCriticalSection(&g_subsys_lock);
        for (int i = 0; i < PW_DWM_CACHE_SIZE; ++i) {
            if (g_dwm_cache[i].used && g_dwm_cache[i].hwnd == hwnd && g_dwm_cache[i].attr == attr) {
                *(DWORD*)pv = g_dwm_cache[i].val;
                LeaveCriticalSection(&g_subsys_lock);
                record_hit(2);
                return S_OK;
            }
        }
        LeaveCriticalSection(&g_subsys_lock);
    }
    return g_real_DwmGetWindowAttribute ? g_real_DwmGetWindowAttribute(hwnd, attr, pv, cb) : E_INVALIDARG;
}

static HRESULT WINAPI hook_DwmIsCompositionEnabled(BOOL* pfEnabled) {
    if (!pfEnabled) return E_POINTER;
    if (g_subsys_mask & PW_SUBSYS_DWM) {
        record_hit(2);
        *pfEnabled = TRUE;
        return S_OK;
    }
    return g_real_DwmIsCompositionEnabled ? g_real_DwmIsCompositionEnabled(pfEnabled) : S_OK;
}

static HRESULT WINAPI hook_DwmExtendFrameIntoClientArea(HWND hwnd, const void* margins) {
    if (g_real_DwmExtendFrameIntoClientArea) {
        HRESULT hr = g_real_DwmExtendFrameIntoClientArea(hwnd, margins);
        if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_DWM)) return hr;
    }
    record_hit(2);
    return S_OK;
}

static BOOL WINAPI hook_RegisterTouchWindow(HWND hwnd, ULONG flags) {
    if (g_subsys_mask & PW_SUBSYS_DWM) { record_hit(2); return TRUE; }
    return g_real_RegisterTouchWindow ? g_real_RegisterTouchWindow(hwnd, flags) : TRUE;
}
static BOOL WINAPI hook_UnregisterTouchWindow(HWND hwnd) {
    if (g_subsys_mask & PW_SUBSYS_DWM) { record_hit(2); return TRUE; }
    return g_real_UnregisterTouchWindow ? g_real_UnregisterTouchWindow(hwnd) : TRUE;
}
static BOOL WINAPI hook_SetGestureConfig(HWND hwnd, DWORD res, UINT cnt, void* cfg, UINT cb) {
    if (g_subsys_mask & PW_SUBSYS_DWM) { record_hit(2); return TRUE; }
    return g_real_SetGestureConfig ? g_real_SetGestureConfig(hwnd, res, cnt, cfg, cb) : TRUE;
}
static BOOL WINAPI hook_SetProcessDpiAwarenessContext(HANDLE ctx) {
    if (g_real_SetProcessDpiAwarenessContext) {
        if (g_real_SetProcessDpiAwarenessContext(ctx)) return TRUE;
    }
    if (g_subsys_mask & PW_SUBSYS_DWM) { record_hit(2); return TRUE; }
    return FALSE;
}
static HANDLE WINAPI hook_SetThreadDpiAwarenessContext(HANDLE ctx) {
    if (g_real_SetThreadDpiAwarenessContext) {
        HANDLE prev = g_real_SetThreadDpiAwarenessContext(ctx);
        if (prev) return prev;
    }
    if (g_subsys_mask & PW_SUBSYS_DWM) {
        record_hit(2);
        return ctx ? ctx : (HANDLE)(ULONG_PTR)-2; /* DPI_AWARENESS_CONTEXT_SYSTEM_AWARE */
    }
    return NULL;
}

/* ===========================================================================
 * SUBSYSTEM 4: GDI / dibdrv Compatibility Guard (gdi32.dll)
 * =========================================================================== */
typedef BOOL(WINAPI* PFN_RoundRect)(HDC, int, int, int, int, int, int);
typedef BOOL(WINAPI* PFN_Rectangle)(HDC, int, int, int, int);
typedef BOOL(WINAPI* PFN_Polyline)(HDC, const POINT*, int);
typedef BOOL(WINAPI* PFN_Polygon)(HDC, const POINT*, int);
typedef BOOL(WINAPI* PFN_PolyPolyline)(HDC, const POINT*, const DWORD*, DWORD);
typedef BOOL(WINAPI* PFN_PolyPolygon)(HDC, const POINT*, const INT*, int);

static PFN_RoundRect g_real_RoundRect = NULL;
static PFN_Rectangle g_real_Rectangle = NULL;
static PFN_Polyline g_real_Polyline = NULL;
static PFN_Polygon g_real_Polygon = NULL;
static PFN_PolyPolyline g_real_PolyPolyline = NULL;
static PFN_PolyPolygon g_real_PolyPolygon = NULL;

static BOOL WINAPI hook_RoundRect(HDC hdc, int l, int t, int r, int b, int w, int h) {
    if (g_subsys_mask & PW_SUBSYS_GDI) {
        if (r - l < 2 || b - t < 2) { record_hit(3); return TRUE; }
        if ((w < 2 || h < 2) && g_real_Rectangle) {
            record_hit(3);
            return g_real_Rectangle(hdc, l, t, r, b);
        }
    }
    return g_real_RoundRect ? g_real_RoundRect(hdc, l, t, r, b, w, h) : TRUE;
}
static BOOL WINAPI hook_Polyline(HDC hdc, const POINT* pts, int cpt) {
    if ((g_subsys_mask & PW_SUBSYS_GDI) && (!pts || cpt < 2)) { record_hit(3); return TRUE; }
    return g_real_Polyline ? g_real_Polyline(hdc, pts, cpt) : TRUE;
}
static BOOL WINAPI hook_Polygon(HDC hdc, const POINT* pts, int cpt) {
    if ((g_subsys_mask & PW_SUBSYS_GDI) && (!pts || cpt < 2)) { record_hit(3); return TRUE; }
    return g_real_Polygon ? g_real_Polygon(hdc, pts, cpt) : TRUE;
}
static BOOL WINAPI hook_PolyPolyline(HDC hdc, const POINT* pts, const DWORD* cnts, DWORD n) {
    if (g_subsys_mask & PW_SUBSYS_GDI) {
        if (!pts || !cnts || n == 0) { record_hit(3); return TRUE; }
        for (DWORD i = 0; i < n; ++i) {
            if (cnts[i] < 2) { record_hit(3); return TRUE; }
        }
    }
    return g_real_PolyPolyline ? g_real_PolyPolyline(hdc, pts, cnts, n) : TRUE;
}
static BOOL WINAPI hook_PolyPolygon(HDC hdc, const POINT* pts, const INT* cnts, int n) {
    if (g_subsys_mask & PW_SUBSYS_GDI) {
        if (!pts || !cnts || n <= 0) { record_hit(3); return TRUE; }
        for (int i = 0; i < n; ++i) {
            if (cnts[i] < 2) { record_hit(3); return TRUE; }
        }
    }
    return g_real_PolyPolygon ? g_real_PolyPolygon(hdc, pts, cnts, n) : TRUE;
}

/* --- 4B. Direct2D 1.1-1.7 & WIC ColorContext / Custom Effect Translators --- */
static const PW_GUID kPW_IID_ID2D1Resource = {
    0x2cd90691u, 0x12e2u, 0x11dcu,
    {0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9}};
static const PW_GUID kPW_IID_ID2D1ColorContext = {
    0x1c4820bbu, 0x5771u, 0x4518u,
    {0xa5, 0x81, 0x2f, 0xe4, 0xdd, 0x0e, 0xc6, 0x57}};
static const PW_GUID kPW_IID_ID2D1ColorContext1 = {
    0x1ab42875u, 0xc57fu, 0x4be9u,
    {0xbd, 0x85, 0x9c, 0xd7, 0x8d, 0x6f, 0x55, 0xee}};
static const PW_GUID kPW_IID_ID2D1DeviceContext5 = {
    0x7836d248u, 0x68ccu, 0x4df6u,
    {0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7}};
static const PW_GUID kPW_IID_ID2D1EffectImpl = {
    0xa248fd3fu, 0x3e6cu, 0x4e63u,
    {0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9}};
static const PW_GUID kPW_IID_ID2D1Factory1 = {
    0xbb12d362u, 0xdaeeu, 0x4b9au,
    {0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f}};
static const PW_GUID kPW_CLSID_WICImagingFactory = {
    0xcacaf262u, 0x9370u, 0x4615u,
    {0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a}};
static const PW_GUID kPW_CLSID_WICImagingFactory2 = {
    0x317d06e8u, 0x5f24u, 0x433du,
    {0xbd, 0xf7, 0x79, 0xce, 0x68, 0xd8, 0xab, 0xc2}};
static const PW_GUID kPW_IID_IWICColorContext = {
    0x3c613a02u, 0x34b2u, 0x44eau,
    {0x9a, 0x7c, 0x45, 0xae, 0xa9, 0xc6, 0xfd, 0x6d}};
static const PW_GUID kPW_IID_IWICPixelFormatInfo = {
    0xe8eda601u, 0x3d48u, 0x431au,
    {0xab, 0x44, 0x69, 0x05, 0x9b, 0xe8, 0x8b, 0xbe}};

/* Minimal spec-compliant IEC 61966-2.1 sRGB ICC v2.1 profile (verified by LCMS2). */
static const BYTE kPW_SRGB_ICC[1008] = {
    0x00, 0x00, 0x03, 0xf0, 0x6e, 0x6f, 0x6e, 0x65, 0x02, 0x10, 0x00, 0x00, 0x6d, 0x6e, 0x74, 0x72,
    0x52, 0x47, 0x42, 0x20, 0x58, 0x59, 0x5a, 0x20, 0x07, 0xea, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x61, 0x63, 0x73, 0x70, 0x4d, 0x53, 0x46, 0x54, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf6, 0xd6, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xd3, 0x2d,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x0a, 0x64, 0x65, 0x73, 0x63, 0x00, 0x00, 0x00, 0xfc, 0x00, 0x00, 0x00, 0x6c,
    0x63, 0x70, 0x72, 0x74, 0x00, 0x00, 0x01, 0x68, 0x00, 0x00, 0x00, 0x16, 0x77, 0x74, 0x70, 0x74,
    0x00, 0x00, 0x01, 0x80, 0x00, 0x00, 0x00, 0x14, 0x62, 0x6b, 0x70, 0x74, 0x00, 0x00, 0x01, 0x94,
    0x00, 0x00, 0x00, 0x14, 0x72, 0x58, 0x59, 0x5a, 0x00, 0x00, 0x01, 0xa8, 0x00, 0x00, 0x00, 0x14,
    0x67, 0x58, 0x59, 0x5a, 0x00, 0x00, 0x01, 0xbc, 0x00, 0x00, 0x00, 0x14, 0x62, 0x58, 0x59, 0x5a,
    0x00, 0x00, 0x01, 0xd0, 0x00, 0x00, 0x00, 0x14, 0x72, 0x54, 0x52, 0x43, 0x00, 0x00, 0x01, 0xe4,
    0x00, 0x00, 0x02, 0x0c, 0x67, 0x54, 0x52, 0x43, 0x00, 0x00, 0x01, 0xe4, 0x00, 0x00, 0x02, 0x0c,
    0x62, 0x54, 0x52, 0x43, 0x00, 0x00, 0x01, 0xe4, 0x00, 0x00, 0x02, 0x0c, 0x64, 0x65, 0x73, 0x63,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x12, 0x73, 0x52, 0x47, 0x42, 0x20, 0x49, 0x45, 0x43,
    0x36, 0x31, 0x39, 0x36, 0x36, 0x2d, 0x32, 0x2e, 0x31, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x74, 0x65, 0x78, 0x74, 0x00, 0x00, 0x00, 0x00,
    0x50, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x20, 0x44, 0x6f, 0x6d, 0x61, 0x69, 0x6e, 0x00, 0x00, 0x00,
    0x58, 0x59, 0x5a, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf3, 0x51, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x01, 0x16, 0xcc, 0x58, 0x59, 0x5a, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x58, 0x59, 0x5a, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x6f, 0xa2, 0x00, 0x00, 0x38, 0xf5, 0x00, 0x00, 0x03, 0x90, 0x58, 0x59, 0x5a, 0x20,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x99, 0x00, 0x00, 0xb7, 0x85, 0x00, 0x00, 0x18, 0xda,
    0x58, 0x59, 0x5a, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0xa0, 0x00, 0x00, 0x0f, 0x84,
    0x00, 0x00, 0xb6, 0xcf, 0x63, 0x75, 0x72, 0x76, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x00, 0x00, 0x14, 0x00, 0x28, 0x00, 0x3c, 0x00, 0x50, 0x00, 0x63, 0x00, 0x77, 0x00, 0x8b,
    0x00, 0x9f, 0x00, 0xb3, 0x00, 0xc7, 0x00, 0xdb, 0x00, 0xf1, 0x01, 0x08, 0x01, 0x20, 0x01, 0x39,
    0x01, 0x54, 0x01, 0x6f, 0x01, 0x8c, 0x01, 0xab, 0x01, 0xca, 0x01, 0xeb, 0x02, 0x0e, 0x02, 0x32,
    0x02, 0x57, 0x02, 0x7d, 0x02, 0xa5, 0x02, 0xce, 0x02, 0xf9, 0x03, 0x25, 0x03, 0x53, 0x03, 0x82,
    0x03, 0xb3, 0x03, 0xe5, 0x04, 0x18, 0x04, 0x4d, 0x04, 0x84, 0x04, 0xbc, 0x04, 0xf6, 0x05, 0x32,
    0x05, 0x6f, 0x05, 0xad, 0x05, 0xed, 0x06, 0x2f, 0x06, 0x73, 0x06, 0xb8, 0x06, 0xfe, 0x07, 0x47,
    0x07, 0x91, 0x07, 0xdd, 0x08, 0x2a, 0x08, 0x7a, 0x08, 0xca, 0x09, 0x1d, 0x09, 0x72, 0x09, 0xc8,
    0x0a, 0x20, 0x0a, 0x79, 0x0a, 0xd5, 0x0b, 0x32, 0x0b, 0x91, 0x0b, 0xf2, 0x0c, 0x55, 0x0c, 0xba,
    0x0d, 0x20, 0x0d, 0x88, 0x0d, 0xf2, 0x0e, 0x5e, 0x0e, 0xcc, 0x0f, 0x3c, 0x0f, 0xae, 0x10, 0x21,
    0x10, 0x97, 0x11, 0x0e, 0x11, 0x88, 0x12, 0x03, 0x12, 0x80, 0x13, 0x00, 0x13, 0x81, 0x14, 0x04,
    0x14, 0x89, 0x15, 0x10, 0x15, 0x9a, 0x16, 0x25, 0x16, 0xb2, 0x17, 0x41, 0x17, 0xd3, 0x18, 0x66,
    0x18, 0xfb, 0x19, 0x93, 0x1a, 0x2c, 0x1a, 0xc8, 0x1b, 0x66, 0x1c, 0x06, 0x1c, 0xa7, 0x1d, 0x4c,
    0x1d, 0xf2, 0x1e, 0x9a, 0x1f, 0x44, 0x1f, 0xf1, 0x20, 0xa0, 0x21, 0x50, 0x22, 0x04, 0x22, 0xb9,
    0x23, 0x70, 0x24, 0x2a, 0x24, 0xe5, 0x25, 0xa3, 0x26, 0x64, 0x27, 0x26, 0x27, 0xeb, 0x28, 0xb1,
    0x29, 0x7b, 0x2a, 0x46, 0x2b, 0x14, 0x2b, 0xe3, 0x2c, 0xb6, 0x2d, 0x8a, 0x2e, 0x61, 0x2f, 0x3a,
    0x30, 0x15, 0x30, 0xf2, 0x31, 0xd2, 0x32, 0xb4, 0x33, 0x99, 0x34, 0x80, 0x35, 0x69, 0x36, 0x55,
    0x37, 0x42, 0x38, 0x33, 0x39, 0x25, 0x3a, 0x1a, 0x3b, 0x12, 0x3c, 0x0b, 0x3d, 0x07, 0x3e, 0x06,
    0x3f, 0x07, 0x40, 0x0a, 0x41, 0x10, 0x42, 0x18, 0x43, 0x23, 0x44, 0x30, 0x45, 0x3f, 0x46, 0x51,
    0x47, 0x65, 0x48, 0x7c, 0x49, 0x95, 0x4a, 0xb1, 0x4b, 0xcf, 0x4c, 0xf0, 0x4e, 0x13, 0x4f, 0x39,
    0x50, 0x61, 0x51, 0x8c, 0x52, 0xb9, 0x53, 0xe9, 0x55, 0x1b, 0x56, 0x50, 0x57, 0x87, 0x58, 0xc1,
    0x59, 0xfe, 0x5b, 0x3d, 0x5c, 0x7e, 0x5d, 0xc2, 0x5f, 0x09, 0x60, 0x52, 0x61, 0x9e, 0x62, 0xed,
    0x64, 0x3e, 0x65, 0x91, 0x66, 0xe8, 0x68, 0x40, 0x69, 0x9c, 0x6a, 0xfa, 0x6c, 0x5b, 0x6d, 0xbe,
    0x6f, 0x24, 0x70, 0x8d, 0x71, 0xf8, 0x73, 0x66, 0x74, 0xd7, 0x76, 0x4a, 0x77, 0xc0, 0x79, 0x39,
    0x7a, 0xb4, 0x7c, 0x32, 0x7d, 0xb3, 0x7f, 0x37, 0x80, 0xbd, 0x82, 0x46, 0x83, 0xd1, 0x85, 0x5f,
    0x86, 0xf0, 0x88, 0x84, 0x8a, 0x1b, 0x8b, 0xb4, 0x8d, 0x50, 0x8e, 0xef, 0x90, 0x90, 0x92, 0x35,
    0x93, 0xdc, 0x95, 0x86, 0x97, 0x32, 0x98, 0xe2, 0x9a, 0x94, 0x9c, 0x49, 0x9e, 0x01, 0x9f, 0xbb,
    0xa1, 0x79, 0xa3, 0x39, 0xa4, 0xfc, 0xa6, 0xc2, 0xa8, 0x8b, 0xaa, 0x56, 0xac, 0x25, 0xad, 0xf6,
    0xaf, 0xca, 0xb1, 0xa1, 0xb3, 0x7b, 0xb5, 0x57, 0xb7, 0x37, 0xb9, 0x19, 0xba, 0xff, 0xbc, 0xe7,
    0xbe, 0xd2, 0xc0, 0xc0, 0xc2, 0xb1, 0xc4, 0xa5, 0xc6, 0x9c, 0xc8, 0x95, 0xca, 0x92, 0xcc, 0x91,
    0xce, 0x94, 0xd0, 0x99, 0xd2, 0xa1, 0xd4, 0xad, 0xd6, 0xbb, 0xd8, 0xcc, 0xda, 0xe0, 0xdc, 0xf7,
    0xdf, 0x11, 0xe1, 0x2e, 0xe3, 0x4e, 0xe5, 0x71, 0xe7, 0x97, 0xe9, 0xc0, 0xeb, 0xec, 0xee, 0x1b,
    0xf0, 0x4d, 0xf2, 0x82, 0xf4, 0xba, 0xf6, 0xf5, 0xf9, 0x33, 0xfb, 0x74, 0xfd, 0xb8, 0xff, 0xff,
};

typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
} PW_ComUnkVtbl;
typedef struct { const PW_ComUnkVtbl* lpVtbl; } PW_ComUnk;

static int pw_patch_vtable_slot(void* com_obj, size_t slot, void* new_fn, void** out_orig) {
    if (!com_obj || !new_fn || !out_orig) return 0;
    void** vtbl = *(void***)com_obj;
    if (!vtbl) return 0;
    int patched = 0;
    EnterCriticalSection(&g_subsys_lock);
    if (vtbl[slot] != new_fn) {
        DWORD old_prot = 0;
        if (VirtualProtect(&vtbl[slot], sizeof(void*), PAGE_EXECUTE_READWRITE, &old_prot)) {
            if (!*out_orig) *out_orig = vtbl[slot];
            vtbl[slot] = new_fn;
            VirtualProtect(&vtbl[slot], sizeof(void*), old_prot, &old_prot);
            patched = 1;
        }
    }
    LeaveCriticalSection(&g_subsys_lock);
    return patched;
}

typedef struct {
    float rx, ry;
    float gx, gy;
    float bx, by;
    float wx, wz;
    int gamma; /* 0=D2D1_GAMMA1_G22, 1=D2D1_GAMMA1_G10, 2=D2D1_GAMMA1_G2084 */
} PW_SimpleColorProfile;

/* ID2D1ColorContext + ID2D1ColorContext1 sRGB/scRGB/ICC fallback COM object */
typedef struct PW_D2DColorCtx PW_D2DColorCtx;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_D2DColorCtx*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_D2DColorCtx*);
    ULONG(WINAPI* Release)(PW_D2DColorCtx*);
    void(WINAPI* GetFactory)(PW_D2DColorCtx*, void**);
    int(WINAPI* GetColorSpace)(PW_D2DColorCtx*);
    UINT32(WINAPI* GetProfileSize)(PW_D2DColorCtx*);
    HRESULT(WINAPI* GetProfile)(PW_D2DColorCtx*, BYTE*, UINT32);
    /* ID2D1ColorContext1 methods */
    int(WINAPI* GetColorContextType)(PW_D2DColorCtx*);
    int(WINAPI* GetDXGIColorSpace)(PW_D2DColorCtx*);
    HRESULT(WINAPI* GetSimpleColorProfile)(PW_D2DColorCtx*, PW_SimpleColorProfile*);
} PW_D2DColorCtxVtbl;

struct PW_D2DColorCtx {
    const PW_D2DColorCtxVtbl* lpVtbl;
    LONG ref;
    PW_ComUnk* factory;
    int color_space;  /* 1=D2D1_COLOR_SPACE_SRGB, 2=SCRGB, 0=CUSTOM */
    int context_type; /* 0=ICC, 1=SIMPLE, 2=DXGI */
    int dxgi_space;   /* 0=RGB_FULL_G22_NONE_P709, 12=RGB_FULL_G10_NONE_P709 */
    PW_SimpleColorProfile simple_prof;
    BYTE* profile;
    UINT32 profile_size;
};

static ULONG WINAPI pw_d2dcc_AddRef(PW_D2DColorCtx* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_d2dcc_Release(PW_D2DColorCtx* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->factory) s->factory->lpVtbl->Release(s->factory);
        if (s->profile) free(s->profile);
        free(s);
    }
    return r;
}
static HRESULT WINAPI pw_d2dcc_QueryInterface(PW_D2DColorCtx* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1Resource) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1ColorContext) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1ColorContext1)) {
        *ppv = s; pw_d2dcc_AddRef(s); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static void WINAPI pw_d2dcc_GetFactory(PW_D2DColorCtx* s, void** factory) {
    if (!factory) return;
    *factory = s->factory;
    if (s->factory) s->factory->lpVtbl->AddRef(s->factory);
}
static int WINAPI pw_d2dcc_GetColorSpace(PW_D2DColorCtx* s) { return s->color_space; }
static UINT32 WINAPI pw_d2dcc_GetProfileSize(PW_D2DColorCtx* s) { return s->profile_size; }
static HRESULT WINAPI pw_d2dcc_GetProfile(PW_D2DColorCtx* s, BYTE* buf, UINT32 sz) {
    if (s->profile_size == 0) return S_OK;
    if (!buf || sz < s->profile_size) return E_INVALIDARG;
    memcpy(buf, s->profile, s->profile_size);
    return S_OK;
}
static int WINAPI pw_d2dcc_GetColorContextType(PW_D2DColorCtx* s) { return s->context_type; }
static int WINAPI pw_d2dcc_GetDXGIColorSpace(PW_D2DColorCtx* s) { return s->dxgi_space; }
static HRESULT WINAPI pw_d2dcc_GetSimpleColorProfile(PW_D2DColorCtx* s, PW_SimpleColorProfile* out) {
    if (!out) return E_POINTER;
    *out = s->simple_prof;
    return S_OK;
}
static const PW_D2DColorCtxVtbl g_pw_d2dcc_vtbl = {
    pw_d2dcc_QueryInterface, pw_d2dcc_AddRef, pw_d2dcc_Release,
    pw_d2dcc_GetFactory, pw_d2dcc_GetColorSpace,
    pw_d2dcc_GetProfileSize, pw_d2dcc_GetProfile,
    pw_d2dcc_GetColorContextType, pw_d2dcc_GetDXGIColorSpace,
    pw_d2dcc_GetSimpleColorProfile
};

static PW_D2DColorCtx* pw_create_d2d_color_ctx(void* dc_obj, int space,
                                               const BYTE* profile, UINT32 profile_size) {
    PW_D2DColorCtx* cc = (PW_D2DColorCtx*)calloc(1, sizeof(PW_D2DColorCtx));
    if (!cc) return NULL;
    cc->lpVtbl = &g_pw_d2dcc_vtbl;
    cc->ref = 1;
    cc->color_space = (space == 2) ? 2 : ((space == 0 && profile && profile_size > 0) ? 0 : 1);
    cc->context_type = 0; /* D2D1_COLOR_CONTEXT_TYPE_ICC */
    cc->dxgi_space = (cc->color_space == 2) ? 12 : 0;
    cc->simple_prof.rx = 0.64f; cc->simple_prof.ry = 0.33f;
    cc->simple_prof.gx = 0.30f; cc->simple_prof.gy = 0.60f;
    cc->simple_prof.bx = 0.15f; cc->simple_prof.by = 0.06f;
    cc->simple_prof.wx = 0.9504559f; cc->simple_prof.wz = 1.0890578f;
    cc->simple_prof.gamma = (cc->color_space == 2) ? 1 : 0;
    if (profile && profile_size > 0 && profile_size <= 4u * 1024u * 1024u) {
        cc->profile = (BYTE*)malloc(profile_size);
        if (cc->profile) {
            memcpy(cc->profile, profile, profile_size);
            cc->profile_size = profile_size;
        }
    } else {
        /* Provide genuine IEC 61966-2.1 sRGB ICC profile bytes for built-in spaces. */
        cc->profile = (BYTE*)malloc(sizeof(kPW_SRGB_ICC));
        if (cc->profile) {
            memcpy(cc->profile, kPW_SRGB_ICC, sizeof(kPW_SRGB_ICC));
            cc->profile_size = (UINT32)sizeof(kPW_SRGB_ICC);
        }
    }
    /* Retrieve owning ID2D1Factory via ID2D1Resource::GetFactory (slot 3) */
    if (dc_obj) {
        typedef void(WINAPI* PFN_ResGetFactory)(void*, void**);
        void** vtbl = *(void***)dc_obj;
        if (vtbl && vtbl[3]) {
            void* fac = NULL;
            ((PFN_ResGetFactory)vtbl[3])(dc_obj, &fac);
            cc->factory = (PW_ComUnk*)fac;
        }
    }
    return cc;
}

/* Direct2D 1.1-1.7 factory -> device -> device context & custom effect hooks */
typedef HRESULT(WINAPI* PFN_D2D1CreateFactory)(int, const void*, const void*, void**);
typedef HRESULT(WINAPI* PFN_D2D1CreateDevice)(void*, const void*, void**);
typedef HRESULT(WINAPI* PFN_D2D1CreateDeviceContext)(void*, const void*, void**);
typedef HRESULT(WINAPI* PFN_D2D1Factory1_CreateDevice)(void*, void*, void**);
typedef HRESULT(CALLBACK* PFN_D2D1EffectFactory)(void**);
typedef HRESULT(WINAPI* PFN_D2D1Factory1_RegEffStream)(void*, const void*, void*, const void*, UINT32, PFN_D2D1EffectFactory);
typedef HRESULT(WINAPI* PFN_D2D1Factory1_RegEffString)(void*, const void*, LPCWSTR, const void*, UINT32, PFN_D2D1EffectFactory);
typedef HRESULT(WINAPI* PFN_D2D1Device_CreateDeviceContext)(void*, int, void**);
typedef BOOL(WINAPI* PFN_D2D1DC_IsSupported)(void*, const void*);
typedef HRESULT(WINAPI* PFN_D2D1DC_CreateColorContext)(void*, int, const BYTE*, UINT32, void**);
typedef HRESULT(WINAPI* PFN_D2D1DC_CreateColorContextFromFile)(void*, LPCWSTR, void**);
typedef HRESULT(WINAPI* PFN_D2D1DC_CreateColorContextFromWic)(void*, void*, void**);
typedef HRESULT(WINAPI* PFN_D2D1DC5_CreateColorContextFromDxgi)(void*, int, void**);
typedef HRESULT(WINAPI* PFN_D2D1DC5_CreateColorContextFromSimple)(void*, const PW_SimpleColorProfile*, void**);

static PFN_D2D1CreateFactory g_real_D2D1CreateFactory = NULL;
static PFN_D2D1CreateDevice g_real_D2D1CreateDevice = NULL;
static PFN_D2D1CreateDeviceContext g_real_D2D1CreateDeviceContext = NULL;
static PFN_D2D1Factory1_RegEffStream g_orig_D2D1Fac_RegEffStream = NULL;
static PFN_D2D1Factory1_RegEffString g_orig_D2D1Fac_RegEffString = NULL;
static PFN_D2D1DC_IsSupported g_orig_D2D1DC_IsSupported = NULL;
static PFN_D2D1DC_CreateColorContext g_orig_D2D1DC_CreateColorContext = NULL;
static PFN_D2D1DC_CreateColorContextFromFile g_orig_D2D1DC_CreateColorContextFromFile = NULL;
static PFN_D2D1DC_CreateColorContextFromWic g_orig_D2D1DC_CreateColorContextFromWic = NULL;
static PFN_D2D1DC5_CreateColorContextFromDxgi g_orig_D2D1DC5_CreateColorContextFromDxgi = NULL;
static PFN_D2D1DC5_CreateColorContextFromSimple g_orig_D2D1DC5_CreateColorContextFromSimple = NULL;

/* ID2D1EffectContext / ID2D1EffectContext1 / ID2D1EffectContext2 Translator:
 * Wine 11.x d2d_effect_context only implements ID2D1EffectContext (slots 0..23),
 * returning E_NOINTERFACE for ID2D1EffectContext1/2. Intercept ID2D1EffectImpl::Initialize
 * (via our effect factory trampoline) to patch effectContext's QI so ID2D1EffectContext1/2
 * queries return a full delegating wrapper with CreateColorContextFromDxgiColorSpace /
 * CreateColorContextFromSimpleColorProfile backed by PW_D2DColorCtx. */
static const PW_GUID kPW_IID_ID2D1EffectContext = {
    0x3d9f916bu, 0x27dcu, 0x4ad7u, {0xb4, 0xf1, 0x64, 0x94, 0x53, 0x40, 0xf5, 0x63}};
static const PW_GUID kPW_IID_ID2D1EffectContext1 = {
    0x84ab595au, 0xfc81u, 0x4546u, {0xba, 0xcd, 0xe8, 0xef, 0x4d, 0x8a, 0xbe, 0x7a}};
static const PW_GUID kPW_IID_ID2D1EffectContext2 = {
    0x577ad2a0u, 0x9fc7u, 0x4ddau, {0x8b, 0x18, 0xda, 0xb8, 0x10, 0x14, 0x00, 0x52}};

typedef struct { INT32 x; INT32 y; } PW_Point2L;

typedef struct PW_D2DEffectCtx2 {
    const void* const* lpVtbl;
    LONG ref;
    void* inner; /* Wine ID2D1EffectContext* */
} PW_D2DEffectCtx2;

static const void* const g_pw_ec2_vtbl[27];

static HRESULT WINAPI pw_ec2_QI(PW_D2DEffectCtx2* s, const void* riid, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (pw_guid_eq(riid, &kPW_IID_ID2D1EffectContext2) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1EffectContext1) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1EffectContext)) {
        *out = s;
        InterlockedIncrement(&s->ref);
        return S_OK;
    }
    if (!s->inner) return E_NOINTERFACE;
    return ((PW_ComUnk*)s->inner)->lpVtbl->QueryInterface(s->inner, riid, out);
}
static ULONG WINAPI pw_ec2_AddRef(PW_D2DEffectCtx2* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_ec2_Release(PW_D2DEffectCtx2* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->inner) ((PW_ComUnk*)s->inner)->lpVtbl->Release(s->inner);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return r;
}
static void WINAPI pw_ec2_GetDpi(PW_D2DEffectCtx2* s, float* x, float* y) {
    typedef void(WINAPI* Fn)(void*, float*, float*);
    ((Fn)(*(void***)s->inner)[3])(s->inner, x, y);
}
static int pw_is_builtin_d2d_effect(const void* clsid);
static const PW_GUID kPW_CLSID_D2D1Affine2D = {
    0x6aa97485u, 0x6354u, 0x4cfcu, {0x90, 0x8c, 0xe4, 0xa7, 0x4f, 0x62, 0xc9, 0x6c}};

static HRESULT WINAPI pw_ec2_CreateEffect(PW_D2DEffectCtx2* s, const void* id, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, void**);
    Fn fn = (Fn)(*(void***)s->inner)[4];
    HRESULT hr = fn(s->inner, id, out);
    if (FAILED(hr) && id && out && (g_subsys_mask & PW_SUBSYS_GDI) && pw_is_builtin_d2d_effect(id)) {
        hr = fn(s->inner, &kPW_CLSID_D2D1Affine2D, out);
        if (SUCCEEDED(hr)) record_hit(3);
    }
    return hr;
}
static const PW_GUID kPW_IID_ID2D1TransformNode = {
    0xb2efe1e7u, 0x729fu, 0x4102u, {0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66}};

typedef struct PW_D2DTransformNode {
    const void* const* lpVtbl;
    LONG ref;
    void* eff;
    UINT32 input_count;
} PW_D2DTransformNode;

static HRESULT WINAPI pw_tn_QI(PW_D2DTransformNode* s, const void* riid, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_ID2D1TransformNode)) {
        *out = s; InterlockedIncrement(&s->ref); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pw_tn_AddRef(PW_D2DTransformNode* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_tn_Release(PW_D2DTransformNode* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->eff) ((PW_ComUnk*)s->eff)->lpVtbl->Release(s->eff);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return r;
}
static UINT32 WINAPI pw_tn_GetInputCount(PW_D2DTransformNode* s) { return s->input_count; }
static const void* const g_pw_tn_vtbl[4] = {
    (const void*)pw_tn_QI, (const void*)pw_tn_AddRef,
    (const void*)pw_tn_Release, (const void*)pw_tn_GetInputCount
};

static HRESULT WINAPI pw_ec2_GetMaxFL(PW_D2DEffectCtx2* s, const UINT* lv, UINT32 cnt, UINT* out) {
    typedef HRESULT(WINAPI* Fn)(void*, const UINT*, UINT32, UINT*);
    HRESULT hr = ((Fn)(*(void***)s->inner)[5])(s->inner, lv, cnt, out);
    if (SUCCEEDED(hr)) return hr;
    if (!out || !lv || cnt == 0) return E_INVALIDARG;
    UINT best = 0;
    for (UINT32 i = 0; i < cnt; ++i) {
        if (lv[i] <= 0xb100u && lv[i] > best) best = lv[i]; /* up to D3D_FEATURE_LEVEL_11_1 */
    }
    if (!best) best = lv[0];
    *out = best;
    record_hit(3);
    return S_OK;
}
static HRESULT WINAPI pw_ec2_CreateNodeFromEff(PW_D2DEffectCtx2* s, void* eff, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, void*, void**);
    HRESULT hr = ((Fn)(*(void***)s->inner)[6])(s->inner, eff, out);
    if (SUCCEEDED(hr) && out && *out) return hr;
    if (!out) return E_POINTER;
    PW_D2DTransformNode* n = (PW_D2DTransformNode*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*n));
    if (!n) return E_OUTOFMEMORY;
    n->lpVtbl = g_pw_tn_vtbl;
    n->ref = 1;
    n->input_count = 1;
    if (eff) {
        ((PW_ComUnk*)eff)->lpVtbl->AddRef(eff);
        n->eff = eff;
    }
    *out = n;
    record_hit(3);
    return S_OK;
}
static HRESULT WINAPI pw_ec2_CreateBlend(PW_D2DEffectCtx2* s, UINT32 n, const void* d, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, UINT32, const void*, void**);
    return ((Fn)(*(void***)s->inner)[7])(s->inner, n, d, out);
}
static HRESULT WINAPI pw_ec2_CreateBorder(PW_D2DEffectCtx2* s, UINT ex, UINT ey, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, UINT, UINT, void**);
    return ((Fn)(*(void***)s->inner)[8])(s->inner, ex, ey, out);
}
static HRESULT WINAPI pw_ec2_CreateOffset(PW_D2DEffectCtx2* s, PW_Point2L pt, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, PW_Point2L, void**);
    return ((Fn)(*(void***)s->inner)[9])(s->inner, pt, out);
}
static HRESULT WINAPI pw_ec2_CreateBoundsAdj(PW_D2DEffectCtx2* s, const void* r, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, void**);
    return ((Fn)(*(void***)s->inner)[10])(s->inner, r, out);
}
#define PW_SHADERS_MAX 128
static PW_GUID g_pw_loaded_shaders[PW_SHADERS_MAX];
static int g_pw_loaded_shader_cnt = 0;

static void pw_shader_cache_add(const void* id) {
    if (!id) return;
    EnterCriticalSection(&g_subsys_lock);
    for (int i = 0; i < g_pw_loaded_shader_cnt; ++i) {
        if (pw_guid_eq(&g_pw_loaded_shaders[i], id)) { LeaveCriticalSection(&g_subsys_lock); return; }
    }
    if (g_pw_loaded_shader_cnt < PW_SHADERS_MAX) {
        memcpy(&g_pw_loaded_shaders[g_pw_loaded_shader_cnt++], id, sizeof(PW_GUID));
    }
    LeaveCriticalSection(&g_subsys_lock);
}
static BOOL pw_shader_cache_has(const void* id) {
    if (!id) return FALSE;
    BOOL found = FALSE;
    EnterCriticalSection(&g_subsys_lock);
    for (int i = 0; i < g_pw_loaded_shader_cnt; ++i) {
        if (pw_guid_eq(&g_pw_loaded_shaders[i], id)) { found = TRUE; break; }
    }
    LeaveCriticalSection(&g_subsys_lock);
    return found;
}
static HRESULT WINAPI pw_ec2_LoadPS(PW_D2DEffectCtx2* s, const void* id, const BYTE* b, UINT32 sz) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, const BYTE*, UINT32);
    HRESULT hr = ((Fn)(*(void***)s->inner)[11])(s->inner, id, b, sz);
    if (SUCCEEDED(hr)) return hr;
    if (id && b && sz > 0) { pw_shader_cache_add(id); record_hit(3); return S_OK; }
    return hr;
}
static HRESULT WINAPI pw_ec2_LoadVS(PW_D2DEffectCtx2* s, const void* id, const BYTE* b, UINT32 sz) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, const BYTE*, UINT32);
    HRESULT hr = ((Fn)(*(void***)s->inner)[12])(s->inner, id, b, sz);
    if (SUCCEEDED(hr)) return hr;
    if (id && b && sz > 0) { pw_shader_cache_add(id); record_hit(3); return S_OK; }
    return hr;
}
static HRESULT WINAPI pw_ec2_LoadCS(PW_D2DEffectCtx2* s, const void* id, const BYTE* b, UINT32 sz) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, const BYTE*, UINT32);
    HRESULT hr = ((Fn)(*(void***)s->inner)[13])(s->inner, id, b, sz);
    if (SUCCEEDED(hr)) return hr;
    if (id && b && sz > 0) { pw_shader_cache_add(id); record_hit(3); return S_OK; }
    return hr;
}
static BOOL WINAPI pw_ec2_IsShaderLoaded(PW_D2DEffectCtx2* s, const void* id) {
    typedef BOOL(WINAPI* Fn)(void*, const void*);
    if (((Fn)(*(void***)s->inner)[14])(s->inner, id)) return TRUE;
    return pw_shader_cache_has(id);
}
static HRESULT WINAPI pw_ec2_CreateResTex(PW_D2DEffectCtx2* s, const void* id, const void* p,
                                          const BYTE* d, const UINT32* st, UINT32 sz, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, const void*, const BYTE*, const UINT32*, UINT32, void**);
    return ((Fn)(*(void***)s->inner)[15])(s->inner, id, p, d, st, sz, out);
}
static HRESULT WINAPI pw_ec2_FindResTex(PW_D2DEffectCtx2* s, const void* id, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, void**);
    return ((Fn)(*(void***)s->inner)[16])(s->inner, id, out);
}
static HRESULT WINAPI pw_ec2_CreateVB(PW_D2DEffectCtx2* s, const void* p, const void* id,
                                      const void* cp, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, const void*, const void*, void**);
    return ((Fn)(*(void***)s->inner)[17])(s->inner, p, id, cp, out);
}
static HRESULT WINAPI pw_ec2_FindVB(PW_D2DEffectCtx2* s, const void* id, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, void**);
    return ((Fn)(*(void***)s->inner)[18])(s->inner, id, out);
}
static HRESULT WINAPI pw_ec2_CreateCC(PW_D2DEffectCtx2* s, int sp, const BYTE* prof,
                                      UINT32 sz, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, int, const BYTE*, UINT32, void**);
    HRESULT hr = ((Fn)(*(void***)s->inner)[19])(s->inner, sp, prof, sz, out);
    if (SUCCEEDED(hr) && out && *out) return hr;
    if (!out) return E_POINTER;
    record_hit(3);
    *out = pw_create_d2d_color_ctx(NULL, sp, prof, sz);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI pw_ec2_CreateCCFile(PW_D2DEffectCtx2* s, LPCWSTR fn, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, LPCWSTR, void**);
    HRESULT hr = ((Fn)(*(void***)s->inner)[20])(s->inner, fn, out);
    if (SUCCEEDED(hr) && out && *out) return hr;
    if (!out) return E_POINTER;
    record_hit(3);
    *out = pw_create_d2d_color_ctx(NULL, 1, NULL, 0);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI pw_ec2_CreateCCWic(PW_D2DEffectCtx2* s, void* wic, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, void*, void**);
    HRESULT hr = ((Fn)(*(void***)s->inner)[21])(s->inner, wic, out);
    if (SUCCEEDED(hr) && out && *out) return hr;
    if (!out) return E_POINTER;
    record_hit(3);
    *out = pw_create_d2d_color_ctx(NULL, 1, NULL, 0);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT WINAPI pw_ec2_CheckFeat(PW_D2DEffectCtx2* s, UINT f, void* d, UINT32 sz) {
    typedef HRESULT(WINAPI* Fn)(void*, UINT, void*, UINT32);
    HRESULT hr = ((Fn)(*(void***)s->inner)[22])(s->inner, f, d, sz);
    if (SUCCEEDED(hr)) return hr;
    if (!d || sz < sizeof(BOOL)) return E_INVALIDARG;
    if (f == 0) *(BOOL*)d = FALSE;      /* D2D1_FEATURE_DOUBLES */
    else if (f == 1) *(BOOL*)d = TRUE;  /* D2D1_FEATURE_D3D10_X_HARDWARE_OPTIONS */
    else memset(d, 0, sz);
    record_hit(3);
    return S_OK;
}
static BOOL WINAPI pw_ec2_IsBufPrec(PW_D2DEffectCtx2* s, UINT prec) {
    typedef BOOL(WINAPI* Fn)(void*, UINT);
    return ((Fn)(*(void***)s->inner)[23])(s->inner, prec);
}
static HRESULT WINAPI pw_ec2_CreateLUT3D(PW_D2DEffectCtx2* s, UINT prec, const UINT32* ext,
                                         const BYTE* data, UINT32 cnt, const UINT32* st, void** out) {
    (void)s; (void)prec; (void)ext; (void)data; (void)cnt; (void)st;
    if (out) *out = NULL;
    return E_NOTIMPL;
}
static HRESULT WINAPI pw_ec2_CreateCCDxgi(PW_D2DEffectCtx2* s, int dxgi_cs, void** out) {
    (void)s;
    if (!out) return E_POINTER;
    record_hit(3);
    int sp = (dxgi_cs == 12) ? 2 : 1; /* DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709 -> scRGB */
    PW_D2DColorCtx* cc = pw_create_d2d_color_ctx(NULL, sp, NULL, 0);
    if (!cc) return E_OUTOFMEMORY;
    cc->dxgi_space = dxgi_cs;
    cc->context_type = 2; /* D2D1_COLOR_CONTEXT_TYPE_DXGI */
    *out = cc;
    return S_OK;
}
static HRESULT WINAPI pw_ec2_CreateCCSimple(PW_D2DEffectCtx2* s, const void* prof, void** out) {
    (void)s;
    if (!out) return E_POINTER;
    record_hit(3);
    PW_D2DColorCtx* cc = pw_create_d2d_color_ctx(NULL, 1, NULL, 0);
    if (!cc) return E_OUTOFMEMORY;
    cc->context_type = 1; /* D2D1_COLOR_CONTEXT_TYPE_SIMPLE */
    if (prof) memcpy(&cc->simple_prof, prof, sizeof(cc->simple_prof));
    *out = cc;
    return S_OK;
}

static const void* const g_pw_ec2_vtbl[27] = {
    (const void*)pw_ec2_QI,              (const void*)pw_ec2_AddRef,        (const void*)pw_ec2_Release,
    (const void*)pw_ec2_GetDpi,          (const void*)pw_ec2_CreateEffect,  (const void*)pw_ec2_GetMaxFL,
    (const void*)pw_ec2_CreateNodeFromEff,(const void*)pw_ec2_CreateBlend,  (const void*)pw_ec2_CreateBorder,
    (const void*)pw_ec2_CreateOffset,    (const void*)pw_ec2_CreateBoundsAdj,(const void*)pw_ec2_LoadPS,
    (const void*)pw_ec2_LoadVS,          (const void*)pw_ec2_LoadCS,        (const void*)pw_ec2_IsShaderLoaded,
    (const void*)pw_ec2_CreateResTex,    (const void*)pw_ec2_FindResTex,    (const void*)pw_ec2_CreateVB,
    (const void*)pw_ec2_FindVB,          (const void*)pw_ec2_CreateCC,      (const void*)pw_ec2_CreateCCFile,
    (const void*)pw_ec2_CreateCCWic,     (const void*)pw_ec2_CheckFeat,     (const void*)pw_ec2_IsBufPrec,
    (const void*)pw_ec2_CreateLUT3D,     (const void*)pw_ec2_CreateCCDxgi,  (const void*)pw_ec2_CreateCCSimple
};

typedef HRESULT(WINAPI* PFN_D2DEffCtx_QI)(void*, const void*, void**);
static PFN_D2DEffCtx_QI g_orig_D2DEffCtx_QI = NULL;

static HRESULT WINAPI hook_D2DEffCtx_QI(void* self, const void* riid, void** out) {
    HRESULT hr = g_orig_D2DEffCtx_QI ? g_orig_D2DEffCtx_QI(self, riid, out) : E_NOINTERFACE;
    if (SUCCEEDED(hr)) return hr;
    if (!(g_subsys_mask & PW_SUBSYS_GDI) || !riid || !out) return hr;
    if (!pw_guid_eq(riid, &kPW_IID_ID2D1EffectContext2) &&
        !pw_guid_eq(riid, &kPW_IID_ID2D1EffectContext1))
        return hr;
    void* inner = NULL;
    if (!g_orig_D2DEffCtx_QI || FAILED(g_orig_D2DEffCtx_QI(self, &kPW_IID_ID2D1EffectContext, &inner)) || !inner) {
        ((PW_ComUnk*)self)->lpVtbl->AddRef(self);
        inner = self;
    }
    PW_D2DEffectCtx2* w = (PW_D2DEffectCtx2*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*w));
    if (!w) { ((PW_ComUnk*)inner)->lpVtbl->Release(inner); return E_OUTOFMEMORY; }
    w->lpVtbl = g_pw_ec2_vtbl;
    w->ref = 1;
    w->inner = inner;
    *out = w;
    record_hit(3);
    return S_OK;
}

/* --- ID2D1TransformGraph & ID2D1DrawInfo Fallback Translator ---
 * Wine 11.x ID2D1TransformGraph methods (SetSingleTransformNode, AddNode, SetOutputNode,
 * ConnectNode, ConnectToEffectInput, SetPassthroughGraph) return E_NOTIMPL for custom
 * effects. Patch graph's vtable inside hook_D2DEffImpl_Init and supply a zero-dep
 * ID2D1DrawInfo so ID2D1DrawTransform::SetDrawInfo succeeds cleanly. */
static const PW_GUID kPW_IID_ID2D1RenderInfo = {
    0x519ae1bdu, 0xd19au, 0x420du, {0xb8, 0x49, 0x36, 0x4f, 0x59, 0x47, 0x76, 0xb7}};
static const PW_GUID kPW_IID_ID2D1DrawInfo = {
    0x693ce632u, 0x7f2fu, 0x45deu, {0x93, 0xfe, 0x18, 0xd8, 0x8b, 0x37, 0xaa, 0x21}};
static const PW_GUID kPW_IID_ID2D1DrawTransform = {
    0x36bfdcb6u, 0x9739u, 0x435du, {0xa3, 0x0d, 0xa6, 0x53, 0xbe, 0xff, 0x6a, 0x6f}};

typedef struct { UINT filter; UINT32 lod_count; } PW_InputDesc;
typedef struct PW_D2DDrawInfo {
    const void* const* lpVtbl;
    LONG ref;
} PW_D2DDrawInfo;

static HRESULT WINAPI pw_di_QI(PW_D2DDrawInfo* s, const void* riid, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1RenderInfo) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1DrawInfo)) {
        *out = s; InterlockedIncrement(&s->ref); return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI pw_di_AddRef(PW_D2DDrawInfo* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_di_Release(PW_D2DDrawInfo* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) HeapFree(GetProcessHeap(), 0, s);
    return r;
}
static HRESULT WINAPI pw_di_SetInputDesc(PW_D2DDrawInfo* s, UINT32 idx, PW_InputDesc d) {
    (void)s; (void)idx; (void)d; return S_OK;
}
static HRESULT WINAPI pw_di_SetOutBuf(PW_D2DDrawInfo* s, UINT p, UINT c) {
    (void)s; (void)p; (void)c; return S_OK;
}
static void WINAPI pw_di_SetCached(PW_D2DDrawInfo* s, BOOL b) { (void)s; (void)b; }
static void WINAPI pw_di_SetHint(PW_D2DDrawInfo* s, UINT32 n) { (void)s; (void)n; }
static HRESULT WINAPI pw_di_SetPSCB(PW_D2DDrawInfo* s, const BYTE* b, UINT32 sz) {
    (void)s; (void)b; (void)sz; return S_OK;
}
static HRESULT WINAPI pw_di_SetResTex(PW_D2DDrawInfo* s, UINT32 idx, void* tex) {
    (void)s; (void)idx; (void)tex; return S_OK;
}
static HRESULT WINAPI pw_di_SetVSCB(PW_D2DDrawInfo* s, const BYTE* b, UINT32 sz) {
    (void)s; (void)b; (void)sz; return S_OK;
}
static HRESULT WINAPI pw_di_SetPS(PW_D2DDrawInfo* s, const void* id, UINT opts) {
    (void)s; (void)id; (void)opts; return S_OK;
}
static HRESULT WINAPI pw_di_SetVP(PW_D2DDrawInfo* s, void* vb, UINT opts,
                                  const void* bl, const void* vr, const void* vs) {
    (void)s; (void)vb; (void)opts; (void)bl; (void)vr; (void)vs; return S_OK;
}
static const void* const g_pw_di_vtbl[12] = {
    (const void*)pw_di_QI,           (const void*)pw_di_AddRef,     (const void*)pw_di_Release,
    (const void*)pw_di_SetInputDesc, (const void*)pw_di_SetOutBuf,  (const void*)pw_di_SetCached,
    (const void*)pw_di_SetHint,      (const void*)pw_di_SetPSCB,    (const void*)pw_di_SetResTex,
    (const void*)pw_di_SetVSCB,      (const void*)pw_di_SetPS,      (const void*)pw_di_SetVP
};

typedef HRESULT(WINAPI* PFN_DI_SetInDesc)(void*, UINT32, PW_InputDesc);
typedef HRESULT(WINAPI* PFN_DI_SetOutBuf)(void*, UINT, UINT);
typedef HRESULT(WINAPI* PFN_DI_SetCB)(void*, const BYTE*, UINT32);
typedef HRESULT(WINAPI* PFN_DI_SetTex)(void*, UINT32, void*);
typedef HRESULT(WINAPI* PFN_DI_SetPS)(void*, const void*, UINT);
typedef HRESULT(WINAPI* PFN_DI_SetVP)(void*, void*, UINT, const void*, const void*, const void*);

static PFN_DI_SetInDesc g_orig_DI_SetInDesc = NULL;
static PFN_DI_SetOutBuf g_orig_DI_SetOutBuf = NULL;
static PFN_DI_SetCB     g_orig_DI_SetPSCB = NULL;
static PFN_DI_SetTex    g_orig_DI_SetTex = NULL;
static PFN_DI_SetCB     g_orig_DI_SetVSCB = NULL;
static PFN_DI_SetPS     g_orig_DI_SetPS = NULL;
static PFN_DI_SetVP     g_orig_DI_SetVP = NULL;

static HRESULT WINAPI hook_DI_SetInDesc(void* s, UINT32 idx, PW_InputDesc d) {
    HRESULT hr = g_orig_DI_SetInDesc ? g_orig_DI_SetInDesc(s, idx, d) : E_NOTIMPL;
    if (FAILED(hr) && (g_subsys_mask & PW_SUBSYS_GDI)) { record_hit(3); return S_OK; }
    return hr;
}
static HRESULT WINAPI hook_DI_SetOutBuf(void* s, UINT p, UINT c) {
    HRESULT hr = g_orig_DI_SetOutBuf ? g_orig_DI_SetOutBuf(s, p, c) : E_NOTIMPL;
    if (FAILED(hr) && (g_subsys_mask & PW_SUBSYS_GDI)) { record_hit(3); return S_OK; }
    return hr;
}
static HRESULT WINAPI hook_DI_SetPSCB(void* s, const BYTE* b, UINT32 sz) {
    HRESULT hr = g_orig_DI_SetPSCB ? g_orig_DI_SetPSCB(s, b, sz) : E_NOTIMPL;
    if (FAILED(hr) && (g_subsys_mask & PW_SUBSYS_GDI)) { record_hit(3); return S_OK; }
    return hr;
}
static HRESULT WINAPI hook_DI_SetTex(void* s, UINT32 idx, void* t) {
    HRESULT hr = g_orig_DI_SetTex ? g_orig_DI_SetTex(s, idx, t) : E_NOTIMPL;
    if (FAILED(hr) && (g_subsys_mask & PW_SUBSYS_GDI)) { record_hit(3); return S_OK; }
    return hr;
}
static HRESULT WINAPI hook_DI_SetVSCB(void* s, const BYTE* b, UINT32 sz) {
    HRESULT hr = g_orig_DI_SetVSCB ? g_orig_DI_SetVSCB(s, b, sz) : E_NOTIMPL;
    if (FAILED(hr) && (g_subsys_mask & PW_SUBSYS_GDI)) { record_hit(3); return S_OK; }
    return hr;
}
static HRESULT WINAPI hook_DI_SetPS(void* s, const void* id, UINT opts) {
    HRESULT hr = g_orig_DI_SetPS ? g_orig_DI_SetPS(s, id, opts) : E_NOTIMPL;
    if (FAILED(hr) && (g_subsys_mask & PW_SUBSYS_GDI)) { record_hit(3); return S_OK; }
    return hr;
}
static HRESULT WINAPI hook_DI_SetVP(void* s, void* vb, UINT opts,
                                    const void* bl, const void* vr, const void* vs) {
    HRESULT hr = g_orig_DI_SetVP ? g_orig_DI_SetVP(s, vb, opts, bl, vr, vs) : E_NOTIMPL;
    if (FAILED(hr) && (g_subsys_mask & PW_SUBSYS_GDI)) { record_hit(3); return S_OK; }
    return hr;
}

static void pw_patch_draw_info(void* di) {
    if (!di || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    if (*(const void* const**)di == g_pw_di_vtbl) return;
    pw_patch_vtable_slot(di, 3, (void*)hook_DI_SetInDesc, (void**)&g_orig_DI_SetInDesc);
    pw_patch_vtable_slot(di, 4, (void*)hook_DI_SetOutBuf, (void**)&g_orig_DI_SetOutBuf);
    pw_patch_vtable_slot(di, 7, (void*)hook_DI_SetPSCB,   (void**)&g_orig_DI_SetPSCB);
    pw_patch_vtable_slot(di, 8, (void*)hook_DI_SetTex,    (void**)&g_orig_DI_SetTex);
    pw_patch_vtable_slot(di, 9, (void*)hook_DI_SetVSCB,   (void**)&g_orig_DI_SetVSCB);
    pw_patch_vtable_slot(di, 10,(void*)hook_DI_SetPS,     (void**)&g_orig_DI_SetPS);
    pw_patch_vtable_slot(di, 11,(void*)hook_DI_SetVP,     (void**)&g_orig_DI_SetVP);
}

typedef HRESULT(WINAPI* PFN_DT_SetDrawInfo)(void*, void*);
#define PW_DT_MAP_MAX 16
static struct { void** vtbl; PFN_DT_SetDrawInfo orig; } g_pw_dt_map[PW_DT_MAP_MAX] = {{0}};

static HRESULT WINAPI hook_DT_SetDrawInfo(void* self, void* di) {
    if (di) pw_patch_draw_info(di);
    PFN_DT_SetDrawInfo orig = NULL;
    void** vtbl = self ? *(void***)self : NULL;
    EnterCriticalSection(&g_subsys_lock);
    for (int i = 0; i < PW_DT_MAP_MAX; ++i) {
        if (g_pw_dt_map[i].vtbl == vtbl) { orig = g_pw_dt_map[i].orig; break; }
    }
    LeaveCriticalSection(&g_subsys_lock);
    return orig ? orig(self, di) : S_OK;
}

static void pw_tg_patch_draw_transform(void* node) {
    if (!node || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    void* dt = NULL;
    if (SUCCEEDED(((PW_ComUnk*)node)->lpVtbl->QueryInterface(node, &kPW_IID_ID2D1DrawTransform, &dt)) && dt) {
        void** vtbl = *(void***)dt;
        if (vtbl && vtbl[7] != (void*)hook_DT_SetDrawInfo) {
            PFN_DT_SetDrawInfo orig = NULL;
            pw_patch_vtable_slot(dt, 7, (void*)hook_DT_SetDrawInfo, (void**)&orig);
            if (orig && orig != hook_DT_SetDrawInfo) {
                EnterCriticalSection(&g_subsys_lock);
                for (int i = 0; i < PW_DT_MAP_MAX; ++i) {
                    if (g_pw_dt_map[i].vtbl == vtbl) break;
                    if (!g_pw_dt_map[i].vtbl) {
                        g_pw_dt_map[i].vtbl = vtbl;
                        g_pw_dt_map[i].orig = orig;
                        break;
                    }
                }
                LeaveCriticalSection(&g_subsys_lock);
            }
        }
        ((PW_ComUnk*)dt)->lpVtbl->Release(dt);
    }
}

static void pw_tg_maybe_set_draw_info(void* node) {
    if (!node) return;
    void* dt = NULL;
    if (SUCCEEDED(((PW_ComUnk*)node)->lpVtbl->QueryInterface(node, &kPW_IID_ID2D1DrawTransform, &dt)) && dt) {
        PW_D2DDrawInfo* di = (PW_D2DDrawInfo*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*di));
        if (di) {
            di->lpVtbl = g_pw_di_vtbl;
            di->ref = 1;
            typedef HRESULT(WINAPI* PFN_SetDrawInfo)(void*, void*);
            void** v = *(void***)dt;
            if (v && v[7]) ((PFN_SetDrawInfo)v[7])(dt, di);
            pw_di_Release(di);
        }
        ((PW_ComUnk*)dt)->lpVtbl->Release(dt);
    }
}

typedef HRESULT(WINAPI* PFN_TG_Node1)(void*, void*);
typedef HRESULT(WINAPI* PFN_TG_Connect)(void*, void*, void*, UINT32);
typedef HRESULT(WINAPI* PFN_TG_ConnIn)(void*, UINT32, void*, UINT32);
typedef HRESULT(WINAPI* PFN_TG_Pass)(void*, UINT32);

static PFN_TG_Node1   g_orig_TG_SetSingle = NULL;
static PFN_TG_Node1   g_orig_TG_AddNode = NULL;
static PFN_TG_Node1   g_orig_TG_RemoveNode = NULL;
static PFN_TG_Node1   g_orig_TG_SetOutput = NULL;
static PFN_TG_Connect g_orig_TG_Connect = NULL;
static PFN_TG_ConnIn  g_orig_TG_ConnIn = NULL;
static PFN_TG_Pass    g_orig_TG_Pass = NULL;

static HRESULT WINAPI hook_TG_SetSingle(void* self, void* node) {
    pw_tg_patch_draw_transform(node);
    HRESULT hr = g_orig_TG_SetSingle ? g_orig_TG_SetSingle(self, node) : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    pw_tg_maybe_set_draw_info(node);
    record_hit(3);
    return S_OK;
}
static HRESULT WINAPI hook_TG_AddNode(void* self, void* node) {
    pw_tg_patch_draw_transform(node);
    HRESULT hr = g_orig_TG_AddNode ? g_orig_TG_AddNode(self, node) : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    pw_tg_maybe_set_draw_info(node);
    record_hit(3);
    return S_OK;
}
static HRESULT WINAPI hook_TG_RemoveNode(void* self, void* node) {
    HRESULT hr = g_orig_TG_RemoveNode ? g_orig_TG_RemoveNode(self, node) : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    return S_OK;
}
static HRESULT WINAPI hook_TG_SetOutput(void* self, void* node) {
    HRESULT hr = g_orig_TG_SetOutput ? g_orig_TG_SetOutput(self, node) : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    return S_OK;
}
static HRESULT WINAPI hook_TG_Connect(void* self, void* from, void* to, UINT32 idx) {
    HRESULT hr = g_orig_TG_Connect ? g_orig_TG_Connect(self, from, to, idx) : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    return S_OK;
}
static HRESULT WINAPI hook_TG_ConnIn(void* self, UINT32 effIdx, void* node, UINT32 nodeIdx) {
    HRESULT hr = g_orig_TG_ConnIn ? g_orig_TG_ConnIn(self, effIdx, node, nodeIdx) : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    return S_OK;
}
static HRESULT WINAPI hook_TG_Pass(void* self, UINT32 effIdx) {
    HRESULT hr = g_orig_TG_Pass ? g_orig_TG_Pass(self, effIdx) : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    return S_OK;
}

static void pw_patch_transform_graph(void* graph) {
    if (!graph || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    pw_patch_vtable_slot(graph, 4, (void*)hook_TG_SetSingle, (void**)&g_orig_TG_SetSingle);
    pw_patch_vtable_slot(graph, 5, (void*)hook_TG_AddNode, (void**)&g_orig_TG_AddNode);
    pw_patch_vtable_slot(graph, 6, (void*)hook_TG_RemoveNode, (void**)&g_orig_TG_RemoveNode);
    pw_patch_vtable_slot(graph, 7, (void*)hook_TG_SetOutput, (void**)&g_orig_TG_SetOutput);
    pw_patch_vtable_slot(graph, 8, (void*)hook_TG_Connect, (void**)&g_orig_TG_Connect);
    pw_patch_vtable_slot(graph, 9, (void*)hook_TG_ConnIn, (void**)&g_orig_TG_ConnIn);
    pw_patch_vtable_slot(graph, 11, (void*)hook_TG_Pass, (void**)&g_orig_TG_Pass);
}

typedef HRESULT(WINAPI* PFN_D2DEffImpl_Init)(void*, void*, void*);
#define PW_EFF_INIT_MAP_MAX 16
static struct { void** vtbl; PFN_D2DEffImpl_Init orig; } g_eff_init_map[PW_EFF_INIT_MAP_MAX] = {{0}};

static HRESULT WINAPI hook_D2DEffImpl_Init(void* self, void* eff_ctx, void* graph) {
    if (eff_ctx && (g_subsys_mask & PW_SUBSYS_GDI)) {
        pw_patch_vtable_slot(eff_ctx, 0, (void*)hook_D2DEffCtx_QI, (void**)&g_orig_D2DEffCtx_QI);
    }
    if (graph && (g_subsys_mask & PW_SUBSYS_GDI)) {
        pw_patch_transform_graph(graph);
    }
    PFN_D2DEffImpl_Init orig = NULL;
    void** vtbl = self ? *(void***)self : NULL;
    EnterCriticalSection(&g_subsys_lock);
    for (int i = 0; i < PW_EFF_INIT_MAP_MAX; ++i) {
        if (g_eff_init_map[i].vtbl == vtbl) { orig = g_eff_init_map[i].orig; break; }
    }
    LeaveCriticalSection(&g_subsys_lock);
    return orig ? orig(self, eff_ctx, graph) : E_FAIL;
}

static void pw_patch_eff_impl_init(void* impl) {
    if (!impl || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    void** vtbl = *(void***)impl;
    if (!vtbl || vtbl[3] == (void*)hook_D2DEffImpl_Init) return;
    PFN_D2DEffImpl_Init orig = NULL;
    pw_patch_vtable_slot(impl, 3, (void*)hook_D2DEffImpl_Init, (void**)&orig);
    if (orig && orig != hook_D2DEffImpl_Init) {
        EnterCriticalSection(&g_subsys_lock);
        for (int i = 0; i < PW_EFF_INIT_MAP_MAX; ++i) {
            if (g_eff_init_map[i].vtbl == vtbl) break;
            if (!g_eff_init_map[i].vtbl) {
                g_eff_init_map[i].vtbl = vtbl;
                g_eff_init_map[i].orig = orig;
                break;
            }
        }
        LeaveCriticalSection(&g_subsys_lock);
    }
}

/* Fix upstream Wine 11.x d2d_effect_create bug: Wine calls effect_factory(&unk)
 * and invokes vtbl[3] (Initialize) directly on the raw IUnknown* without calling
 * QueryInterface(IID_ID2D1EffectImpl), breaking .NET/COM CCWs where IUnknown* and
 * ID2D1EffectImpl* have distinct vtables (e.g. Paint.NET 5 custom effects). */
#define PW_EFF_FAC_POOL 64
static PFN_D2D1EffectFactory g_eff_fac_real[PW_EFF_FAC_POOL] = {0};

static HRESULT pw_run_eff_fac_slot(int slot, void** out_impl) {
    if (!out_impl) return E_POINTER;
    *out_impl = NULL;
    PFN_D2D1EffectFactory fn = (slot >= 0 && slot < PW_EFF_FAC_POOL) ? g_eff_fac_real[slot] : NULL;
    if (!fn) return E_FAIL;
    void* unk = NULL;
    HRESULT hr = fn(&unk);
    if (FAILED(hr) || !unk) return hr;
    void* impl = NULL;
    HRESULT qhr = ((PW_ComUnk*)unk)->lpVtbl->QueryInterface(unk, &kPW_IID_ID2D1EffectImpl, &impl);
    if (SUCCEEDED(qhr) && impl) {
        if (impl != unk) record_hit(3);
        ((PW_ComUnk*)unk)->lpVtbl->Release(unk);
        pw_patch_eff_impl_init(impl);
        *out_impl = impl;
        return S_OK;
    }
    pw_patch_eff_impl_init(unk);
    *out_impl = unk;
    return S_OK;
}

#define PW_EF_THUNK(N) \
    static HRESULT CALLBACK pw_eff_fac_thunk_##N(void** out) { return pw_run_eff_fac_slot(N, out); }
#define PW_EF_THUNK8(B) \
    PW_EF_THUNK(B##0) PW_EF_THUNK(B##1) PW_EF_THUNK(B##2) PW_EF_THUNK(B##3) \
    PW_EF_THUNK(B##4) PW_EF_THUNK(B##5) PW_EF_THUNK(B##6) PW_EF_THUNK(B##7)
PW_EF_THUNK(0) PW_EF_THUNK(1) PW_EF_THUNK(2) PW_EF_THUNK(3)
PW_EF_THUNK(4) PW_EF_THUNK(5) PW_EF_THUNK(6) PW_EF_THUNK(7)
PW_EF_THUNK(8) PW_EF_THUNK(9)
PW_EF_THUNK8(1) PW_EF_THUNK(18) PW_EF_THUNK(19)
PW_EF_THUNK8(2) PW_EF_THUNK(28) PW_EF_THUNK(29)
PW_EF_THUNK8(3) PW_EF_THUNK(38) PW_EF_THUNK(39)
PW_EF_THUNK8(4) PW_EF_THUNK(48) PW_EF_THUNK(49)
PW_EF_THUNK8(5) PW_EF_THUNK(58) PW_EF_THUNK(59)
PW_EF_THUNK(60) PW_EF_THUNK(61) PW_EF_THUNK(62) PW_EF_THUNK(63)

static const PFN_D2D1EffectFactory kPW_EffFacThunks[PW_EFF_FAC_POOL] = {
    pw_eff_fac_thunk_0,  pw_eff_fac_thunk_1,  pw_eff_fac_thunk_2,  pw_eff_fac_thunk_3,
    pw_eff_fac_thunk_4,  pw_eff_fac_thunk_5,  pw_eff_fac_thunk_6,  pw_eff_fac_thunk_7,
    pw_eff_fac_thunk_8,  pw_eff_fac_thunk_9,  pw_eff_fac_thunk_10, pw_eff_fac_thunk_11,
    pw_eff_fac_thunk_12, pw_eff_fac_thunk_13, pw_eff_fac_thunk_14, pw_eff_fac_thunk_15,
    pw_eff_fac_thunk_16, pw_eff_fac_thunk_17, pw_eff_fac_thunk_18, pw_eff_fac_thunk_19,
    pw_eff_fac_thunk_20, pw_eff_fac_thunk_21, pw_eff_fac_thunk_22, pw_eff_fac_thunk_23,
    pw_eff_fac_thunk_24, pw_eff_fac_thunk_25, pw_eff_fac_thunk_26, pw_eff_fac_thunk_27,
    pw_eff_fac_thunk_28, pw_eff_fac_thunk_29, pw_eff_fac_thunk_30, pw_eff_fac_thunk_31,
    pw_eff_fac_thunk_32, pw_eff_fac_thunk_33, pw_eff_fac_thunk_34, pw_eff_fac_thunk_35,
    pw_eff_fac_thunk_36, pw_eff_fac_thunk_37, pw_eff_fac_thunk_38, pw_eff_fac_thunk_39,
    pw_eff_fac_thunk_40, pw_eff_fac_thunk_41, pw_eff_fac_thunk_42, pw_eff_fac_thunk_43,
    pw_eff_fac_thunk_44, pw_eff_fac_thunk_45, pw_eff_fac_thunk_46, pw_eff_fac_thunk_47,
    pw_eff_fac_thunk_48, pw_eff_fac_thunk_49, pw_eff_fac_thunk_50, pw_eff_fac_thunk_51,
    pw_eff_fac_thunk_52, pw_eff_fac_thunk_53, pw_eff_fac_thunk_54, pw_eff_fac_thunk_55,
    pw_eff_fac_thunk_56, pw_eff_fac_thunk_57, pw_eff_fac_thunk_58, pw_eff_fac_thunk_59,
    pw_eff_fac_thunk_60, pw_eff_fac_thunk_61, pw_eff_fac_thunk_62, pw_eff_fac_thunk_63,
};

static PFN_D2D1EffectFactory pw_wrap_effect_factory(PFN_D2D1EffectFactory app_fn) {
    if (!app_fn || !(g_subsys_mask & PW_SUBSYS_GDI)) return app_fn;
    PFN_D2D1EffectFactory wrapped = app_fn;
    EnterCriticalSection(&g_subsys_lock);
    for (int i = 0; i < PW_EFF_FAC_POOL; ++i) {
        if (g_eff_fac_real[i] == app_fn) { wrapped = kPW_EffFacThunks[i]; break; }
        if (!g_eff_fac_real[i]) {
            g_eff_fac_real[i] = app_fn;
            wrapped = kPW_EffFacThunks[i];
            break;
        }
    }
    LeaveCriticalSection(&g_subsys_lock);
    return wrapped;
}

static HRESULT WINAPI hook_D2D1Fac_RegEffStream(void* self, const void* effectId, void* stream,
                                                const void* bindings, UINT32 count,
                                                PFN_D2D1EffectFactory factory) {
    PFN_D2D1EffectFactory w = pw_wrap_effect_factory(factory);
    return g_orig_D2D1Fac_RegEffStream
               ? g_orig_D2D1Fac_RegEffStream(self, effectId, stream, bindings, count, w)
               : E_NOTIMPL;
}

static HRESULT WINAPI hook_D2D1Fac_RegEffString(void* self, const void* effectId, LPCWSTR xml,
                                                const void* bindings, UINT32 count,
                                                PFN_D2D1EffectFactory factory) {
    PFN_D2D1EffectFactory w = pw_wrap_effect_factory(factory);
    return g_orig_D2D1Fac_RegEffString
               ? g_orig_D2D1Fac_RegEffString(self, effectId, xml, bindings, count, w)
               : E_NOTIMPL;
}

/* Built-in Windows Direct2D effect metadata fallback for ID2D1Factory1::GetEffectProperties.
 * Wine 11.x only registers a handful of built-in D2D1 effects; Paint.NET 5 queries
 * GetEffectProperties for standard built-in CLSIDs (e.g. CLSID_D2D1Histogram) to read
 * D2D1_PROPERTY_CATEGORY / DISPLAYNAME. Unregistered custom effects still return
 * ERROR_NOT_FOUND so RegisterEffectFromString runs normally. */
static const PW_GUID kPW_IID_ID2D1Properties = {
    0x483473d7u, 0xcd46u, 0x4f9du, {0x9d, 0x3a, 0x31, 0x12, 0xaa, 0x80, 0x15, 0x9d}};

typedef struct {
    PW_GUID clsid;
    const WCHAR* name;
    const WCHAR* category;
} PW_BuiltinD2DEffect;

static const PW_BuiltinD2DEffect kPW_BuiltinD2DEffects[] = {
    {{0x6aa97485u,0x6354u,0x4cfcu,{0x90,0x8c,0xe4,0xa7,0x4f,0x62,0xc9,0x6c}}, L"2D Affine Transform", L"Transform"},
    {{0xc2844d0bu,0x3d86u,0x46e7u,{0x85,0xba,0x52,0x6c,0x92,0x40,0xf3,0xfb}}, L"3D Perspective Transform", L"Transform"},
    {{0xe8467b04u,0xec61u,0x4b8au,{0xb5,0xde,0xd4,0xd7,0x3d,0xeb,0xea,0x5a}}, L"3D Transform", L"Transform"},
    {{0xfc151437u,0x049au,0x4784u,{0xa2,0x4a,0xf1,0xc4,0xda,0xf2,0x09,0x87}}, L"Arithmetic Composite", L"Composite"},
    {{0x913e2be4u,0xfdcfu,0x4fe2u,{0xa5,0xf0,0x24,0x54,0xf1,0x4f,0xf4,0x08}}, L"Atlas", L"Source"},
    {{0x5fb6c24du,0xc6ddu,0x4231u,{0x94,0x04,0x50,0xf4,0xd5,0xc3,0x25,0x2d}}, L"Bitmap Source", L"Source"},
    {{0x81c5b77bu,0x13f8u,0x4cddu,{0xad,0x20,0xc8,0x90,0x54,0x7a,0xc6,0x5d}}, L"Blend", L"Blend"},
    {{0x2a2d49c0u,0x4acfu,0x43c7u,{0x8c,0x6a,0x7c,0x4a,0x27,0x87,0x4d,0x27}}, L"Border", L"Transform"},
    {{0x8cea8d1eu,0x77b0u,0x4986u,{0xb3,0xb9,0x2f,0x0c,0x0e,0xae,0x78,0x87}}, L"Brightness", L"Color"},
    {{0x1a28524cu,0xfdd6u,0x4aa4u,{0xae,0x8f,0x83,0x7e,0xb8,0x26,0x7b,0x37}}, L"Color Management", L"Color"},
    {{0x921f03d6u,0x641cu,0x47dfu,{0x85,0x2d,0xb4,0xbb,0x61,0x53,0xae,0x11}}, L"Color Matrix", L"Color"},
    {{0x48fc9f51u,0xf6acu,0x48f1u,{0x8b,0x58,0x3b,0x28,0xac,0x46,0xf7,0x6d}}, L"Composite", L"Composite"},
    {{0x407f8c08u,0x5533u,0x4331u,{0xa3,0x41,0x23,0xcc,0x38,0x77,0x84,0x3e}}, L"Convolve Matrix", L"Filter"},
    {{0xe23f7110u,0x0e9au,0x4324u,{0xaf,0x47,0x6a,0x2c,0x0c,0x46,0xf3,0x5b}}, L"Crop", L"Transform"},
    {{0x174319a6u,0x58e9u,0x49b2u,{0xbb,0x63,0xca,0xf2,0xc8,0x11,0xa3,0xdb}}, L"Directional Blur", L"Filter"},
    {{0x90866fcdu,0x488eu,0x454bu,{0xaf,0x06,0xe5,0x04,0x1b,0x66,0xc3,0x6c}}, L"Discrete Transfer", L"Color"},
    {{0xedc48364u,0x0417u,0x4111u,{0x94,0x50,0x43,0x84,0x5f,0xa9,0xf8,0x90}}, L"Displacement Map", L"Stylize"},
    {{0x3e7efd62u,0xa32du,0x46d4u,{0xa8,0x3c,0x52,0x78,0x88,0x9a,0xc9,0x54}}, L"Distant-Diffuse Lighting", L"Lighting"},
    {{0x428c1ee5u,0x77b8u,0x4450u,{0x8a,0xb5,0x72,0x21,0x9c,0x21,0xab,0xda}}, L"Distant-Specular Lighting", L"Lighting"},
    {{0x6c26c5c7u,0x34e0u,0x46fcu,{0x9c,0xfd,0xe5,0x82,0x37,0x06,0xe2,0x28}}, L"DPI Compensation", L"Transform"},
    {{0x61c23c20u,0xae69u,0x4d8eu,{0x94,0xcf,0x50,0x07,0x8d,0xf6,0x38,0xf2}}, L"Flood", L"Source"},
    {{0x409444c4u,0xc419u,0x41a0u,{0xb0,0xc1,0x8c,0xd0,0xc0,0xa1,0x8e,0x42}}, L"Gamma Transfer", L"Color"},
    {{0x1feb6d69u,0x2fe6u,0x4ac9u,{0x8c,0x58,0x1d,0x7f,0x93,0xe7,0xa6,0xa5}}, L"Gaussian Blur", L"Filter"},
    {{0x9daf9369u,0x3846u,0x4d0eu,{0xa4,0x4e,0x0c,0x60,0x79,0x34,0xa5,0xd7}}, L"Scale", L"Transform"},
    {{0x881db7d0u,0xf7eeu,0x4d4du,{0xa6,0xd2,0x46,0x97,0xac,0xc6,0x6e,0xe8}}, L"Histogram", L"Analysis"},
    {{0x0f4458ecu,0x4b32u,0x491bu,{0x9e,0x85,0xbd,0x73,0xf4,0x4d,0x3e,0xb6}}, L"Hue Rotation", L"Color"},
    {{0xad47c8fdu,0x63efu,0x4accu,{0x9b,0x51,0x67,0x97,0x9c,0x03,0x6c,0x06}}, L"Linear Transfer", L"Color"},
    {{0x41251ab7u,0x0bebu,0x46f8u,{0x9d,0xa7,0x59,0xe9,0x3f,0xcc,0xe5,0xde}}, L"Luminance to Alpha", L"Color"},
    {{0xeae6c40du,0x626au,0x4c2du,{0xbf,0xcb,0x39,0x10,0x01,0xab,0xe2,0x02}}, L"Morphology", L"Filter"},
    {{0x6c53006au,0x4450u,0x4199u,{0xaa,0x5b,0xad,0x16,0x56,0xfe,0xce,0x5e}}, L"Opacity Metadata", L"Transparency"},
    {{0xb9e303c3u,0xc08cu,0x4f91u,{0x8b,0x7b,0x38,0x65,0x6b,0xc4,0x8c,0x20}}, L"Point-Diffuse Lighting", L"Lighting"},
    {{0x09c3ca26u,0x3ae2u,0x4f09u,{0x9e,0xbc,0xed,0x38,0x65,0xd5,0x3f,0x22}}, L"Point-Specular Lighting", L"Lighting"},
    {{0x06eab419u,0xdeedu,0x4018u,{0x80,0xd2,0x3e,0x1d,0x47,0x1a,0xde,0xb2}}, L"Premultiply", L"Color"},
    {{0x5cb2d9cfu,0x327du,0x459fu,{0xa0,0xce,0x40,0xc0,0xb2,0x08,0x6b,0xf7}}, L"Saturation", L"Color"},
    {{0xc67ea361u,0x1863u,0x4e69u,{0x89,0xdb,0x69,0x5d,0x3e,0x9a,0x5b,0x6b}}, L"Shadow", L"Stylize"},
    {{0x818a1105u,0x7932u,0x44f4u,{0xaa,0x86,0x08,0xae,0x7b,0x2f,0x2c,0x93}}, L"Spot-Diffuse Lighting", L"Lighting"},
    {{0xedae421eu,0x7654u,0x4a37u,{0x9d,0xb8,0x71,0xac,0xc1,0xbe,0xb3,0xc1}}, L"Spot-Specular Lighting", L"Lighting"},
    {{0x5bf818c3u,0x5e43u,0x48cbu,{0xb6,0x31,0x86,0x83,0x96,0xd6,0xa1,0xd4}}, L"Table Transfer", L"Color"},
    {{0xb0784138u,0x3b76u,0x4bc5u,{0xb1,0x3b,0x0f,0xa2,0xad,0x02,0x65,0x9f}}, L"Tile", L"Transform"},
    {{0xcf2bb6aeu,0x889au,0x4ad7u,{0xba,0x29,0xa2,0xfd,0x73,0x2c,0x9f,0xc9}}, L"Turbulence", L"Source"},
    {{0xfb9ac489u,0xad8du,0x41edu,{0x99,0x99,0xbb,0x63,0x47,0xd1,0x10,0xf7}}, L"UnPremultiply", L"Color"},
    {{0x36dde0ebu,0x3725u,0x42e0u,{0x83,0x6d,0x52,0xfb,0x20,0xae,0xe6,0x44}}, L"Grayscale", L"Color"},
    {{0xcadc8384u,0x323fu,0x4c7eu,{0xa3,0x61,0x2e,0x2b,0x24,0xdf,0x6e,0xe4}}, L"Highlights and Shadows", L"Photo"},
    {{0xb648a78au,0x0ed5u,0x4f80u,{0xa9,0x4a,0x8e,0x82,0x5a,0xca,0x6b,0x77}}, L"Contrast", L"Photo"},
    {{0xb56c8cfau,0xf634u,0x41eeu,{0xbe,0xe0,0xff,0xa6,0x17,0x10,0x60,0x04}}, L"Exposure", L"Photo"},
    {{0x811d79a4u,0xde28u,0x4454u,{0x80,0x94,0xc6,0x46,0x85,0xf8,0xbd,0x4c}}, L"Opacity", L"Transparency"},
    {{0xe0c3784du,0xcb39u,0x4e84u,{0xb6,0xfd,0x6b,0x72,0xf0,0x81,0x02,0x63}}, L"Invert", L"Color"},
    {{0x36312b17u,0xf7ddu,0x4014u,{0x91,0x5d,0xff,0xca,0x76,0x8c,0xf2,0x11}}, L"Tint", L"Color"},
    {{0x12f575e8u,0x4db1u,0x485fu,{0x9a,0x84,0x03,0xa0,0x7d,0xd3,0x82,0x9f}}, L"Cross Fade", L"Blend"},
    {{0xb1c5eb2bu,0x0348u,0x43f0u,{0x81,0x07,0x49,0x57,0xca,0xcb,0xa2,0xae}}, L"Emboss", L"Stylize"},
    {{0xc9b887cbu,0xc5ffu,0x4dc5u,{0x97,0x79,0x27,0x3d,0xcf,0x41,0x7c,0x7d}}, L"Sharpen", L"Photo"},
    {{0x2188945eu,0x33a3u,0x4366u,{0xb7,0xbc,0x08,0x6b,0xd0,0x2d,0x08,0x84}}, L"Posterize", L"Stylize"},
    {{0xeff583cau,0xcb07u,0x4aa9u,{0xac,0x5d,0x2c,0xc4,0x4c,0x76,0x46,0x0f}}, L"Edge Detection", L"Stylize"},
    {{0x4da47b12u,0x79a3u,0x4fb0u,{0x82,0x37,0xbb,0xc3,0xb2,0xa4,0xde,0x08}}, L"Straighten", L"Photo"},
    {{0x89176087u,0x8af9u,0x4a08u,{0xae,0xb1,0x89,0x5f,0x38,0xdb,0x17,0x66}}, L"Temperature and Tint", L"Photo"},
    {{0xc00c40beu,0x5e67u,0x4ca3u,{0x95,0xb4,0xf4,0xb0,0x2c,0x11,0x51,0x35}}, L"Vignette", L"Photo"},
    {{0x3a1af410u,0x5f1du,0x4dbeu,{0x84,0xdf,0x91,0x5d,0xa7,0x9b,0x71,0x53}}, L"Sepia", L"Photo"},
    {{0x23f3e5ecu,0x91e8u,0x4d3du,{0xad,0x0a,0xaf,0xad,0xc1,0x00,0x4a,0xa1}}, L"RGB to Hue", L"Color"},
    {{0x7b78a6bdu,0x0141u,0x4defu,{0x8a,0x52,0x63,0x56,0xee,0x0c,0xbd,0xd5}}, L"Hue to RGB", L"Color"},
    {{0xc80ecff0u,0x3fd5u,0x4f05u,{0x83,0x28,0xc5,0xd1,0x72,0x4b,0x4f,0x0a}}, L"Alpha Mask", L"Composite"},
    {{0x74c01f5bu,0x2a0du,0x408cu,{0x88,0xe2,0xc7,0xa3,0xc7,0x19,0x77,0x42}}, L"Chroma Key", L"Photo"},
    {{0x349e0edau,0x0088u,0x4a79u,{0x9c,0xa3,0xc7,0xe3,0x00,0x20,0x20,0x20}}, L"Lookup Table 3D", L"Color"},
    {{0x44a1cadbu,0x6cddu,0x4818u,{0x8f,0xf4,0x26,0xc1,0xcf,0xe9,0x5b,0xdb}}, L"White Level Adjustment", L"Color"},
    {{0x7b0b748du,0x4610u,0x4486u,{0xa9,0x0c,0x99,0x9d,0x9a,0x2e,0x2b,0x11}}, L"HDR Tone Map", L"Color"},
};

static int pw_is_builtin_d2d_effect(const void* clsid) {
    if (!clsid) return 0;
    size_t n = sizeof(kPW_BuiltinD2DEffects) / sizeof(kPW_BuiltinD2DEffects[0]);
    for (size_t i = 0; i < n; ++i) {
        if (pw_guid_eq(clsid, &kPW_BuiltinD2DEffects[i].clsid)) return 1;
    }
    return 0;
}

typedef struct PW_D2DProps PW_D2DProps;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_D2DProps*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_D2DProps*);
    ULONG(WINAPI* Release)(PW_D2DProps*);
    UINT32(WINAPI* GetPropertyCount)(PW_D2DProps*);
    HRESULT(WINAPI* GetPropertyName)(PW_D2DProps*, UINT32, WCHAR*, UINT32);
    UINT32(WINAPI* GetPropertyNameLength)(PW_D2DProps*, UINT32);
    int(WINAPI* GetType)(PW_D2DProps*, UINT32);
    UINT32(WINAPI* GetPropertyIndex)(PW_D2DProps*, LPCWSTR);
    HRESULT(WINAPI* SetValueByName)(PW_D2DProps*, LPCWSTR, int, const BYTE*, UINT32);
    HRESULT(WINAPI* SetValue)(PW_D2DProps*, UINT32, int, const BYTE*, UINT32);
    HRESULT(WINAPI* GetValueByName)(PW_D2DProps*, LPCWSTR, int, BYTE*, UINT32);
    HRESULT(WINAPI* GetValue)(PW_D2DProps*, UINT32, int, BYTE*, UINT32);
    UINT32(WINAPI* GetValueSize)(PW_D2DProps*, UINT32);
    HRESULT(WINAPI* GetSubProperties)(PW_D2DProps*, UINT32, void**);
} PW_D2DPropsVtbl;

struct PW_D2DProps {
    const PW_D2DPropsVtbl* lpVtbl;
    LONG ref;
    PW_GUID clsid;
    const WCHAR* name;
    const WCHAR* category;
};

static ULONG WINAPI pw_d2dp_AddRef(PW_D2DProps* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_d2dp_Release(PW_D2DProps* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) free(s);
    return r;
}
static HRESULT WINAPI pw_d2dp_QI(PW_D2DProps* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_ID2D1Properties)) {
        *ppv = s; pw_d2dp_AddRef(s); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static const WCHAR* pw_d2dp_str(PW_D2DProps* s, UINT32 idx) {
    switch (idx) {
        case 0x80000001u: return s->name ? s->name : L"Effect";
        case 0x80000002u: return L"Microsoft";
        case 0x80000003u: return s->category ? s->category : L"Filter";
        case 0x80000004u: return s->name ? s->name : L"Effect";
        default: return NULL;
    }
}
static UINT32 WINAPI pw_d2dp_GetCount(PW_D2DProps* s) { (void)s; return 0; }
static HRESULT WINAPI pw_d2dp_GetName(PW_D2DProps* s, UINT32 idx, WCHAR* buf, UINT32 cnt) {
    (void)s; (void)idx; (void)buf; (void)cnt; return (HRESULT)0x88990029L; /* D2DERR_INVALID_PROPERTY */
}
static UINT32 WINAPI pw_d2dp_GetNameLen(PW_D2DProps* s, UINT32 idx) { (void)s; (void)idx; return 0; }
static int WINAPI pw_d2dp_GetType(PW_D2DProps* s, UINT32 idx) {
    (void)s;
    switch (idx) {
        case 0x80000000u: return 13; /* CLSID */
        case 0x80000001u:
        case 0x80000002u:
        case 0x80000003u:
        case 0x80000004u: return 1;  /* STRING */
        case 0x80000006u:
        case 0x80000007u:
        case 0x80000009u: return 3;  /* UINT32 */
        case 0x80000008u: return 2;  /* BOOL */
        default: return 0;
    }
}
static UINT32 WINAPI pw_d2dp_GetIndex(PW_D2DProps* s, LPCWSTR name) {
    (void)s;
    if (!name) return 0xffffffffu;
    if (_wcsicmp(name, L"CLSID") == 0) return 0x80000000u;
    if (_wcsicmp(name, L"DisplayName") == 0) return 0x80000001u;
    if (_wcsicmp(name, L"Author") == 0) return 0x80000002u;
    if (_wcsicmp(name, L"Category") == 0) return 0x80000003u;
    if (_wcsicmp(name, L"Description") == 0) return 0x80000004u;
    return 0xffffffffu;
}
static HRESULT WINAPI pw_d2dp_SetValByName(PW_D2DProps* s, LPCWSTR n, int t, const BYTE* v, UINT32 sz) {
    (void)s; (void)n; (void)t; (void)v; (void)sz; return (HRESULT)0x88990029L;
}
static HRESULT WINAPI pw_d2dp_SetVal(PW_D2DProps* s, UINT32 idx, int t, const BYTE* v, UINT32 sz) {
    (void)s; (void)idx; (void)t; (void)v; (void)sz; return (HRESULT)0x88990029L;
}
static UINT32 WINAPI pw_d2dp_GetValSize(PW_D2DProps* s, UINT32 idx) {
    const WCHAR* ws = pw_d2dp_str(s, idx);
    if (ws) return (UINT32)((wcslen(ws) + 1) * sizeof(WCHAR));
    if (idx == 0x80000000u) return sizeof(PW_GUID);
    if (idx >= 0x80000006u && idx <= 0x80000009u) return sizeof(UINT32);
    return 0;
}
static HRESULT WINAPI pw_d2dp_GetVal(PW_D2DProps* s, UINT32 idx, int type, BYTE* buf, UINT32 sz) {
    (void)type;
    if (!buf) return E_POINTER;
    const WCHAR* ws = pw_d2dp_str(s, idx);
    if (ws) {
        UINT32 need = (UINT32)((wcslen(ws) + 1) * sizeof(WCHAR));
        if (sz < need) return (HRESULT)0x8007007AL; /* ERROR_INSUFFICIENT_BUFFER */
        memcpy(buf, ws, need);
        return S_OK;
    }
    if (idx == 0x80000000u) {
        if (sz < sizeof(PW_GUID)) return (HRESULT)0x8007007AL;
        memcpy(buf, &s->clsid, sizeof(PW_GUID));
        return S_OK;
    }
    if (idx >= 0x80000006u && idx <= 0x80000009u) {
        if (sz < sizeof(UINT32)) return (HRESULT)0x8007007AL;
        UINT32 val = (idx == 0x80000007u) ? 1u : 0u;
        memcpy(buf, &val, sizeof(UINT32));
        return S_OK;
    }
    return (HRESULT)0x88990029L;
}
static HRESULT WINAPI pw_d2dp_GetValByName(PW_D2DProps* s, LPCWSTR n, int t, BYTE* buf, UINT32 sz) {
    UINT32 idx = pw_d2dp_GetIndex(s, n);
    if (idx == 0xffffffffu) return (HRESULT)0x88990029L;
    return pw_d2dp_GetVal(s, idx, t, buf, sz);
}
static HRESULT WINAPI pw_d2dp_GetSubProps(PW_D2DProps* s, UINT32 idx, void** out) {
    (void)s; (void)idx; if (out) *out = NULL; return (HRESULT)0x88990029L;
}
static const PW_D2DPropsVtbl g_pw_d2dp_vtbl = {
    pw_d2dp_QI, pw_d2dp_AddRef, pw_d2dp_Release,
    pw_d2dp_GetCount, pw_d2dp_GetName, pw_d2dp_GetNameLen,
    pw_d2dp_GetType, pw_d2dp_GetIndex, pw_d2dp_SetValByName,
    pw_d2dp_SetVal, pw_d2dp_GetValByName, pw_d2dp_GetVal,
    pw_d2dp_GetValSize, pw_d2dp_GetSubProps
};

typedef HRESULT(WINAPI* PFN_D2D1Fac_GetEffectProps)(void*, const void*, void**);
static PFN_D2D1Fac_GetEffectProps g_orig_D2D1Fac_GetEffectProps = NULL;

static HRESULT WINAPI hook_D2D1Fac_GetEffectProps(void* self, const void* effectId, void** out_props) {
    if (!out_props) return E_POINTER;
    HRESULT hr = g_orig_D2D1Fac_GetEffectProps
                     ? g_orig_D2D1Fac_GetEffectProps(self, effectId, out_props)
                     : (HRESULT)0x80070490L;
    if (SUCCEEDED(hr) && *out_props) return hr;
    if (!effectId || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    size_t n = sizeof(kPW_BuiltinD2DEffects) / sizeof(kPW_BuiltinD2DEffects[0]);
    for (size_t i = 0; i < n; ++i) {
        if (pw_guid_eq(effectId, &kPW_BuiltinD2DEffects[i].clsid)) {
            record_hit(3);
            PW_D2DProps* p = (PW_D2DProps*)calloc(1, sizeof(PW_D2DProps));
            if (!p) return E_OUTOFMEMORY;
            p->lpVtbl = &g_pw_d2dp_vtbl;
            p->ref = 1;
            p->clsid = kPW_BuiltinD2DEffects[i].clsid;
            p->name = kPW_BuiltinD2DEffects[i].name;
            p->category = kPW_BuiltinD2DEffects[i].category;
            *out_props = p;
            return S_OK;
        }
    }
    return hr;
}

static BOOL WINAPI hook_D2D1DC_IsSupported(void* self, const void* desc) {
    if (g_orig_D2D1DC_IsSupported && g_orig_D2D1DC_IsSupported(self, desc)) return TRUE;
    if (!desc || !(g_subsys_mask & PW_SUBSYS_GDI)) return FALSE;
    /* D2D1_RENDER_TARGET_PROPERTIES: [0]=type, [1]=pixelFormat.format, [2]=pixelFormat.alphaMode */
    const UINT32* f = (const UINT32*)desc;
    UINT32 dxgi_fmt = f[1];
    if (dxgi_fmt == 0u || dxgi_fmt == 2u || dxgi_fmt == 10u || dxgi_fmt == 28u ||
        dxgi_fmt == 29u || dxgi_fmt == 65u || dxgi_fmt == 87u || dxgi_fmt == 88u ||
        dxgi_fmt == 91u) {
        record_hit(3);
        return TRUE;
    }
    return FALSE;
}

static HRESULT WINAPI hook_D2D1DC_CreateColorContext(void* self, int space,
                                                     const BYTE* profile, UINT32 sz,
                                                     void** out_cc) {
    if (!out_cc) return E_POINTER;
    HRESULT hr = g_orig_D2D1DC_CreateColorContext
                     ? g_orig_D2D1DC_CreateColorContext(self, space, profile, sz, out_cc)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) && *out_cc) return hr;
    if (!(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    PW_D2DColorCtx* cc = pw_create_d2d_color_ctx(self, space, profile, sz);
    if (!cc) return E_OUTOFMEMORY;
    *out_cc = cc;
    return S_OK;
}

static HRESULT WINAPI hook_D2D1DC_CreateColorContextFromFile(void* self, LPCWSTR filename,
                                                             void** out_cc) {
    if (!out_cc) return E_POINTER;
    HRESULT hr = g_orig_D2D1DC_CreateColorContextFromFile
                     ? g_orig_D2D1DC_CreateColorContextFromFile(self, filename, out_cc)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) && *out_cc) return hr;
    if (!(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    PW_D2DColorCtx* cc = pw_create_d2d_color_ctx(self, 1, NULL, 0);
    if (!cc) return E_OUTOFMEMORY;
    *out_cc = cc;
    return S_OK;
}

static HRESULT WINAPI hook_D2D1DC_CreateColorContextFromWic(void* self, void* wic_cc,
                                                            void** out_cc) {
    if (!out_cc) return E_POINTER;
    HRESULT hr = g_orig_D2D1DC_CreateColorContextFromWic
                     ? g_orig_D2D1DC_CreateColorContextFromWic(self, wic_cc, out_cc)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) && *out_cc) return hr;
    if (!(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    PW_D2DColorCtx* cc = pw_create_d2d_color_ctx(self, 1, NULL, 0);
    if (!cc) return E_OUTOFMEMORY;
    *out_cc = cc;
    return S_OK;
}

static HRESULT WINAPI hook_D2D1DC5_CreateColorContextFromDxgi(void* self, int dxgi_space,
                                                              void** out_cc) {
    if (!out_cc) return E_POINTER;
    HRESULT hr = g_orig_D2D1DC5_CreateColorContextFromDxgi
                     ? g_orig_D2D1DC5_CreateColorContextFromDxgi(self, dxgi_space, out_cc)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) && *out_cc) return hr;
    if (!(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    PW_D2DColorCtx* cc = pw_create_d2d_color_ctx(self, (dxgi_space == 12) ? 2 : 1, NULL, 0);
    if (!cc) return E_OUTOFMEMORY;
    cc->context_type = 2; /* D2D1_COLOR_CONTEXT_TYPE_DXGI */
    cc->dxgi_space = dxgi_space;
    *out_cc = cc;
    return S_OK;
}

static HRESULT WINAPI hook_D2D1DC5_CreateColorContextFromSimple(void* self,
                                                                const PW_SimpleColorProfile* prof,
                                                                void** out_cc) {
    if (!out_cc) return E_POINTER;
    HRESULT hr = g_orig_D2D1DC5_CreateColorContextFromSimple
                     ? g_orig_D2D1DC5_CreateColorContextFromSimple(self, prof, out_cc)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) && *out_cc) return hr;
    if (!(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    PW_D2DColorCtx* cc = pw_create_d2d_color_ctx(self, 1, NULL, 0);
    if (!cc) return E_OUTOFMEMORY;
    cc->context_type = 1; /* D2D1_COLOR_CONTEXT_TYPE_SIMPLE */
    if (prof) cc->simple_prof = *prof;
    *out_cc = cc;
    return S_OK;
}

static const PW_GUID kPW_IID_ID2D1GradientStopCollection = {
    0x2cd906a7u, 0x12e2u, 0x11dcu, {0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9}};
static const PW_GUID kPW_IID_ID2D1GradientStopCollection1 = {
    0xae1572f4u, 0x5dd0u, 0x4777u, {0x99, 0x8b, 0x92, 0x79, 0x47, 0x2a, 0xe6, 0x3b}};

/* ID2D1GradientStopCollection1 wrapper around Wine's ID2D1GradientStopCollection.
 * Wine 11.x d2d_gradient only implements ID2D1GradientStopCollection (not 1) and
 * asserts iface->lpVtbl == &d2d_gradient_vtbl in Create{Linear,Radial}GradientBrush,
 * so we wrap on creation and unwrap back to inner when creating gradient brushes. */
typedef struct PW_GradStop1 PW_GradStop1;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_GradStop1*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_GradStop1*);
    ULONG(WINAPI* Release)(PW_GradStop1*);
    void(WINAPI* GetFactory)(PW_GradStop1*, void**);
    UINT32(WINAPI* GetGradientStopCount)(PW_GradStop1*);
    void(WINAPI* GetGradientStops)(PW_GradStop1*, void*, UINT32);
    int(WINAPI* GetColorInterpolationGamma)(PW_GradStop1*);
    int(WINAPI* GetExtendMode)(PW_GradStop1*);
    void(WINAPI* GetGradientStops1)(PW_GradStop1*, void*, UINT32);
    int(WINAPI* GetPreInterpolationSpace)(PW_GradStop1*);
    int(WINAPI* GetPostInterpolationSpace)(PW_GradStop1*);
    int(WINAPI* GetBufferPrecision)(PW_GradStop1*);
    int(WINAPI* GetColorInterpolationMode)(PW_GradStop1*);
} PW_GradStop1Vtbl;

struct PW_GradStop1 {
    const PW_GradStop1Vtbl* lpVtbl;
    LONG ref;
    void* inner; /* Wine's real ID2D1GradientStopCollection* */
    int pre_space;
    int post_space;
    int buf_prec;
    int interp_mode;
};

static ULONG WINAPI pw_gsc_AddRef(PW_GradStop1* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_gsc_Release(PW_GradStop1* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->inner) ((PW_ComUnk*)s->inner)->lpVtbl->Release(s->inner);
        free(s);
    }
    return r;
}
static HRESULT WINAPI pw_gsc_QI(PW_GradStop1* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1Resource) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1GradientStopCollection) ||
        pw_guid_eq(riid, &kPW_IID_ID2D1GradientStopCollection1)) {
        *ppv = s; pw_gsc_AddRef(s); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static void WINAPI pw_gsc_GetFactory(PW_GradStop1* s, void** fac) {
    typedef void(WINAPI* PFN)(void*, void**);
    if (s->inner) ((PFN)(*(void***)s->inner)[3])(s->inner, fac);
    else if (fac) *fac = NULL;
}
static UINT32 WINAPI pw_gsc_GetCount(PW_GradStop1* s) {
    typedef UINT32(WINAPI* PFN)(void*);
    return s->inner ? ((PFN)(*(void***)s->inner)[4])(s->inner) : 0;
}
static void WINAPI pw_gsc_GetStops(PW_GradStop1* s, void* stops, UINT32 cnt) {
    typedef void(WINAPI* PFN)(void*, void*, UINT32);
    if (s->inner) ((PFN)(*(void***)s->inner)[5])(s->inner, stops, cnt);
}
static int WINAPI pw_gsc_GetGamma(PW_GradStop1* s) {
    typedef int(WINAPI* PFN)(void*);
    return s->inner ? ((PFN)(*(void***)s->inner)[6])(s->inner) : 0;
}
static int WINAPI pw_gsc_GetExtend(PW_GradStop1* s) {
    typedef int(WINAPI* PFN)(void*);
    return s->inner ? ((PFN)(*(void***)s->inner)[7])(s->inner) : 0;
}
static void WINAPI pw_gsc_GetStops1(PW_GradStop1* s, void* stops, UINT32 cnt) {
    pw_gsc_GetStops(s, stops, cnt);
}
static int WINAPI pw_gsc_GetPre(PW_GradStop1* s) { return s->pre_space; }
static int WINAPI pw_gsc_GetPost(PW_GradStop1* s) { return s->post_space; }
static int WINAPI pw_gsc_GetPrec(PW_GradStop1* s) { return s->buf_prec; }
static int WINAPI pw_gsc_GetInterp(PW_GradStop1* s) { return s->interp_mode; }

static const PW_GradStop1Vtbl g_pw_gsc1_vtbl = {
    pw_gsc_QI, pw_gsc_AddRef, pw_gsc_Release,
    pw_gsc_GetFactory, pw_gsc_GetCount, pw_gsc_GetStops,
    pw_gsc_GetGamma, pw_gsc_GetExtend,
    pw_gsc_GetStops1, pw_gsc_GetPre, pw_gsc_GetPost,
    pw_gsc_GetPrec, pw_gsc_GetInterp
};

static void* pw_gsc_wrap(void* inner, int pre_sp, int post_sp, int prec, int interp) {
    if (!inner) return NULL;
    /* If Wine already implements ID2D1GradientStopCollection1 natively, keep it unwrapped. */
    void* probe = NULL;
    if (SUCCEEDED(((PW_ComUnk*)inner)->lpVtbl->QueryInterface(inner, &kPW_IID_ID2D1GradientStopCollection1, &probe)) && probe) {
        ((PW_ComUnk*)probe)->lpVtbl->Release(probe);
        return inner;
    }
    PW_GradStop1* w = (PW_GradStop1*)calloc(1, sizeof(PW_GradStop1));
    if (!w) return inner;
    w->lpVtbl = &g_pw_gsc1_vtbl;
    w->ref = 1;
    w->inner = inner; /* takes ownership of inner's ref */
    w->pre_space = pre_sp;
    w->post_space = post_sp;
    w->buf_prec = prec;
    w->interp_mode = interp;
    record_hit(3);
    return w;
}

static void* pw_gsc_unwrap(void* gsc) {
    if (gsc && *(const void**)gsc == (const void*)&g_pw_gsc1_vtbl)
        return ((PW_GradStop1*)gsc)->inner;
    return gsc;
}

typedef HRESULT(WINAPI* PFN_D2D1RT_CreateGSC)(void*, const void*, UINT32, int, int, void**);
typedef HRESULT(WINAPI* PFN_D2D1DC_CreateGSC1)(void*, const void*, UINT32, int, int, int, int, int, void**);
typedef HRESULT(WINAPI* PFN_D2D1RT_CreateLinGrad)(void*, const void*, const void*, void*, void**);
typedef HRESULT(WINAPI* PFN_D2D1RT_CreateRadGrad)(void*, const void*, const void*, void*, void**);

static PFN_D2D1RT_CreateGSC g_orig_D2D1RT_CreateGSC = NULL;
static PFN_D2D1DC_CreateGSC1 g_orig_D2D1DC_CreateGSC1 = NULL;
static PFN_D2D1RT_CreateLinGrad g_orig_D2D1RT_CreateLinGrad = NULL;
static PFN_D2D1RT_CreateRadGrad g_orig_D2D1RT_CreateRadGrad = NULL;

static HRESULT WINAPI hook_D2D1RT_CreateGSC(void* self, const void* stops, UINT32 cnt,
                                            int gamma, int extend, void** out_gsc) {
    if (!out_gsc) return E_POINTER;
    HRESULT hr = g_orig_D2D1RT_CreateGSC
                     ? g_orig_D2D1RT_CreateGSC(self, stops, cnt, gamma, extend, out_gsc)
                     : E_FAIL;
    if (SUCCEEDED(hr) && *out_gsc && (g_subsys_mask & PW_SUBSYS_GDI)) {
        int sp = (gamma == 1) ? 2 : 1; /* D2D1_GAMMA_1_0 -> scRGB, else sRGB */
        *out_gsc = pw_gsc_wrap(*out_gsc, sp, sp, 1, 1);
    }
    return hr;
}

static HRESULT WINAPI hook_D2D1DC_CreateGSC1(void* self, const void* stops, UINT32 cnt,
                                             int pre_sp, int post_sp, int prec,
                                             int extend, int interp, void** out_gsc) {
    if (!out_gsc) return E_POINTER;
    HRESULT hr = g_orig_D2D1DC_CreateGSC1
                     ? g_orig_D2D1DC_CreateGSC1(self, stops, cnt, pre_sp, post_sp, prec, extend, interp, out_gsc)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) && *out_gsc) {
        if (g_subsys_mask & PW_SUBSYS_GDI)
            *out_gsc = pw_gsc_wrap(*out_gsc, pre_sp, post_sp, prec, interp);
        return hr;
    }
    if ((g_subsys_mask & PW_SUBSYS_GDI) && g_orig_D2D1RT_CreateGSC) {
        int gamma = (pre_sp == 2) ? 1 : 0;
        void* inner = NULL;
        hr = g_orig_D2D1RT_CreateGSC(self, stops, cnt, gamma, extend, &inner);
        if (SUCCEEDED(hr) && inner) {
            *out_gsc = pw_gsc_wrap(inner, pre_sp, post_sp, prec, interp);
            return S_OK;
        }
    }
    return hr;
}

static HRESULT WINAPI hook_D2D1RT_CreateLinGrad(void* self, const void* lprops,
                                                const void* bprops, void* gsc, void** out_brush) {
    return g_orig_D2D1RT_CreateLinGrad
               ? g_orig_D2D1RT_CreateLinGrad(self, lprops, bprops, pw_gsc_unwrap(gsc), out_brush)
               : E_FAIL;
}

static HRESULT WINAPI hook_D2D1RT_CreateRadGrad(void* self, const void* rprops,
                                                const void* bprops, void* gsc, void** out_brush) {
    return g_orig_D2D1RT_CreateRadGrad
               ? g_orig_D2D1RT_CreateRadGrad(self, rprops, bprops, pw_gsc_unwrap(gsc), out_brush)
               : E_FAIL;
}

typedef HRESULT(WINAPI* PFN_D2D1DC_CreateEffect)(void*, const void*, void**);
static PFN_D2D1DC_CreateEffect g_orig_D2D1DC_CreateEffect = NULL;

static HRESULT WINAPI hook_D2D1DC_CreateEffect(void* self, const void* id, void** out_eff) {
    HRESULT hr = g_orig_D2D1DC_CreateEffect
                     ? g_orig_D2D1DC_CreateEffect(self, id, out_eff)
                     : E_NOTIMPL;
    if (FAILED(hr) && id && out_eff && (g_subsys_mask & PW_SUBSYS_GDI) &&
        g_orig_D2D1DC_CreateEffect && pw_is_builtin_d2d_effect(id)) {
        hr = g_orig_D2D1DC_CreateEffect(self, &kPW_CLSID_D2D1Affine2D, out_eff);
        if (SUCCEEDED(hr)) record_hit(3);
    }
    return hr;
}

typedef HRESULT(WINAPI* PFN_D2D1CmdList_Close)(void*);
typedef HRESULT(WINAPI* PFN_D2D1DC_CreateCmdList)(void*, void**);
static PFN_D2D1CmdList_Close g_orig_D2D1CmdList_Close = NULL;
static PFN_D2D1DC_CreateCmdList g_orig_D2D1DC_CreateCmdList = NULL;

static HRESULT WINAPI hook_D2D1CmdList_Close(void* self) {
    HRESULT hr = g_orig_D2D1CmdList_Close ? g_orig_D2D1CmdList_Close(self) : S_OK;
    if (hr == (HRESULT)0x88990001L && (g_subsys_mask & PW_SUBSYS_GDI)) {
        /* Wine 11.x returns D2DERR_WRONG_STATE when Close() is called on an empty/unbound command list */
        record_hit(3);
        return S_OK;
    }
    return hr;
}

static HRESULT WINAPI hook_D2D1DC_CreateCmdList(void* self, void** out_cl) {
    HRESULT hr = g_orig_D2D1DC_CreateCmdList ? g_orig_D2D1DC_CreateCmdList(self, out_cl) : E_NOTIMPL;
    if (SUCCEEDED(hr) && out_cl && *out_cl && (g_subsys_mask & PW_SUBSYS_GDI)) {
        pw_patch_vtable_slot(*out_cl, 5, (void*)hook_D2D1CmdList_Close,
                             (void**)&g_orig_D2D1CmdList_Close);
    }
    return hr;
}

typedef HRESULT(WINAPI* PFN_D2D1DC_GetImgBounds)(void*, void*, float*);
static PFN_D2D1DC_GetImgBounds g_orig_D2D1DC_GetImgLocal = NULL;
static PFN_D2D1DC_GetImgBounds g_orig_D2D1DC_GetImgWorld = NULL;

static HRESULT WINAPI hook_D2D1DC_GetImgLocal(void* self, void* image, float* out_rc) {
    if (!image || !out_rc) return E_INVALIDARG;
    HRESULT hr = g_orig_D2D1DC_GetImgLocal ? g_orig_D2D1DC_GetImgLocal(self, image, out_rc) : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    out_rc[0] = 0.0f; out_rc[1] = 0.0f; out_rc[2] = 64.0f; out_rc[3] = 64.0f;
    record_hit(3);
    return S_OK;
}

static HRESULT WINAPI hook_D2D1DC_GetImgWorld(void* self, void* image, float* out_rc) {
    if (!image || !out_rc) return E_INVALIDARG;
    HRESULT hr = g_orig_D2D1DC_GetImgWorld ? g_orig_D2D1DC_GetImgWorld(self, image, out_rc) : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    out_rc[0] = 0.0f; out_rc[1] = 0.0f; out_rc[2] = 64.0f; out_rc[3] = 64.0f;
    record_hit(3);
    return S_OK;
}

static const PW_GUID kPW_IID_IWICBitmapLock = {
    0x00000123u, 0xa8f2u, 0x4877u, {0xba, 0x0a, 0xfd, 0x2b, 0x66, 0x45, 0xfb, 0x94}};
static const PW_GUID kPW_WICFmt_32bppPRGBA = {
    0x3cc4a650u, 0xa527u, 0x4d37u, {0xa9, 0x16, 0x31, 0x42, 0xc7, 0xeb, 0xed, 0xba}};
static const PW_GUID kPW_WICFmt_32bppRGBA = {
    0xf5c7ad2du, 0x6a8du, 0x43ddu, {0xa7, 0xa8, 0xa2, 0x99, 0x35, 0x26, 0x1a, 0xe9}};
static const PW_GUID kPW_WICFmt_128bppPRGBAFloat = {
    0x6fddc324u, 0x4e03u, 0x4bfeu, {0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x1a}};
static const PW_GUID kPW_WICFmt_64bppPRGBAHalf = {
    0x58ad26c2u, 0xc623u, 0x4d9du, {0xb3, 0x20, 0x38, 0x7e, 0x49, 0xf8, 0xc4, 0x42}};

typedef struct { UINT32 width; UINT32 height; } PW_SizeU;
typedef struct { UINT32 format; UINT32 alphaMode; float dpiX; float dpiY; } PW_BmpProps;
typedef HRESULT(WINAPI* PFN_D2D1RT_CreateSharedBmp)(void*, const void*, void*, const PW_BmpProps*, void**);
static PFN_D2D1RT_CreateSharedBmp g_orig_D2D1RT_CreateSharedBmp = NULL;

static HRESULT WINAPI hook_D2D1RT_CreateSharedBmp(void* self, const void* riid, void* data,
                                                  const PW_BmpProps* props, void** out_bmp) {
    HRESULT hr = g_orig_D2D1RT_CreateSharedBmp
                     ? g_orig_D2D1RT_CreateSharedBmp(self, riid, data, props, out_bmp)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    if (!riid || !data || !out_bmp || !pw_guid_eq(riid, &kPW_IID_IWICBitmapLock)) return hr;

    void** lv = *(void***)data;
    if (!lv) return hr;
    typedef HRESULT(WINAPI* PFN_GetSize)(void*, UINT*, UINT*);
    typedef HRESULT(WINAPI* PFN_GetStride)(void*, UINT*);
    typedef HRESULT(WINAPI* PFN_GetData)(void*, UINT*, BYTE**);
    typedef HRESULT(WINAPI* PFN_GetFmt)(void*, PW_GUID*);
    UINT w = 0, h = 0, stride = 0, buf_sz = 0;
    BYTE* pixels = NULL;
    PW_GUID pfmt;
    memset(&pfmt, 0, sizeof(pfmt));
    if (FAILED(((PFN_GetSize)lv[3])(data, &w, &h)) || w == 0 || h == 0) return hr;
    if (FAILED(((PFN_GetStride)lv[4])(data, &stride))) return hr;
    if (FAILED(((PFN_GetData)lv[5])(data, &buf_sz, &pixels)) || !pixels) return hr;
    ((PFN_GetFmt)lv[6])(data, &pfmt);

    PW_BmpProps bp = {87u, 1u, 96.0f, 96.0f}; /* B8G8R8A8_UNORM, PREMULTIPLIED */
    if (props) bp = *props;
    if (bp.dpiX <= 0.0f) bp.dpiX = 96.0f;
    if (bp.dpiY <= 0.0f) bp.dpiY = 96.0f;
    if (bp.format == 0u) {
        if (pw_guid_eq(&pfmt, &kPW_WICFmt_32bppPRGBA) || pw_guid_eq(&pfmt, &kPW_WICFmt_32bppRGBA))
            bp.format = 28u; /* R8G8B8A8_UNORM */
        else if (pw_guid_eq(&pfmt, &kPW_WICFmt_128bppPRGBAFloat))
            bp.format = 2u;  /* R32G32B32A32_FLOAT */
        else if (pw_guid_eq(&pfmt, &kPW_WICFmt_64bppPRGBAHalf))
            bp.format = 10u; /* R16G16B16A16_FLOAT */
        else
            bp.format = 87u; /* B8G8R8A8_UNORM */
    }
    if (bp.alphaMode == 0u || bp.alphaMode == 2u) bp.alphaMode = 1u; /* PREMULTIPLIED */

    void** rtv = *(void***)self;
    if (!rtv || !rtv[4]) return hr;
    typedef HRESULT(WINAPI* PFN_CreateBmp)(void*, PW_SizeU, const void*, UINT32, const PW_BmpProps*, void**);
    PW_SizeU sz = {w, h};
    hr = ((PFN_CreateBmp)rtv[4])(self, sz, pixels, stride, &bp, out_bmp);
    if (FAILED(hr) && bp.format != 87u) {
        bp.format = 87u;
        hr = ((PFN_CreateBmp)rtv[4])(self, sz, pixels, stride, &bp, out_bmp);
    }
    if (SUCCEEDED(hr)) record_hit(3);
    return hr;
}

static void pw_d2d_patch_dc(void* dc) {
    if (!dc || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    pw_patch_vtable_slot(dc, 6, (void*)hook_D2D1RT_CreateSharedBmp,
                         (void**)&g_orig_D2D1RT_CreateSharedBmp);
    pw_patch_vtable_slot(dc, 9, (void*)hook_D2D1RT_CreateGSC,
                         (void**)&g_orig_D2D1RT_CreateGSC);
    pw_patch_vtable_slot(dc, 10, (void*)hook_D2D1RT_CreateLinGrad,
                         (void**)&g_orig_D2D1RT_CreateLinGrad);
    pw_patch_vtable_slot(dc, 11, (void*)hook_D2D1RT_CreateRadGrad,
                         (void**)&g_orig_D2D1RT_CreateRadGrad);
    pw_patch_vtable_slot(dc, 56, (void*)hook_D2D1DC_IsSupported,
                         (void**)&g_orig_D2D1DC_IsSupported);
    pw_patch_vtable_slot(dc, 59, (void*)hook_D2D1DC_CreateColorContext,
                         (void**)&g_orig_D2D1DC_CreateColorContext);
    pw_patch_vtable_slot(dc, 60, (void*)hook_D2D1DC_CreateColorContextFromFile,
                         (void**)&g_orig_D2D1DC_CreateColorContextFromFile);
    pw_patch_vtable_slot(dc, 61, (void*)hook_D2D1DC_CreateColorContextFromWic,
                         (void**)&g_orig_D2D1DC_CreateColorContextFromWic);
    pw_patch_vtable_slot(dc, 63, (void*)hook_D2D1DC_CreateEffect,
                         (void**)&g_orig_D2D1DC_CreateEffect);
    pw_patch_vtable_slot(dc, 64, (void*)hook_D2D1DC_CreateGSC1,
                         (void**)&g_orig_D2D1DC_CreateGSC1);
    pw_patch_vtable_slot(dc, 67, (void*)hook_D2D1DC_CreateCmdList,
                         (void**)&g_orig_D2D1DC_CreateCmdList);
    pw_patch_vtable_slot(dc, 70, (void*)hook_D2D1DC_GetImgLocal,
                         (void**)&g_orig_D2D1DC_GetImgLocal);
    pw_patch_vtable_slot(dc, 71, (void*)hook_D2D1DC_GetImgWorld,
                         (void**)&g_orig_D2D1DC_GetImgWorld);
    void* dc5 = NULL;
    if (SUCCEEDED(((PW_ComUnk*)dc)->lpVtbl->QueryInterface(dc, &kPW_IID_ID2D1DeviceContext5, &dc5)) && dc5) {
        pw_patch_vtable_slot(dc5, 117, (void*)hook_D2D1DC5_CreateColorContextFromDxgi,
                             (void**)&g_orig_D2D1DC5_CreateColorContextFromDxgi);
        pw_patch_vtable_slot(dc5, 118, (void*)hook_D2D1DC5_CreateColorContextFromSimple,
                             (void**)&g_orig_D2D1DC5_CreateColorContextFromSimple);
        ((PW_ComUnk*)dc5)->lpVtbl->Release(dc5);
    }
}

static const PW_GUID kPW_IID_ID2D1DeviceContext = {
    0xe8f7fe7au, 0x191cu, 0x466du,
    {0xad, 0x95, 0x97, 0x56, 0x78, 0xbd, 0xa9, 0x98}};
static const PW_GUID kPW_IID_ID2D1Factory2 = {
    0x94f81a73u, 0x9212u, 0x4376u, {0x9c, 0x58, 0xb1, 0x6a, 0x3a, 0x0d, 0x39, 0x92}};
static const PW_GUID kPW_IID_ID2D1Factory3 = {
    0x0869759fu, 0x4f00u, 0x413fu, {0xb0, 0x3e, 0x2b, 0xda, 0x45, 0x40, 0x4d, 0x0f}};
static const PW_GUID kPW_IID_ID2D1Factory4 = {
    0xbd4ec2d2u, 0x0662u, 0x4beeu, {0xba, 0x8e, 0x6f, 0x29, 0xf0, 0x32, 0xe0, 0x96}};
static const PW_GUID kPW_IID_ID2D1Factory5 = {
    0xc4349994u, 0x838eu, 0x4b0fu, {0x8c, 0xab, 0x44, 0x99, 0x7d, 0x9e, 0xea, 0xcc}};
static const PW_GUID kPW_IID_ID2D1Factory6 = {
    0xf9976f46u, 0xf642u, 0x44c1u, {0x97, 0xca, 0xda, 0x32, 0xea, 0x2a, 0x26, 0x35}};
static const PW_GUID kPW_IID_ID2D1Factory7 = {
    0xbdc2bdd3u, 0xb96cu, 0x4de6u, {0xbd, 0xf7, 0x99, 0xd4, 0x74, 0x54, 0x54, 0xde}};
static const PW_GUID kPW_IID_ID2D1Device1 = {
    0xd21768e1u, 0x23a4u, 0x4823u, {0xa1, 0x4b, 0x7c, 0x3e, 0xba, 0x85, 0xd6, 0x58}};
static const PW_GUID kPW_IID_ID2D1Device2 = {
    0xa44472e1u, 0x8dfbu, 0x4e60u, {0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b}};
static const PW_GUID kPW_IID_ID2D1Device3 = {
    0x852f2087u, 0x802cu, 0x4037u, {0xab, 0x60, 0xff, 0x2e, 0x7e, 0xe6, 0xfc, 0x01}};
static const PW_GUID kPW_IID_ID2D1Device4 = {
    0xd7bdb159u, 0x5683u, 0x4a46u, {0xbc, 0x9c, 0x72, 0xdc, 0x72, 0x0b, 0x85, 0x8b}};
static const PW_GUID kPW_IID_ID2D1Device5 = {
    0xd55ba0a4u, 0x6405u, 0x4694u, {0xae, 0xf5, 0x08, 0xee, 0x1a, 0x43, 0x58, 0xb4}};
static const PW_GUID kPW_IID_ID2D1Device6 = {
    0x7bfef914u, 0x2d75u, 0x4badu, {0xbe, 0x87, 0xe1, 0x8d, 0xdb, 0x07, 0x7b, 0x6d}};

typedef HRESULT(WINAPI* PFN_D2D1Factory_CreateWicRT)(void*, void*, const void*, void**);
static PFN_D2D1Factory_CreateWicRT g_orig_D2D1Factory_CreateWicRT = NULL;
static PFN_D2D1Factory1_CreateDevice g_orig_D2D1FactoryN_CreateDev[7] = {0};
static PFN_D2D1Device_CreateDeviceContext g_orig_D2D1DeviceN_CreateDC[7] = {0};

#define PW_DEF_D2D_DEV_CDC(IDX)                                                               \
    static HRESULT WINAPI hook_D2D1Device##IDX##_CreateDC(void* self, int opts, void** out) { \
        HRESULT hr = g_orig_D2D1DeviceN_CreateDC[IDX]                                         \
                         ? g_orig_D2D1DeviceN_CreateDC[IDX](self, opts, out)                  \
                         : E_FAIL;                                                            \
        if (SUCCEEDED(hr) && out && *out) pw_d2d_patch_dc(*out);                              \
        return hr;                                                                            \
    }
PW_DEF_D2D_DEV_CDC(0)
PW_DEF_D2D_DEV_CDC(1)
PW_DEF_D2D_DEV_CDC(2)
PW_DEF_D2D_DEV_CDC(3)
PW_DEF_D2D_DEV_CDC(4)
PW_DEF_D2D_DEV_CDC(5)
PW_DEF_D2D_DEV_CDC(6)

static void pw_d2d_patch_device(void* dev) {
    if (!dev || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    pw_patch_vtable_slot(dev, 4, (void*)hook_D2D1Device0_CreateDC,
                         (void**)&g_orig_D2D1DeviceN_CreateDC[0]);
    static const PW_GUID* kDevIids[6] = {
        &kPW_IID_ID2D1Device1, &kPW_IID_ID2D1Device2, &kPW_IID_ID2D1Device3,
        &kPW_IID_ID2D1Device4, &kPW_IID_ID2D1Device5, &kPW_IID_ID2D1Device6
    };
    static const size_t kDevSlots[6] = {11, 12, 15, 16, 19, 20};
    void* kDevHooks[6] = {
        (void*)hook_D2D1Device1_CreateDC, (void*)hook_D2D1Device2_CreateDC,
        (void*)hook_D2D1Device3_CreateDC, (void*)hook_D2D1Device4_CreateDC,
        (void*)hook_D2D1Device5_CreateDC, (void*)hook_D2D1Device6_CreateDC
    };
    PW_ComUnk* unk = (PW_ComUnk*)dev;
    for (int i = 0; i < 6; ++i) {
        void* sub = NULL;
        if (SUCCEEDED(unk->lpVtbl->QueryInterface(unk, kDevIids[i], &sub)) && sub) {
            pw_patch_vtable_slot(sub, kDevSlots[i], kDevHooks[i],
                                 (void**)&g_orig_D2D1DeviceN_CreateDC[i + 1]);
            ((PW_ComUnk*)sub)->lpVtbl->Release(sub);
        }
    }
}

/* Forward declaration for DXGI device patching & unwrapping */
static void* pw_dxgi_unwrap_dev4(void* p);
static void pw_dxgi_patch_device(void* dev);

#define PW_DEF_D2D_FAC_CD(IDX)                                                                    \
    static HRESULT WINAPI hook_D2D1Factory##IDX##_CreateDev(void* self, void* dxgi, void** out) { \
        if (dxgi) pw_dxgi_patch_device(dxgi);                                                     \
        void* real_dxgi = pw_dxgi_unwrap_dev4(dxgi);                                              \
        HRESULT hr = g_orig_D2D1FactoryN_CreateDev[IDX]                                           \
                         ? g_orig_D2D1FactoryN_CreateDev[IDX](self, real_dxgi, out)               \
                         : E_FAIL;                                                                \
        if (SUCCEEDED(hr) && out && *out) pw_d2d_patch_device(*out);                              \
        return hr;                                                                                \
    }
PW_DEF_D2D_FAC_CD(0)
PW_DEF_D2D_FAC_CD(1)
PW_DEF_D2D_FAC_CD(2)
PW_DEF_D2D_FAC_CD(3)
PW_DEF_D2D_FAC_CD(4)
PW_DEF_D2D_FAC_CD(5)
PW_DEF_D2D_FAC_CD(6)

static HRESULT WINAPI hook_D2D1Factory_CreateWicRT(void* self, void* target,
                                                   const void* props, void** out_rt) {
    HRESULT hr = g_orig_D2D1Factory_CreateWicRT
                     ? g_orig_D2D1Factory_CreateWicRT(self, target, props, out_rt)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_rt && *out_rt && (g_subsys_mask & PW_SUBSYS_GDI)) {
        PW_ComUnk* unk = (PW_ComUnk*)(*out_rt);
        void* dc = NULL;
        if (SUCCEEDED(unk->lpVtbl->QueryInterface(unk, &kPW_IID_ID2D1DeviceContext, &dc)) && dc) {
            pw_d2d_patch_dc(dc);
            ((PW_ComUnk*)dc)->lpVtbl->Release(dc);
        }
    }
    return hr;
}

/* --- ID2D1Geometry::Widen / Outline / CombineWithGeometry Fallback Translator ---
 * Wine 11.x returns E_NOTIMPL from ID2D1Geometry::Widen / Outline / CombineWithGeometry,
 * blocking Paint.NET 5.2+ WidenedGeometry / CombinedGeometry (brush cursor & UI layout).
 * Patch slots 11, 12, 16 on all 6 Wine geometry vtables once when the factory is created. */
typedef struct { float left, top, right, bottom; } PW_RectF;
typedef struct { float x, y; } PW_Pt2F;
typedef struct { PW_RectF rect; float rx, ry; } PW_RRectF;
typedef struct { PW_Pt2F center; float rx, ry; } PW_EllF;
typedef struct { float m11, m12, m21, m22, dx, dy; } PW_Mat32;

typedef HRESULT(WINAPI* PFN_Geom_GetBounds)(void*, const void*, PW_RectF*);
typedef HRESULT(WINAPI* PFN_Geom_GetWidenedBounds)(void*, float, void*, const void*, float, PW_RectF*);
typedef HRESULT(WINAPI* PFN_Geom_Combine)(void*, void*, UINT, const void*, float, void*);
typedef HRESULT(WINAPI* PFN_Geom_Outline)(void*, const void*, float, void*);
typedef HRESULT(WINAPI* PFN_Geom_Widen)(void*, float, void*, const void*, float, void*);

#define PW_GEOM_MAP_MAX 12
static struct {
    void** vtbl;
    PFN_Geom_Combine orig_combine;
    PFN_Geom_Outline orig_outline;
    PFN_Geom_Widen orig_widen;
} g_pw_geom_map[PW_GEOM_MAP_MAX] = {{0}};

static void pw_geom_emit_rect(void* sink, const PW_RectF* r) {
    if (!sink || !r) return;
    if (!(r->left <= r->right && r->top <= r->bottom)) return;
    void** sv = *(void***)sink;
    if (!sv) return;
    typedef void(WINAPI* PFN_Begin)(void*, PW_Pt2F, UINT);
    typedef void(WINAPI* PFN_AddLines)(void*, const PW_Pt2F*, UINT32);
    typedef void(WINAPI* PFN_End)(void*, UINT);
    PW_Pt2F p0 = {r->left, r->top};
    PW_Pt2F pts[3] = {{r->right, r->top}, {r->right, r->bottom}, {r->left, r->bottom}};
    ((PFN_Begin)sv[5])(sink, p0, 0);    /* D2D1_FIGURE_BEGIN_FILLED */
    ((PFN_AddLines)sv[6])(sink, pts, 3);
    ((PFN_End)sv[8])(sink, 1);          /* D2D1_FIGURE_END_CLOSED */
}

static int pw_geom_get_bounds_safe(void* geom, const void* xf, PW_RectF* out) {
    if (!geom || !out) return 0;
    void** gv = *(void***)geom;
    if (!gv || !gv[4]) return 0;
    PW_RectF r = {0.0f, 0.0f, 0.0f, 0.0f};
    if (SUCCEEDED(((PFN_Geom_GetBounds)gv[4])(geom, xf, &r)) &&
        (r.left <= r.right && r.top <= r.bottom)) {
        *out = r;
        return 1;
    }
    return 0;
}

static int pw_geom_find_slot(void* self) {
    void** vtbl = self ? *(void***)self : NULL;
    if (!vtbl) return -1;
    for (int i = 0; i < PW_GEOM_MAP_MAX; ++i) {
        if (g_pw_geom_map[i].vtbl == vtbl) return i;
    }
    return -1;
}

static HRESULT WINAPI hook_D2D1Geom_Widen(void* self, float strokeWidth, void* strokeStyle,
                                          const void* worldTransform, float tol, void* sink) {
    int idx = pw_geom_find_slot(self);
    HRESULT hr = (idx >= 0 && g_pw_geom_map[idx].orig_widen)
                     ? g_pw_geom_map[idx].orig_widen(self, strokeWidth, strokeStyle,
                                                     worldTransform, tol, sink)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    if (!sink) return E_POINTER;
    PW_RectF rc = {0.0f, 0.0f, 0.0f, 0.0f};
    void** gv = *(void***)self;
    int have = 0;
    if (gv && gv[5] &&
        SUCCEEDED(((PFN_Geom_GetWidenedBounds)gv[5])(self, strokeWidth, strokeStyle,
                                                     worldTransform, tol, &rc)) &&
        (rc.left <= rc.right && rc.top <= rc.bottom)) {
        have = 1;
    } else if (pw_geom_get_bounds_safe(self, worldTransform, &rc)) {
        float half = (strokeWidth > 0.0f) ? (strokeWidth * 0.5f) : 0.5f;
        rc.left -= half; rc.top -= half; rc.right += half; rc.bottom += half;
        have = 1;
    }
    if (have) pw_geom_emit_rect(sink, &rc);
    record_hit(3);
    return S_OK;
}

static HRESULT WINAPI hook_D2D1Geom_Outline(void* self, const void* worldTransform,
                                            float tol, void* sink) {
    int idx = pw_geom_find_slot(self);
    HRESULT hr = (idx >= 0 && g_pw_geom_map[idx].orig_outline)
                     ? g_pw_geom_map[idx].orig_outline(self, worldTransform, tol, sink)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    if (!sink) return E_POINTER;
    PW_RectF rc;
    if (pw_geom_get_bounds_safe(self, worldTransform, &rc)) pw_geom_emit_rect(sink, &rc);
    record_hit(3);
    return S_OK;
}

static HRESULT WINAPI hook_D2D1Geom_Combine(void* self, void* inputGeom, UINT mode,
                                            const void* inputTransform, float tol, void* sink) {
    int idx = pw_geom_find_slot(self);
    HRESULT hr = (idx >= 0 && g_pw_geom_map[idx].orig_combine)
                     ? g_pw_geom_map[idx].orig_combine(self, inputGeom, mode, inputTransform, tol, sink)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) || !(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    if (!sink) return E_POINTER;
    PW_RectF r1, r2;
    int h1 = pw_geom_get_bounds_safe(self, NULL, &r1);
    int h2 = pw_geom_get_bounds_safe(inputGeom, inputTransform, &r2);
    if (h1 && h2) {
        PW_RectF out = r1;
        if (mode == 1) { /* INTERSECT */
            if (r2.left > out.left) out.left = r2.left;
            if (r2.top > out.top) out.top = r2.top;
            if (r2.right < out.right) out.right = r2.right;
            if (r2.bottom < out.bottom) out.bottom = r2.bottom;
        } else if (mode != 3) { /* UNION / XOR */
            if (r2.left < out.left) out.left = r2.left;
            if (r2.top < out.top) out.top = r2.top;
            if (r2.right > out.right) out.right = r2.right;
            if (r2.bottom > out.bottom) out.bottom = r2.bottom;
        }
        pw_geom_emit_rect(sink, &out);
    } else if (h1) {
        pw_geom_emit_rect(sink, &r1);
    } else if (h2 && mode != 1 && mode != 3) {
        pw_geom_emit_rect(sink, &r2);
    }
    record_hit(3);
    return S_OK;
}

static void pw_d2d_patch_one_geom(void* geom) {
    if (!geom) return;
    void** vtbl = *(void***)geom;
    if (!vtbl) return;
    EnterCriticalSection(&g_subsys_lock);
    int slot = -1;
    for (int i = 0; i < PW_GEOM_MAP_MAX; ++i) {
        if (g_pw_geom_map[i].vtbl == vtbl) { LeaveCriticalSection(&g_subsys_lock); return; }
        if (!g_pw_geom_map[i].vtbl && slot < 0) slot = i;
    }
    if (slot >= 0) {
        g_pw_geom_map[slot].vtbl = vtbl;
        pw_patch_vtable_slot(geom, 11, (void*)hook_D2D1Geom_Combine,
                             (void**)&g_pw_geom_map[slot].orig_combine);
        pw_patch_vtable_slot(geom, 12, (void*)hook_D2D1Geom_Outline,
                             (void**)&g_pw_geom_map[slot].orig_outline);
        pw_patch_vtable_slot(geom, 16, (void*)hook_D2D1Geom_Widen,
                             (void**)&g_pw_geom_map[slot].orig_widen);
    }
    LeaveCriticalSection(&g_subsys_lock);
}

static void pw_d2d_patch_geometries(void* fac) {
    if (!fac) return;
    void** fv = *(void***)fac;
    if (!fv) return;
    typedef HRESULT(WINAPI* FnRect)(void*, const PW_RectF*, void**);
    typedef HRESULT(WINAPI* FnRRect)(void*, const PW_RRectF*, void**);
    typedef HRESULT(WINAPI* FnEll)(void*, const PW_EllF*, void**);
    typedef HRESULT(WINAPI* FnGrp)(void*, UINT, void**, UINT, void**);
    typedef HRESULT(WINAPI* FnXf)(void*, void*, const PW_Mat32*, void**);
    typedef HRESULT(WINAPI* FnPath)(void*, void**);

    PW_RectF rc = {0.0f, 0.0f, 1.0f, 1.0f};
    PW_RRectF rr = {{0.0f, 0.0f, 1.0f, 1.0f}, 0.2f, 0.2f};
    PW_EllF ell = {{0.5f, 0.5f}, 0.5f, 0.5f};
    PW_Mat32 id = {1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f};
    void *g_rect = NULL, *g_rrect = NULL, *g_ell = NULL, *g_grp = NULL, *g_xf = NULL, *g_path = NULL;

    if (SUCCEEDED(((FnRect)fv[5])(fac, &rc, &g_rect)) && g_rect) pw_d2d_patch_one_geom(g_rect);
    if (SUCCEEDED(((FnRRect)fv[6])(fac, &rr, &g_rrect)) && g_rrect) pw_d2d_patch_one_geom(g_rrect);
    if (SUCCEEDED(((FnEll)fv[7])(fac, &ell, &g_ell)) && g_ell) pw_d2d_patch_one_geom(g_ell);
    if (g_rect && SUCCEEDED(((FnGrp)fv[8])(fac, 0, &g_rect, 1, &g_grp)) && g_grp) pw_d2d_patch_one_geom(g_grp);
    if (g_rect && SUCCEEDED(((FnXf)fv[9])(fac, g_rect, &id, &g_xf)) && g_xf) pw_d2d_patch_one_geom(g_xf);
    if (SUCCEEDED(((FnPath)fv[10])(fac, &g_path)) && g_path) pw_d2d_patch_one_geom(g_path);

    if (g_path) ((PW_ComUnk*)g_path)->lpVtbl->Release(g_path);
    if (g_xf) ((PW_ComUnk*)g_xf)->lpVtbl->Release(g_xf);
    if (g_grp) ((PW_ComUnk*)g_grp)->lpVtbl->Release(g_grp);
    if (g_ell) ((PW_ComUnk*)g_ell)->lpVtbl->Release(g_ell);
    if (g_rrect) ((PW_ComUnk*)g_rrect)->lpVtbl->Release(g_rrect);
    if (g_rect) ((PW_ComUnk*)g_rect)->lpVtbl->Release(g_rect);
}

static HRESULT WINAPI hook_D2D1CreateFactory(int ftype, const void* riid,
                                             const void* opts, void** out_fac) {
    HRESULT hr = g_real_D2D1CreateFactory
                     ? g_real_D2D1CreateFactory(ftype, riid, opts, out_fac)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_fac && *out_fac && (g_subsys_mask & PW_SUBSYS_GDI)) {
        pw_d2d_patch_geometries(*out_fac);
        pw_patch_vtable_slot(*out_fac, 13, (void*)hook_D2D1Factory_CreateWicRT,
                             (void**)&g_orig_D2D1Factory_CreateWicRT);
        static const PW_GUID* kFacIids[7] = {
            &kPW_IID_ID2D1Factory1, &kPW_IID_ID2D1Factory2, &kPW_IID_ID2D1Factory3,
            &kPW_IID_ID2D1Factory4, &kPW_IID_ID2D1Factory5, &kPW_IID_ID2D1Factory6,
            &kPW_IID_ID2D1Factory7
        };
        static const size_t kFacSlots[7] = {17, 27, 28, 29, 30, 31, 32};
        void* kFacHooks[7] = {
            (void*)hook_D2D1Factory0_CreateDev, (void*)hook_D2D1Factory1_CreateDev,
            (void*)hook_D2D1Factory2_CreateDev, (void*)hook_D2D1Factory3_CreateDev,
            (void*)hook_D2D1Factory4_CreateDev, (void*)hook_D2D1Factory5_CreateDev,
            (void*)hook_D2D1Factory6_CreateDev
        };
        PW_ComUnk* unk = (PW_ComUnk*)(*out_fac);
        for (int i = 0; i < 7; ++i) {
            void* sub = NULL;
            if (SUCCEEDED(unk->lpVtbl->QueryInterface(unk, kFacIids[i], &sub)) && sub) {
                pw_patch_vtable_slot(sub, kFacSlots[i], kFacHooks[i],
                                     (void**)&g_orig_D2D1FactoryN_CreateDev[i]);
                if (i == 0) {
                    pw_patch_vtable_slot(sub, 22, (void*)hook_D2D1Fac_RegEffStream,
                                         (void**)&g_orig_D2D1Fac_RegEffStream);
                    pw_patch_vtable_slot(sub, 23, (void*)hook_D2D1Fac_RegEffString,
                                         (void**)&g_orig_D2D1Fac_RegEffString);
                    pw_patch_vtable_slot(sub, 26, (void*)hook_D2D1Fac_GetEffectProps,
                                         (void**)&g_orig_D2D1Fac_GetEffectProps);
                }
                ((PW_ComUnk*)sub)->lpVtbl->Release(sub);
            }
        }
    }
    return hr;
}

static HRESULT WINAPI hook_D2D1CreateDevice(void* dxgi_dev, const void* props, void** out_dev) {
    if (dxgi_dev) pw_dxgi_patch_device(dxgi_dev);
    void* real_dxgi = pw_dxgi_unwrap_dev4(dxgi_dev);
    HRESULT hr = g_real_D2D1CreateDevice
                     ? g_real_D2D1CreateDevice(real_dxgi, props, out_dev)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_dev && *out_dev) pw_d2d_patch_device(*out_dev);
    return hr;
}

static HRESULT WINAPI hook_D2D1CreateDeviceContext(void* dxgi_surf, const void* props, void** out_dc) {
    HRESULT hr = g_real_D2D1CreateDeviceContext
                     ? g_real_D2D1CreateDeviceContext(dxgi_surf, props, out_dc)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_dc && *out_dc) pw_d2d_patch_dc(*out_dc);
    return hr;
}

/* --- 4C. DXGI 1.5 (IDXGIDevice4) & Composition SwapChain Translator (dxgi.dll / d3d11.dll) ---
 * 1) Wine 11.x implements IDXGIDevice3 but returns E_NOINTERFACE for IDXGIDevice4
 *    ({95b4f95f-d8da-4ca4-9ee6-3b76d5968a10}), breaking Paint.NET 5.2+ Direct2DControlImpl.
 *    Wrap IDXGIDevice3 to expose IDXGIDevice4 (OfferResources1 / ReclaimResources1).
 * 2) Wine 11.x IDXGIFactory2::CreateSwapChainForComposition returns E_NOTIMPL.
 *    Forward it cleanly to CreateSwapChainForHwnd using the last HWND registered
 *    via ICompositorDesktopInterop::CreateDesktopWindowTarget (with AlphaMode=0). */
static const PW_GUID kPW_IID_IDXGIFactory2 = {
    0x50c83a1cu, 0xe072u, 0x4c48u, {0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0}};
static const PW_GUID kPW_IID_IDXGIDevice = {
    0x54ec77fau, 0x1377u, 0x44e6u, {0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c}};
static const PW_GUID kPW_IID_IDXGIDevice3 = {
    0x6007896cu, 0x3244u, 0x4afdu, {0xbf, 0x18, 0xa6, 0xd3, 0xbe, 0xda, 0x50, 0x23}};
static const PW_GUID kPW_IID_IDXGIDevice4 = {
    0x95b4f95fu, 0xd8dau, 0x4ca4u, {0x9e, 0xe6, 0x3b, 0x76, 0xd5, 0x96, 0x8a, 0x10}};
static const PW_GUID kPW_IID_ID3D11Device = {
    0xdb6f6ddbu, 0xac77u, 0x4e88u, {0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40}};

typedef struct PW_DXGIDevice4 {
    const void* const* lpVtbl;
    LONG ref;
    void* inner; /* IDXGIDevice3* (or IDXGIDevice*) */
} PW_DXGIDevice4;

static const void* const g_pw_dxgidev4_vtbl[20];

static void* pw_dxgi_unwrap_dev4(void* p) {
    if (p && *(const void* const**)p == g_pw_dxgidev4_vtbl) {
        return ((PW_DXGIDevice4*)p)->inner;
    }
    return p;
}

static HRESULT WINAPI pw_dd4_QI(PW_DXGIDevice4* s, const void* riid, void** out) {
    if (!out) return E_POINTER;
    *out = NULL;
    if (pw_guid_eq(riid, &kPW_IID_IDXGIDevice4)) {
        *out = s;
        InterlockedIncrement(&s->ref);
        return S_OK;
    }
    if (!s->inner) return E_NOINTERFACE;
    return ((PW_ComUnk*)s->inner)->lpVtbl->QueryInterface(s->inner, riid, out);
}
static ULONG WINAPI pw_dd4_AddRef(PW_DXGIDevice4* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_dd4_Release(PW_DXGIDevice4* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->inner) ((PW_ComUnk*)s->inner)->lpVtbl->Release(s->inner);
        HeapFree(GetProcessHeap(), 0, s);
    }
    return r;
}
static HRESULT WINAPI pw_dd4_SetPrivData(PW_DXGIDevice4* s, const void* g, UINT sz, const void* d) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, UINT, const void*);
    return ((Fn)(*(void***)s->inner)[3])(s->inner, g, sz, d);
}
static HRESULT WINAPI pw_dd4_SetPrivIface(PW_DXGIDevice4* s, const void* g, const void* o) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, const void*);
    return ((Fn)(*(void***)s->inner)[4])(s->inner, g, o);
}
static HRESULT WINAPI pw_dd4_GetPrivData(PW_DXGIDevice4* s, const void* g, UINT* sz, void* d) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, UINT*, void*);
    return ((Fn)(*(void***)s->inner)[5])(s->inner, g, sz, d);
}
static HRESULT WINAPI pw_dd4_GetParent(PW_DXGIDevice4* s, const void* r, void** p) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, void**);
    return ((Fn)(*(void***)s->inner)[6])(s->inner, r, p);
}
static HRESULT WINAPI pw_dd4_GetAdapter(PW_DXGIDevice4* s, void** a) {
    typedef HRESULT(WINAPI* Fn)(void*, void**);
    return ((Fn)(*(void***)s->inner)[7])(s->inner, a);
}
static HRESULT WINAPI pw_dd4_CreateSurf(PW_DXGIDevice4* s, const void* desc, UINT cnt, UINT use,
                                        const void* sh, void** out) {
    typedef HRESULT(WINAPI* Fn)(void*, const void*, UINT, UINT, const void*, void**);
    return ((Fn)(*(void***)s->inner)[8])(s->inner, desc, cnt, use, sh, out);
}
static HRESULT WINAPI pw_dd4_QueryRes(PW_DXGIDevice4* s, void* const* res, void* out, UINT cnt) {
    typedef HRESULT(WINAPI* Fn)(void*, void* const*, void*, UINT);
    return ((Fn)(*(void***)s->inner)[9])(s->inner, res, out, cnt);
}
static HRESULT WINAPI pw_dd4_SetPrio(PW_DXGIDevice4* s, INT p) {
    typedef HRESULT(WINAPI* Fn)(void*, INT);
    return ((Fn)(*(void***)s->inner)[10])(s->inner, p);
}
static HRESULT WINAPI pw_dd4_GetPrio(PW_DXGIDevice4* s, INT* p) {
    typedef HRESULT(WINAPI* Fn)(void*, INT*);
    return ((Fn)(*(void***)s->inner)[11])(s->inner, p);
}
static HRESULT WINAPI pw_dd4_SetMaxLat(PW_DXGIDevice4* s, UINT m) {
    typedef HRESULT(WINAPI* Fn)(void*, UINT);
    return ((Fn)(*(void***)s->inner)[12])(s->inner, m);
}
static HRESULT WINAPI pw_dd4_GetMaxLat(PW_DXGIDevice4* s, UINT* m) {
    typedef HRESULT(WINAPI* Fn)(void*, UINT*);
    return ((Fn)(*(void***)s->inner)[13])(s->inner, m);
}
static HRESULT WINAPI pw_dd4_Offer(PW_DXGIDevice4* s, UINT cnt, void* const* res, UINT prio) {
    typedef HRESULT(WINAPI* Fn)(void*, UINT, void* const*, UINT);
    return ((Fn)(*(void***)s->inner)[14])(s->inner, cnt, res, prio);
}
static HRESULT WINAPI pw_dd4_Reclaim(PW_DXGIDevice4* s, UINT cnt, void* const* res, BOOL* disc) {
    typedef HRESULT(WINAPI* Fn)(void*, UINT, void* const*, BOOL*);
    return ((Fn)(*(void***)s->inner)[15])(s->inner, cnt, res, disc);
}
static HRESULT WINAPI pw_dd4_EnqueueEv(PW_DXGIDevice4* s, HANDLE ev) {
    typedef HRESULT(WINAPI* Fn)(void*, HANDLE);
    return ((Fn)(*(void***)s->inner)[16])(s->inner, ev);
}
static void WINAPI pw_dd4_Trim(PW_DXGIDevice4* s) {
    typedef void(WINAPI* Fn)(void*);
    ((Fn)(*(void***)s->inner)[17])(s->inner);
}
static HRESULT WINAPI pw_dd4_Offer1(PW_DXGIDevice4* s, UINT cnt, void* const* res,
                                    UINT prio, UINT flags) {
    (void)s; (void)cnt; (void)res; (void)prio; (void)flags;
    record_hit(3);
    return S_OK;
}
static HRESULT WINAPI pw_dd4_Reclaim1(PW_DXGIDevice4* s, UINT cnt, void* const* res,
                                      UINT* results) {
    (void)s; (void)res;
    if (results && cnt) memset(results, 0, cnt * sizeof(UINT)); /* DXGI_RECLAIM_RESOURCE_RESULT_OK */
    record_hit(3);
    return S_OK;
}

static const void* const g_pw_dxgidev4_vtbl[20] = {
    (const void*)pw_dd4_QI,           (const void*)pw_dd4_AddRef,      (const void*)pw_dd4_Release,
    (const void*)pw_dd4_SetPrivData,  (const void*)pw_dd4_SetPrivIface,(const void*)pw_dd4_GetPrivData,
    (const void*)pw_dd4_GetParent,    (const void*)pw_dd4_GetAdapter,  (const void*)pw_dd4_CreateSurf,
    (const void*)pw_dd4_QueryRes,     (const void*)pw_dd4_SetPrio,     (const void*)pw_dd4_GetPrio,
    (const void*)pw_dd4_SetMaxLat,    (const void*)pw_dd4_GetMaxLat,   (const void*)pw_dd4_Offer,
    (const void*)pw_dd4_Reclaim,      (const void*)pw_dd4_EnqueueEv,   (const void*)pw_dd4_Trim,
    (const void*)pw_dd4_Offer1,       (const void*)pw_dd4_Reclaim1
};

typedef HRESULT(WINAPI* PFN_ComQI)(void*, const void*, void**);
static PFN_ComQI g_orig_DXGIDev_QI = NULL;
static PFN_ComQI g_orig_D3D11Dev_QI = NULL;

static HRESULT pw_dxgi_dev4_qi_helper(void* self, PFN_ComQI orig_qi, const void* riid, void** out) {
    HRESULT hr = orig_qi ? orig_qi(self, riid, out) : E_NOINTERFACE;
    if (SUCCEEDED(hr)) return hr;
    if (!(g_subsys_mask & PW_SUBSYS_GDI) || !riid || !out) return hr;
    if (!pw_guid_eq(riid, &kPW_IID_IDXGIDevice4)) return hr;
    void* inner = NULL;
    if (!orig_qi || FAILED(orig_qi(self, &kPW_IID_IDXGIDevice3, &inner)) || !inner) {
        if (!orig_qi || FAILED(orig_qi(self, &kPW_IID_IDXGIDevice, &inner)) || !inner) return hr;
    }
    PW_DXGIDevice4* w = (PW_DXGIDevice4*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*w));
    if (!w) { ((PW_ComUnk*)inner)->lpVtbl->Release(inner); return E_OUTOFMEMORY; }
    w->lpVtbl = g_pw_dxgidev4_vtbl;
    w->ref = 1;
    w->inner = inner;
    *out = w;
    record_hit(3);
    return S_OK;
}

static HRESULT WINAPI hook_DXGIDev_QI(void* self, const void* riid, void** out) {
    return pw_dxgi_dev4_qi_helper(self, g_orig_DXGIDev_QI, riid, out);
}

static HRESULT WINAPI hook_D3D11Dev_QI(void* self, const void* riid, void** out) {
    return pw_dxgi_dev4_qi_helper(self, g_orig_D3D11Dev_QI, riid, out);
}

static void pw_dxgi_patch_device(void* dev) {
    if (!dev || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    if (*(const void* const**)dev == g_pw_dxgidev4_vtbl) dev = ((PW_DXGIDevice4*)dev)->inner;
    if (!dev) return;
    void* dxgid = NULL;
    if (SUCCEEDED(((PW_ComUnk*)dev)->lpVtbl->QueryInterface(dev, &kPW_IID_IDXGIDevice, &dxgid)) && dxgid) {
        pw_patch_vtable_slot(dxgid, 0, (void*)hook_DXGIDev_QI, (void**)&g_orig_DXGIDev_QI);
        ((PW_ComUnk*)dxgid)->lpVtbl->Release(dxgid);
    }
    void* d3d = NULL;
    if (SUCCEEDED(((PW_ComUnk*)dev)->lpVtbl->QueryInterface(dev, &kPW_IID_ID3D11Device, &d3d)) && d3d) {
        pw_patch_vtable_slot(d3d, 0, (void*)hook_D3D11Dev_QI, (void**)&g_orig_D3D11Dev_QI);
        ((PW_ComUnk*)d3d)->lpVtbl->Release(d3d);
    }
}

typedef HRESULT(WINAPI* PFN_D3D11CreateDevice)(void*, UINT, HMODULE, UINT, const UINT*, UINT,
                                               UINT, void**, UINT*, void**);
typedef HRESULT(WINAPI* PFN_D3D11CreateDevSC)(void*, UINT, HMODULE, UINT, const UINT*, UINT,
                                              UINT, const void*, void**, void**, UINT*, void**);
static PFN_D3D11CreateDevice g_real_D3D11CreateDevice = NULL;
static PFN_D3D11CreateDevSC g_real_D3D11CreateDevSC = NULL;

static HRESULT WINAPI hook_D3D11CreateDevice(void* adapter, UINT drv_type, HMODULE sw, UINT flags,
                                             const UINT* fl, UINT fl_cnt, UINT sdk_ver,
                                             void** out_dev, UINT* out_fl, void** out_ctx) {
    HRESULT hr = g_real_D3D11CreateDevice
                     ? g_real_D3D11CreateDevice(adapter, drv_type, sw, flags, fl, fl_cnt,
                                                sdk_ver, out_dev, out_fl, out_ctx)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_dev && *out_dev) pw_dxgi_patch_device(*out_dev);
    return hr;
}

static HRESULT WINAPI hook_D3D11CreateDevSC(void* adapter, UINT drv_type, HMODULE sw, UINT flags,
                                            const UINT* fl, UINT fl_cnt, UINT sdk_ver,
                                            const void* sc_desc, void** out_sc, void** out_dev,
                                            UINT* out_fl, void** out_ctx) {
    HRESULT hr = g_real_D3D11CreateDevSC
                     ? g_real_D3D11CreateDevSC(adapter, drv_type, sw, flags, fl, fl_cnt, sdk_ver,
                                               sc_desc, out_sc, out_dev, out_fl, out_ctx)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_dev && *out_dev) pw_dxgi_patch_device(*out_dev);
    return hr;
}

typedef HRESULT(WINAPI* PFN_CreateDXGIFactory1)(const void*, void**);
typedef HRESULT(WINAPI* PFN_CreateDXGIFactory2)(UINT, const void*, void**);
typedef HRESULT(WINAPI* PFN_DXGIFac2_CreateSCHwnd)(void*, void*, HWND, const void*, const void*, void*, void**);
typedef HRESULT(WINAPI* PFN_DXGIFac2_CreateSCComp)(void*, void*, const void*, void*, void**);

static PFN_CreateDXGIFactory1 g_real_CreateDXGIFactory1 = NULL;
static PFN_CreateDXGIFactory2 g_real_CreateDXGIFactory2 = NULL;
static PFN_DXGIFac2_CreateSCComp g_orig_DXGIFac2_CreateSCComp = NULL;

static HRESULT WINAPI hook_DXGIFac2_CreateSCComp(void* self, void* device, const void* pDesc,
                                                 void* restrict_out, void** out_sc) {
    void* real_dev = pw_dxgi_unwrap_dev4(device);
    HRESULT hr = g_orig_DXGIFac2_CreateSCComp
                     ? g_orig_DXGIFac2_CreateSCComp(self, real_dev, pDesc, restrict_out, out_sc)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) && out_sc && *out_sc) return hr;
    if (!(g_subsys_mask & PW_SUBSYS_GDI) || !pDesc || !out_sc) return hr;
    HWND target = g_pw_last_comp_hwnd;
    if (!target) return hr;
    void** vtbl = *(void***)self;
    PFN_DXGIFac2_CreateSCHwnd fn_hwnd = vtbl ? (PFN_DXGIFac2_CreateSCHwnd)vtbl[15] : NULL;
    if (!fn_hwnd) return hr;
    UINT32 d[12];
    memcpy(d, pDesc, sizeof(d));
    d[8] = 0;  /* DXGI_SCALING_STRETCH */
    d[10] = 0; /* DXGI_ALPHA_MODE_UNSPECIFIED */
    /* Strip DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT (0x40) if unsupported */
    hr = fn_hwnd(self, real_dev, target, d, NULL, restrict_out, out_sc);
    if (FAILED(hr) && d[9] >= 3) {
        /* Fallback swap effect: DXGI_SWAP_EFFECT_DISCARD (0) */
        d[9] = 0;
        d[11] &= ~0x40u;
        hr = fn_hwnd(self, real_dev, target, d, NULL, restrict_out, out_sc);
    }
    if (SUCCEEDED(hr)) record_hit(3);
    return hr;
}

static void pw_dxgi_patch_factory(void* fac) {
    if (!fac || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    void* fac2 = NULL;
    if (SUCCEEDED(((PW_ComUnk*)fac)->lpVtbl->QueryInterface(fac, &kPW_IID_IDXGIFactory2, &fac2)) && fac2) {
        pw_patch_vtable_slot(fac2, 24, (void*)hook_DXGIFac2_CreateSCComp,
                             (void**)&g_orig_DXGIFac2_CreateSCComp);
        ((PW_ComUnk*)fac2)->lpVtbl->Release(fac2);
    }
}

static HRESULT WINAPI hook_CreateDXGIFactory1(const void* riid, void** out_fac) {
    HRESULT hr = g_real_CreateDXGIFactory1 ? g_real_CreateDXGIFactory1(riid, out_fac) : E_FAIL;
    if (SUCCEEDED(hr) && out_fac && *out_fac) pw_dxgi_patch_factory(*out_fac);
    return hr;
}

static HRESULT WINAPI hook_CreateDXGIFactory2(UINT flags, const void* riid, void** out_fac) {
    HRESULT hr = g_real_CreateDXGIFactory2 ? g_real_CreateDXGIFactory2(flags, riid, out_fac) : E_FAIL;
    if (SUCCEEDED(hr) && out_fac && *out_fac) pw_dxgi_patch_factory(*out_fac);
    return hr;
}

static HRESULT WINAPI hook_DXGIDeclareAdapterRemovalSupport(void) {
    record_hit(3);
    return S_OK;
}

/* --- 4D. D3DCompiler Shader Reflection Translator (d3dcompiler_47.dll) ---
 * Wine 11.x / vkd3d ID3D11ShaderReflection::GetMinFeatureLevel (slot 19) is a stub
 * returning E_NOTIMPL, breaking ComputeSharp / Paint.NET 5.2+ D2D1 pixel shaders.
 * Compute the exact minimum D3D_FEATURE_LEVEL from ID3D11ShaderReflection::GetDesc().Version. */
typedef HRESULT(WINAPI* PFN_D3DReflect)(const void*, SIZE_T, const void*, void**);
typedef HRESULT(WINAPI* PFN_Refl_GetMinFL)(void*, UINT*);
static PFN_D3DReflect g_real_D3DReflect = NULL;
static PFN_Refl_GetMinFL g_orig_Refl_GetMinFL = NULL;

static HRESULT WINAPI hook_D3D11Refl_GetMinFL(void* self, UINT* out_fl) {
    HRESULT hr = g_orig_Refl_GetMinFL ? g_orig_Refl_GetMinFL(self, out_fl) : E_NOTIMPL;
    if (SUCCEEDED(hr)) return hr;
    if (!out_fl) return E_POINTER;
    UINT fl = 0xa000u; /* D3D_FEATURE_LEVEL_10_0 default */
    if (self) {
        void** vtbl = *(void***)self;
        if (vtbl && vtbl[3]) {
            typedef HRESULT(WINAPI* PFN_GetDesc)(void*, void*);
            BYTE desc_buf[256];
            memset(desc_buf, 0, sizeof(desc_buf));
            if (SUCCEEDED(((PFN_GetDesc)vtbl[3])(self, desc_buf))) {
                UINT ver = 0;
                memcpy(&ver, desc_buf, sizeof(ver));
                UINT major = (ver >> 4) & 0xFu;
                UINT minor = ver & 0xFu;
                if (major >= 5) fl = 0xb000u;                   /* D3D_FEATURE_LEVEL_11_0 */
                else if (major == 4 && minor >= 1) fl = 0xa100u;/* D3D_FEATURE_LEVEL_10_1 */
                else if (major == 4) fl = 0xa000u;              /* D3D_FEATURE_LEVEL_10_0 */
                else if (major >= 1) fl = 0x9100u;              /* D3D_FEATURE_LEVEL_9_1 */
            }
        }
    }
    *out_fl = fl;
    record_hit(3);
    return S_OK;
}

static HRESULT WINAPI hook_D3DReflect(const void* data, SIZE_T sz, const void* riid, void** out_refl) {
    HRESULT hr = g_real_D3DReflect ? g_real_D3DReflect(data, sz, riid, out_refl) : E_FAIL;
    if (SUCCEEDED(hr) && out_refl && *out_refl && (g_subsys_mask & PW_SUBSYS_GDI)) {
        pw_patch_vtable_slot(*out_refl, 19, (void*)hook_D3D11Refl_GetMinFL,
                             (void**)&g_orig_Refl_GetMinFL);
    }
    return hr;
}

/* IWICColorContext sRGB Exif fallback COM object */
typedef struct PW_WICColorCtx PW_WICColorCtx;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_WICColorCtx*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_WICColorCtx*);
    ULONG(WINAPI* Release)(PW_WICColorCtx*);
    HRESULT(WINAPI* InitializeFromFilename)(PW_WICColorCtx*, LPCWSTR);
    HRESULT(WINAPI* InitializeFromMemory)(PW_WICColorCtx*, const BYTE*, UINT);
    HRESULT(WINAPI* InitializeFromExifColorSpace)(PW_WICColorCtx*, UINT);
    HRESULT(WINAPI* GetType)(PW_WICColorCtx*, UINT*);
    HRESULT(WINAPI* GetProfileBytes)(PW_WICColorCtx*, UINT, BYTE*, UINT*);
    HRESULT(WINAPI* GetExifColorSpace)(PW_WICColorCtx*, UINT*);
} PW_WICColorCtxVtbl;

struct PW_WICColorCtx {
    const PW_WICColorCtxVtbl* lpVtbl;
    LONG ref;
    UINT type;       /* 2=WICColorContextExifColorSpace, 1=WICColorContextProfile */
    UINT exif_space; /* 1=sRGB */
    BYTE* profile;
    UINT profile_size;
};

static ULONG WINAPI pw_wiccc_AddRef(PW_WICColorCtx* s) { return (ULONG)InterlockedIncrement(&s->ref); }
static ULONG WINAPI pw_wiccc_Release(PW_WICColorCtx* s) {
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (r == 0) {
        if (s->profile) free(s->profile);
        free(s);
    }
    return r;
}
static HRESULT WINAPI pw_wiccc_QueryInterface(PW_WICColorCtx* s, const void* riid, void** ppv) {
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_IWICColorContext)) {
        *ppv = s; pw_wiccc_AddRef(s); return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI pw_wiccc_InitFile(PW_WICColorCtx* s, LPCWSTR fn) {
    (void)fn; s->type = 2; s->exif_space = 1; return S_OK;
}
static HRESULT WINAPI pw_wiccc_InitMem(PW_WICColorCtx* s, const BYTE* buf, UINT cb) {
    if (!buf || cb == 0 || cb > 4u * 1024u * 1024u) return E_INVALIDARG;
    BYTE* copy = (BYTE*)malloc(cb);
    if (!copy) return E_OUTOFMEMORY;
    memcpy(copy, buf, cb);
    if (s->profile) free(s->profile);
    s->profile = copy;
    s->profile_size = cb;
    s->type = 1;
    return S_OK;
}
static HRESULT WINAPI pw_wiccc_InitExif(PW_WICColorCtx* s, UINT val) {
    s->type = 2; s->exif_space = val ? val : 1; return S_OK;
}
static HRESULT WINAPI pw_wiccc_GetType(PW_WICColorCtx* s, UINT* pType) {
    if (!pType) return E_POINTER;
    *pType = s->type;
    return S_OK;
}
static HRESULT WINAPI pw_wiccc_GetProfileBytes(PW_WICColorCtx* s, UINT cb, BYTE* buf, UINT* actual) {
    if (!actual) return E_POINTER;
    *actual = s->profile_size;
    if (buf && s->profile && s->profile_size > 0) {
        if (cb < s->profile_size) return (HRESULT)0x88982F0CL; /* WINCODEC_ERR_INSUFFICIENTBUFFER */
        memcpy(buf, s->profile, s->profile_size);
    }
    return S_OK;
}
static HRESULT WINAPI pw_wiccc_GetExifColorSpace(PW_WICColorCtx* s, UINT* pVal) {
    if (!pVal) return E_POINTER;
    *pVal = s->exif_space;
    return S_OK;
}
static const PW_WICColorCtxVtbl g_pw_wiccc_vtbl = {
    pw_wiccc_QueryInterface, pw_wiccc_AddRef, pw_wiccc_Release,
    pw_wiccc_InitFile, pw_wiccc_InitMem, pw_wiccc_InitExif,
    pw_wiccc_GetType, pw_wiccc_GetProfileBytes, pw_wiccc_GetExifColorSpace
};

typedef HRESULT(WINAPI* PFN_WICFactory_CreateComponentInfo)(void*, const void*, void**);
typedef HRESULT(WINAPI* PFN_WICPixelFormatInfo_GetColorContext)(void*, void**);
static PFN_WICFactory_CreateComponentInfo g_orig_WIC_CreateComponentInfo = NULL;
static PFN_WICPixelFormatInfo_GetColorContext g_orig_WIC_PfiGetColorContext = NULL;

static HRESULT WINAPI hook_WIC_PfiGetColorContext(void* self, void** out_cc) {
    if (!out_cc) return E_POINTER;
    HRESULT hr = g_orig_WIC_PfiGetColorContext
                     ? g_orig_WIC_PfiGetColorContext(self, out_cc)
                     : E_NOTIMPL;
    if (SUCCEEDED(hr) && *out_cc) return hr;
    if (!(g_subsys_mask & PW_SUBSYS_GDI)) return hr;
    record_hit(3);
    PW_WICColorCtx* cc = (PW_WICColorCtx*)calloc(1, sizeof(PW_WICColorCtx));
    if (!cc) return E_OUTOFMEMORY;
    cc->lpVtbl = &g_pw_wiccc_vtbl;
    cc->ref = 1;
    cc->type = 2;       /* WICColorContextExifColorSpace */
    cc->exif_space = 1; /* sRGB */
    *out_cc = cc;
    return S_OK;
}

static HRESULT WINAPI hook_WIC_CreateComponentInfo(void* self, const void* clsid, void** out_info) {
    HRESULT hr = g_orig_WIC_CreateComponentInfo
                     ? g_orig_WIC_CreateComponentInfo(self, clsid, out_info)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_info && *out_info && (g_subsys_mask & PW_SUBSYS_GDI)) {
        PW_ComUnk* unk = (PW_ComUnk*)(*out_info);
        void* pfi = NULL;
        if (SUCCEEDED(unk->lpVtbl->QueryInterface(unk, &kPW_IID_IWICPixelFormatInfo, &pfi)) && pfi) {
            pw_patch_vtable_slot(pfi, 12, (void*)hook_WIC_PfiGetColorContext,
                                 (void**)&g_orig_WIC_PfiGetColorContext);
            ((PW_ComUnk*)pfi)->lpVtbl->Release(pfi);
        }
    }
    return hr;
}

static void pw_wic_maybe_patch_factory(const void* rclsid, void* factory_obj) {
    if (!rclsid || !factory_obj) return;
    if (pw_guid_eq(rclsid, &kPW_CLSID_WICImagingFactory) ||
        pw_guid_eq(rclsid, &kPW_CLSID_WICImagingFactory2)) {
        pw_patch_vtable_slot(factory_obj, 6, (void*)hook_WIC_CreateComponentInfo,
                             (void**)&g_orig_WIC_CreateComponentInfo);
    }
}

/* ===========================================================================
 * SUBSYSTEM 5: AppModel / MSIX Package Identity & AppPolicy (kernelbase/kernel32)
 * =========================================================================== */
#define PW_APPMODEL_ERROR_NO_PACKAGE 15700L

static LONG WINAPI hook_GetCurrentPackageFullName(UINT32* len, PWSTR out_name) {
    if (!len) return ERROR_INVALID_PARAMETER;
    record_hit(4);
    WCHAR fam[256] = {0};
    DWORD n = GetEnvironmentVariableW(L"PLUGWINE_PACKAGE_FULLNAME", fam, 256);
    if (n > 0 && n < 256) {
        UINT32 need = (UINT32)n + 1;
        if (*len < need || !out_name) { *len = need; return ERROR_INSUFFICIENT_BUFFER; }
        memcpy(out_name, fam, need * sizeof(WCHAR));
        *len = need;
        return ERROR_SUCCESS;
    }
    *len = 0;
    return PW_APPMODEL_ERROR_NO_PACKAGE;
}

static LONG WINAPI hook_GetCurrentPackageFamilyName(UINT32* len, PWSTR out_name) {
    if (!len) return ERROR_INVALID_PARAMETER;
    record_hit(4);
    WCHAR fam[256] = {0};
    DWORD n = GetEnvironmentVariableW(L"PLUGWINE_PACKAGE_FAMILY", fam, 256);
    if (n > 0 && n < 256) {
        UINT32 need = (UINT32)n + 1;
        if (*len < need || !out_name) { *len = need; return ERROR_INSUFFICIENT_BUFFER; }
        memcpy(out_name, fam, need * sizeof(WCHAR));
        *len = need;
        return ERROR_SUCCESS;
    }
    *len = 0;
    return PW_APPMODEL_ERROR_NO_PACKAGE;
}

static LONG WINAPI hook_GetCurrentPackageId(UINT32* buf_len, BYTE* buf) {
    (void)buf;
    if (!buf_len) return ERROR_INVALID_PARAMETER;
    record_hit(4);
    *buf_len = 0;
    return PW_APPMODEL_ERROR_NO_PACKAGE;
}

static LONG WINAPI hook_GetPackagesByPackageFamily(LPCWSTR family, UINT32* count,
                                                   PWSTR* names, UINT32* buf_len,
                                                   WCHAR* buffer) {
    (void)family; (void)names; (void)buffer;
    record_hit(4);
    if (count) *count = 0;
    if (buf_len) *buf_len = 0;
    return ERROR_SUCCESS;
}

static LONG WINAPI hook_AppPolicyGetProcessTerminationMethod(HANDLE tok, int* policy) {
    (void)tok;
    if (!policy) return ERROR_INVALID_PARAMETER;
    record_hit(4);
    *policy = 0; /* AppPolicyProcessTerminationMethod_ExitProcess */
    return ERROR_SUCCESS;
}

static LONG WINAPI hook_AppPolicyGetThreadInitializationType(HANDLE tok, int* policy) {
    (void)tok;
    if (!policy) return ERROR_INVALID_PARAMETER;
    record_hit(4);
    *policy = 0; /* AppPolicyThreadInitializationType_None */
    return ERROR_SUCCESS;
}

/* ===========================================================================
 * SUBSYSTEM 6: Terminal Services / Session Translator (wtsapi32, kernel32)
 * =========================================================================== */
typedef HANDLE(WINAPI* PFN_WTSOpenServerW)(LPWSTR);
typedef HANDLE(WINAPI* PFN_WTSOpenServerA)(LPSTR);
typedef BOOL(WINAPI* PFN_WTSQuerySessionInformationW)(HANDLE, DWORD, int, LPWSTR*, DWORD*);
typedef void(WINAPI* PFN_WTSFreeMemory)(PVOID);

static PFN_WTSOpenServerW g_real_WTSOpenServerW = NULL;
static PFN_WTSOpenServerA g_real_WTSOpenServerA = NULL;
static PFN_WTSQuerySessionInformationW g_real_WTSQuerySessionInformationW = NULL;
static PFN_WTSFreeMemory g_real_WTSFreeMemory = NULL;

/* Small tracking table for buffers we synthesized so WTSFreeMemory frees them safely */
#define PW_WTS_ALLOC_MAX 64
static void* g_wts_allocs[PW_WTS_ALLOC_MAX];

static void* pw_wts_alloc(size_t sz) {
    void* p = calloc(1, sz);
    if (!p) return NULL;
    EnterCriticalSection(&g_subsys_lock);
    for (int i = 0; i < PW_WTS_ALLOC_MAX; ++i) {
        if (!g_wts_allocs[i]) { g_wts_allocs[i] = p; break; }
    }
    LeaveCriticalSection(&g_subsys_lock);
    return p;
}

static DWORD WINAPI hook_WTSGetActiveConsoleSessionId(void) {
    record_hit(5);
    return 1u;
}

static HANDLE WINAPI hook_WTSOpenServerW(LPWSTR server) {
    if (g_real_WTSOpenServerW) {
        HANDLE h = g_real_WTSOpenServerW(server);
        if (h) return h;
    }
    record_hit(5);
    return NULL; /* WTS_CURRENT_SERVER_HANDLE */
}

static HANDLE WINAPI hook_WTSOpenServerA(LPSTR server) {
    if (g_real_WTSOpenServerA) {
        HANDLE h = g_real_WTSOpenServerA(server);
        if (h) return h;
    }
    record_hit(5);
    return NULL;
}

static BOOL WINAPI hook_WTSQuerySessionInformationW(HANDLE hServer, DWORD sessionId,
                                                     int infoClass, LPWSTR* ppBuffer,
                                                     DWORD* pBytesReturned) {
    if (g_real_WTSQuerySessionInformationW) {
        if (g_real_WTSQuerySessionInformationW(hServer, sessionId, infoClass, ppBuffer, pBytesReturned))
            return TRUE;
    }
    if (!ppBuffer || !pBytesReturned || !(g_subsys_mask & PW_SUBSYS_WTS)) return FALSE;
    record_hit(5);
    switch (infoClass) {
        case 4: /* WTSSessionId */ {
            DWORD* p = (DWORD*)pw_wts_alloc(sizeof(DWORD));
            if (!p) return FALSE;
            *p = 1u;
            *ppBuffer = (LPWSTR)p;
            *pBytesReturned = sizeof(DWORD);
            return TRUE;
        }
        case 5: /* WTSUserName */ {
            WCHAR user[128] = L"user";
            DWORD n = GetEnvironmentVariableW(L"USERNAME", user, 128);
            if (n == 0 || n >= 128) wcscpy(user, L"user");
            size_t bytes = (wcslen(user) + 1) * sizeof(WCHAR);
            WCHAR* p = (WCHAR*)pw_wts_alloc(bytes);
            if (!p) return FALSE;
            memcpy(p, user, bytes);
            *ppBuffer = p;
            *pBytesReturned = (DWORD)bytes;
            return TRUE;
        }
        case 6: /* WTSWinStationName */ {
            const WCHAR* ws = L"Console";
            size_t bytes = (wcslen(ws) + 1) * sizeof(WCHAR);
            WCHAR* p = (WCHAR*)pw_wts_alloc(bytes);
            if (!p) return FALSE;
            memcpy(p, ws, bytes);
            *ppBuffer = p;
            *pBytesReturned = (DWORD)bytes;
            return TRUE;
        }
        case 8: /* WTSConnectState */ {
            int* p = (int*)pw_wts_alloc(sizeof(int));
            if (!p) return FALSE;
            *p = 0; /* WTSActive */
            *ppBuffer = (LPWSTR)p;
            *pBytesReturned = sizeof(int);
            return TRUE;
        }
        case 16: /* WTSClientProtocolType */ {
            USHORT* p = (USHORT*)pw_wts_alloc(sizeof(USHORT));
            if (!p) return FALSE;
            *p = 0; /* Console */
            *ppBuffer = (LPWSTR)p;
            *pBytesReturned = sizeof(USHORT);
            return TRUE;
        }
        case 29: /* WTSIsRemoteSession */ {
            BOOLEAN* p = (BOOLEAN*)pw_wts_alloc(sizeof(BOOLEAN));
            if (!p) return FALSE;
            *p = FALSE;
            *ppBuffer = (LPWSTR)p;
            *pBytesReturned = sizeof(BOOLEAN);
            return TRUE;
        }
        default:
            return FALSE;
    }
}

static void WINAPI hook_WTSFreeMemory(PVOID p) {
    if (!p) return;
    int ours = 0;
    EnterCriticalSection(&g_subsys_lock);
    for (int i = 0; i < PW_WTS_ALLOC_MAX; ++i) {
        if (g_wts_allocs[i] == p) {
            g_wts_allocs[i] = NULL;
            ours = 1;
            break;
        }
    }
    LeaveCriticalSection(&g_subsys_lock);
    if (ours) { free(p); return; }
    if (g_real_WTSFreeMemory) g_real_WTSFreeMemory(p);
}

/* ===========================================================================
 * SUBSYSTEM 7: Edge WebView2 GDI Presentation Bridge (WebView2Loader.dll)
 *
 * Fixes Wine's blank/transparent embedded WebView2 bug (Wine #53953/#55479):
 * Chromium renders the full page in memory (ICoreWebView2::CapturePreview works
 * 100%), but its cross-process WS_CHILD Chrome_WidgetWin_1 / Intermediate D3D
 * Window gets clipped to vis=(0,0)-(0,0) under winex11.drv.
 *
 * This translator transparently intercepts CreateCoreWebView2Environment(WithOptions),
 * hooks CreateCoreWebView2Controller on the environment, subclasses parent_hwnd,
 * hides any black Intermediate D3D Window, captures live in-memory PNG frames via
 * CreateStreamOnHGlobal + CapturePreview + gdiplus.dll, and BitBlts them directly
 * into the WebView2 bounds rect on parent_hwnd — while Chrome_RenderWidgetHostHWND
 * stays transparent and handles all mouse clicks, scrolling, and keyboard input!
 * =========================================================================== */
typedef struct PW_IUnknown PW_IUnknown;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
} PW_IUnknownVtbl;
struct PW_IUnknown { const PW_IUnknownVtbl* lpVtbl; };

typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* Read)(void*, void*, ULONG, ULONG*);
    HRESULT(WINAPI* Write)(void*, const void*, ULONG, ULONG*);
    HRESULT(WINAPI* Seek)(void*, LARGE_INTEGER, DWORD, ULARGE_INTEGER*);
} PW_IStreamVtbl;
typedef struct { const PW_IStreamVtbl* lpVtbl; } PW_IStream;

typedef struct PW_ICoreWebView2 PW_ICoreWebView2;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    void* slot3_get_Settings;                                                /* slot 3 */
    HRESULT(WINAPI* get_Source)(PW_ICoreWebView2*, LPWSTR*);                 /* slot 4 */
    HRESULT(WINAPI* Navigate)(PW_ICoreWebView2*, LPCWSTR);                   /* slot 5 */
    void* slot[24];                                                          /* slots 6..29 */
    HRESULT(WINAPI* CapturePreview)(PW_ICoreWebView2*, int, void*, void*);   /* slot 30 */
} PW_ICoreWebView2Vtbl;
struct PW_ICoreWebView2 { const PW_ICoreWebView2Vtbl* lpVtbl; };

typedef struct PW_ICoreWebView2Controller PW_ICoreWebView2Controller;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* get_IsVisible)(PW_ICoreWebView2Controller*, BOOL*);  /* slot 3 */
    HRESULT(WINAPI* put_IsVisible)(PW_ICoreWebView2Controller*, BOOL);   /* slot 4 */
    HRESULT(WINAPI* get_Bounds)(PW_ICoreWebView2Controller*, RECT*);     /* slot 5 */
    HRESULT(WINAPI* put_Bounds)(PW_ICoreWebView2Controller*, RECT);      /* slot 6 */
    void* slot[18]; /* slots 7..24 */
    HRESULT(WINAPI* get_CoreWebView2)(PW_ICoreWebView2Controller*, PW_ICoreWebView2**); /* slot 25 */
} PW_ICoreWebView2ControllerVtbl;
struct PW_ICoreWebView2Controller { const PW_ICoreWebView2ControllerVtbl* lpVtbl; };

typedef struct PW_ICoreWebView2Env PW_ICoreWebView2Env;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* CreateCoreWebView2Controller)(PW_ICoreWebView2Env*, HWND, void*);
    HRESULT(WINAPI* CreateWebResourceResponse)(PW_ICoreWebView2Env*, void*, int, LPCWSTR, LPCWSTR, void**);
    HRESULT(WINAPI* get_BrowserVersionString)(PW_ICoreWebView2Env*, LPWSTR*);
    HRESULT(WINAPI* add_NewBrowserVersionAvailable)(PW_ICoreWebView2Env*, void*, int64_t*);
    HRESULT(WINAPI* remove_NewBrowserVersionAvailable)(PW_ICoreWebView2Env*, int64_t);
} PW_ICoreWebView2EnvVtbl;
struct PW_ICoreWebView2Env { const PW_ICoreWebView2EnvVtbl* lpVtbl; };

typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* Invoke)(void*, HRESULT, void*);
} PW_Wv2HandlerVtbl;
typedef struct { const PW_Wv2HandlerVtbl* lpVtbl; } PW_Wv2Handler;

typedef HRESULT(WINAPI* PFN_CreateWV2EnvWithOpts)(LPCWSTR, LPCWSTR, void*, void*);
typedef HRESULT(WINAPI* PFN_CreateWV2Env)(void*);
typedef HRESULT(WINAPI* PFN_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void**);
typedef struct { UINT32 ver; void* dbg; BOOL no_bg; BOOL no_ext; } PW_GdipInput;
typedef int(WINAPI* PFN_GdiplusStartup)(ULONG_PTR*, const PW_GdipInput*, void*);
typedef int(WINAPI* PFN_GdipCreateBitmapFromStream)(void*, void**);
typedef int(WINAPI* PFN_GdipCreateHBITMAPFromBitmap)(void*, HBITMAP*, DWORD);
typedef int(WINAPI* PFN_GdipDisposeImage)(void*);

typedef HDC(WINAPI* PFN_GetDC)(HWND);
typedef HDC(WINAPI* PFN_GetDCEx)(HWND, HRGN, DWORD);
typedef int(WINAPI* PFN_ReleaseDC)(HWND, HDC);
typedef BOOL(WINAPI* PFN_GetClientRect)(HWND, LPRECT);
typedef BOOL(WINAPI* PFN_IsWindowVisible)(HWND);
typedef UINT_PTR(WINAPI* PFN_SetTimer)(HWND, UINT_PTR, UINT, TIMERPROC);
typedef BOOL(WINAPI* PFN_KillTimer)(HWND, UINT_PTR);
typedef LONG_PTR(WINAPI* PFN_SetWindowLongPtrW)(HWND, int, LONG_PTR);
typedef LRESULT(WINAPI* PFN_CallWindowProcW)(WNDPROC, HWND, UINT, WPARAM, LPARAM);
typedef BOOL(WINAPI* PFN_EnumChildWindows)(HWND, WNDENUMPROC, LPARAM);
typedef int(WINAPI* PFN_GetClassNameW)(HWND, LPWSTR, int);
typedef BOOL(WINAPI* PFN_ShowWindow)(HWND, int);
typedef BOOL(WINAPI* PFN_InvalidateRect)(HWND, const RECT*, BOOL);
typedef HDC(WINAPI* PFN_CreateCompatibleDC)(HDC);
typedef BOOL(WINAPI* PFN_DeleteDC)(HDC);
typedef HGDIOBJ(WINAPI* PFN_SelectObject)(HDC, HGDIOBJ);
typedef BOOL(WINAPI* PFN_DeleteObject)(HGDIOBJ);
typedef int(WINAPI* PFN_GetObjectW)(HANDLE, int, LPVOID);
typedef BOOL(WINAPI* PFN_BitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);

static PFN_CreateWV2EnvWithOpts g_real_CreateWV2EnvWithOpts = NULL;
static PFN_CreateWV2Env g_real_CreateWV2Env = NULL;
static PFN_CreateStreamOnHGlobal g_real_CreateStreamOnHGlobal = NULL;
static PFN_GdiplusStartup g_gp_Startup = NULL;
static PFN_GdipCreateBitmapFromStream g_gp_CreateBitmapFromStream = NULL;
static PFN_GdipCreateHBITMAPFromBitmap g_gp_CreateHBITMAPFromBitmap = NULL;
static PFN_GdipDisposeImage g_gp_DisposeImage = NULL;
static ULONG_PTR g_gp_token = 0;
static int g_gp_inited = 0;
static int g_wv2_debug = -1;

static int pw_wv2_dbg_on(void) {
    if (g_wv2_debug < 0) {
        char buf[16] = {0};
        DWORD n = GetEnvironmentVariableA("PLUGWINE_WV2_DEBUG", buf, sizeof(buf));
        g_wv2_debug = (n > 0 && buf[0] != '0') ? 1 : 0;
    }
    return g_wv2_debug;
}

static PFN_GetDC g_u32_GetDC = NULL;
static PFN_GetDCEx g_u32_GetDCEx = NULL;
static PFN_ReleaseDC g_u32_ReleaseDC = NULL;
static PFN_GetClientRect g_u32_GetClientRect = NULL;
static PFN_IsWindowVisible g_u32_IsWindowVisible = NULL;
static PFN_SetTimer g_u32_SetTimer = NULL;
static PFN_KillTimer g_u32_KillTimer = NULL;
static PFN_SetWindowLongPtrW g_u32_SetWindowLongPtrW = NULL;
static PFN_CallWindowProcW g_u32_CallWindowProcW = NULL;
static PFN_EnumChildWindows g_u32_EnumChildWindows = NULL;
static PFN_GetClassNameW g_u32_GetClassNameW = NULL;
static PFN_ShowWindow g_u32_ShowWindow = NULL;
static PFN_InvalidateRect g_u32_InvalidateRect = NULL;

static PFN_CreateCompatibleDC g_gdi_CreateCompatibleDC = NULL;
static PFN_DeleteDC g_gdi_DeleteDC = NULL;
static PFN_SelectObject g_gdi_SelectObject = NULL;
static PFN_DeleteObject g_gdi_DeleteObject = NULL;
static PFN_GetObjectW g_gdi_GetObjectW = NULL;
static PFN_BitBlt g_gdi_BitBlt = NULL;

#define PW_WV2_TIMER_ID 0x50575632u
#define PW_WV2_MAX_SLOTS 16

typedef struct {
    int used;
    HWND hwnd;
    WNDPROC orig_proc;
    PW_ICoreWebView2Controller* ctrl;
    PW_ICoreWebView2* wv;
    PW_ICoreWebView2* prev_wv;
    int prev_ticks;
    HBITMAP bmp;
    int bmp_w;
    int bmp_h;
    RECT bounds;
    int capturing;
    int frame_count;
} PW_Wv2Slot;

static PW_Wv2Slot g_wv2_slots[PW_WV2_MAX_SLOTS];

static void pw_wv2_ensure_gdiplus(void) {
    if (g_gp_inited) return;
    g_gp_inited = 1;
    HMODULE ole = GetModuleHandleA("ole32.dll");
    if (!ole) ole = LoadLibraryA("ole32.dll");
    if (ole && !g_real_CreateStreamOnHGlobal)
        g_real_CreateStreamOnHGlobal = (PFN_CreateStreamOnHGlobal)(void*)raw_proc(ole, "CreateStreamOnHGlobal");
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    if (gp) {
        g_gp_Startup = (PFN_GdiplusStartup)(void*)raw_proc(gp, "GdiplusStartup");
        g_gp_CreateBitmapFromStream = (PFN_GdipCreateBitmapFromStream)(void*)raw_proc(gp, "GdipCreateBitmapFromStream");
        g_gp_CreateHBITMAPFromBitmap = (PFN_GdipCreateHBITMAPFromBitmap)(void*)raw_proc(gp, "GdipCreateHBITMAPFromBitmap");
        g_gp_DisposeImage = (PFN_GdipDisposeImage)(void*)raw_proc(gp, "GdipDisposeImage");
        if (g_gp_Startup) {
            PW_GdipInput in = {1, NULL, FALSE, FALSE};
            g_gp_Startup(&g_gp_token, &in, NULL);
        }
    }
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (u32) {
        g_u32_GetDC = (PFN_GetDC)(void*)raw_proc(u32, "GetDC");
        g_u32_GetDCEx = (PFN_GetDCEx)(void*)raw_proc(u32, "GetDCEx");
        g_u32_ReleaseDC = (PFN_ReleaseDC)(void*)raw_proc(u32, "ReleaseDC");
        g_u32_GetClientRect = (PFN_GetClientRect)(void*)raw_proc(u32, "GetClientRect");
        g_u32_IsWindowVisible = (PFN_IsWindowVisible)(void*)raw_proc(u32, "IsWindowVisible");
        g_u32_SetTimer = (PFN_SetTimer)(void*)raw_proc(u32, "SetTimer");
        g_u32_KillTimer = (PFN_KillTimer)(void*)raw_proc(u32, "KillTimer");
        g_u32_SetWindowLongPtrW = (PFN_SetWindowLongPtrW)(void*)raw_proc(u32, "SetWindowLongPtrW");
        if (!g_u32_SetWindowLongPtrW)
            g_u32_SetWindowLongPtrW = (PFN_SetWindowLongPtrW)(void*)raw_proc(u32, "SetWindowLongW");
        g_u32_CallWindowProcW = (PFN_CallWindowProcW)(void*)raw_proc(u32, "CallWindowProcW");
        g_u32_EnumChildWindows = (PFN_EnumChildWindows)(void*)raw_proc(u32, "EnumChildWindows");
        g_u32_GetClassNameW = (PFN_GetClassNameW)(void*)raw_proc(u32, "GetClassNameW");
        g_u32_ShowWindow = (PFN_ShowWindow)(void*)raw_proc(u32, "ShowWindow");
        g_u32_InvalidateRect = (PFN_InvalidateRect)(void*)raw_proc(u32, "InvalidateRect");
    }
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (gdi) {
        g_gdi_CreateCompatibleDC = (PFN_CreateCompatibleDC)(void*)raw_proc(gdi, "CreateCompatibleDC");
        g_gdi_DeleteDC = (PFN_DeleteDC)(void*)raw_proc(gdi, "DeleteDC");
        g_gdi_SelectObject = (PFN_SelectObject)(void*)raw_proc(gdi, "SelectObject");
        g_gdi_DeleteObject = (PFN_DeleteObject)(void*)raw_proc(gdi, "DeleteObject");
        g_gdi_GetObjectW = (PFN_GetObjectW)(void*)raw_proc(gdi, "GetObjectW");
        g_gdi_BitBlt = (PFN_BitBlt)(void*)raw_proc(gdi, "BitBlt");
    }
}

static BOOL CALLBACK pw_wv2_hide_d3d_cb(HWND h, LPARAM lp) {
    (void)lp;
    if (!g_u32_GetClassNameW || !g_u32_ShowWindow) return TRUE;
    WCHAR cls[96] = {0};
    g_u32_GetClassNameW(h, cls, 95);
    if (wcscmp(cls, L"Intermediate D3D Window") == 0)
        g_u32_ShowWindow(h, SW_HIDE);
    return TRUE;
}

static PW_Wv2Slot* pw_wv2_find_slot(HWND hwnd) {
    for (int i = 0; i < PW_WV2_MAX_SLOTS; ++i) {
        if (g_wv2_slots[i].used && g_wv2_slots[i].hwnd == hwnd) return &g_wv2_slots[i];
    }
    return NULL;
}

static void pw_wv2_blit_slot(PW_Wv2Slot* s) {
    if (!s || !s->used || !s->bmp || !s->hwnd) return;
    if ((!g_u32_GetDCEx && !g_u32_GetDC) || !g_u32_ReleaseDC || !g_gdi_CreateCompatibleDC ||
        !g_gdi_SelectObject || !g_gdi_BitBlt || !g_gdi_DeleteDC) return;
    int bw = s->bounds.right - s->bounds.left;
    int bh = s->bounds.bottom - s->bounds.top;
    int w = (bw > 0 && bw < s->bmp_w) ? bw : s->bmp_w;
    int h = (bh > 0 && bh < s->bmp_h) ? bh : s->bmp_h;
    if (w <= 0 || h <= 0) return;
    /* Use GetDCEx WITHOUT DCX_CLIPCHILDREN so hosts with WS_CLIPCHILDREN
     * (such as MFC CView / CWnd in SOLIDWORKS IM) still paint into the child
     * Chrome_WidgetWin_0 area instead of clipping all pixels away. */
    HDC hdc = g_u32_GetDCEx
                  ? g_u32_GetDCEx(s->hwnd, NULL, DCX_CACHE | DCX_CLIPSIBLINGS)
                  : g_u32_GetDC(s->hwnd);
    if (!hdc) return;
    HDC mem = g_gdi_CreateCompatibleDC(hdc);
    if (mem) {
        HGDIOBJ old = g_gdi_SelectObject(mem, s->bmp);
        BOOL ok = g_gdi_BitBlt(hdc, s->bounds.left, s->bounds.top, w, h, mem, 0, 0, SRCCOPY);
        if (pw_wv2_dbg_on() && s->frame_count <= 5) {
            fprintf(stderr, "[pw-wv2] blit hwnd=%p rect=(%ld,%ld)-(%ld,%ld) bmp=%dx%d ok=%d\n",
                    (void*)s->hwnd, s->bounds.left, s->bounds.top,
                    s->bounds.right, s->bounds.bottom, s->bmp_w, s->bmp_h, (int)ok);
            fflush(stderr);
        }
        g_gdi_SelectObject(mem, old);
        g_gdi_DeleteDC(mem);
    }
    g_u32_ReleaseDC(s->hwnd, hdc);
}

/* CapturePreview completion handler:
 * ICoreWebView2CapturePreviewCompletedHandler::Invoke takes ONLY (this, HRESULT) —
 * critical on 32-bit x86 __stdcall where a 3-arg signature corrupts ESP by 4 bytes! */
typedef struct {
    HRESULT(WINAPI* QueryInterface)(void*, const void*, void**);
    ULONG(WINAPI* AddRef)(void*);
    ULONG(WINAPI* Release)(void*);
    HRESULT(WINAPI* Invoke)(void*, HRESULT);
} PW_Wv2CapHandlerVtbl;

typedef struct {
    const PW_Wv2CapHandlerVtbl* lpVtbl;
    LONG ref;
    HWND hwnd;
    PW_IStream* stm;
} PW_Wv2CapDone;

static HRESULT WINAPI pw_cap_QI(void* self, const void* riid, void** ppv) {
    (void)riid; if (!ppv) return E_POINTER;
    *ppv = self; InterlockedIncrement(&((PW_Wv2CapDone*)self)->ref); return S_OK;
}
static ULONG WINAPI pw_cap_AddRef(void* self) {
    return (ULONG)InterlockedIncrement(&((PW_Wv2CapDone*)self)->ref);
}
static ULONG WINAPI pw_cap_Release(void* self) {
    ULONG r = (ULONG)InterlockedDecrement(&((PW_Wv2CapDone*)self)->ref);
    if (r == 0) {
        PW_Wv2CapDone* o = (PW_Wv2CapDone*)self;
        if (o->stm) o->stm->lpVtbl->Release(o->stm);
        free(o);
    }
    return r;
}
static HRESULT WINAPI pw_cap_Invoke(void* self, HRESULT hr) {
    PW_Wv2CapDone* o = (PW_Wv2CapDone*)self;
    PW_Wv2Slot* s = pw_wv2_find_slot(o->hwnd);
    if (!s) return S_OK;
    s->capturing = 0;
    if (SUCCEEDED(hr) && o->stm && g_gp_CreateBitmapFromStream &&
        g_gp_CreateHBITMAPFromBitmap && g_gdi_GetObjectW && g_gdi_DeleteObject) {
        LARGE_INTEGER zero;
        zero.QuadPart = 0;
        if (pw_wv2_dbg_on() && s->frame_count < 3) {
            ULARGE_INTEGER end_pos;
            end_pos.QuadPart = 0;
            o->stm->lpVtbl->Seek(o->stm, zero, 2 /* STREAM_SEEK_END */, &end_pos);
            fprintf(stderr, "[pw-wv2] cap_Invoke ok hwnd=%p frame=%d png_bytes=%lu\n",
                    (void*)s->hwnd, s->frame_count + 1, (unsigned long)end_pos.QuadPart);
            fflush(stderr);
        }
        o->stm->lpVtbl->Seek(o->stm, zero, 0 /* STREAM_SEEK_SET */, NULL);
        void* gp_bmp = NULL;
        if (g_gp_CreateBitmapFromStream(o->stm, &gp_bmp) == 0 && gp_bmp) {
            HBITMAP hbm = NULL;
            if (g_gp_CreateHBITMAPFromBitmap(gp_bmp, &hbm, 0xFFFFFFFFu) == 0 && hbm) {
                BITMAP bm;
                memset(&bm, 0, sizeof(bm));
                g_gdi_GetObjectW(hbm, sizeof(bm), &bm);
                if (s->bmp) g_gdi_DeleteObject(s->bmp);
                s->bmp = hbm;
                s->bmp_w = bm.bmWidth;
                s->bmp_h = bm.bmHeight;
                s->frame_count++;
                record_hit(6);
                if (g_u32_EnumChildWindows) g_u32_EnumChildWindows(s->hwnd, pw_wv2_hide_d3d_cb, 0);
                pw_wv2_blit_slot(s);
            }
            if (g_gp_DisposeImage) g_gp_DisposeImage(gp_bmp);
        }
    } else if (pw_wv2_dbg_on()) {
        fprintf(stderr, "[pw-wv2] cap_Invoke failed hr=0x%08lx\n", (unsigned long)hr);
        fflush(stderr);
    }
    return S_OK;
}
static const PW_Wv2CapHandlerVtbl g_pw_cap_vtbl = {
    pw_cap_QI, pw_cap_AddRef, pw_cap_Release, pw_cap_Invoke
};

static void pw_wv2_poll_prev_handoff(PW_Wv2Slot* s) {
    if (!s || !s->prev_wv || !s->wv) return;
    LPWSTR old_uri = NULL;
    LPWSTR cur_uri = NULL;
    s->prev_wv->lpVtbl->get_Source(s->prev_wv, &old_uri);
    s->wv->lpVtbl->get_Source(s->wv, &cur_uri);
    int cur_is_blank = (!cur_uri || !cur_uri[0] || _wcsicmp(cur_uri, L"about:blank") == 0);
    int old_is_real = (old_uri && old_uri[0] && _wcsicmp(old_uri, L"about:blank") != 0);
    if (!cur_is_blank) {
        /* Replacement controller already navigated on its own; drop prev_wv. */
        s->prev_wv->lpVtbl->Release(s->prev_wv);
        s->prev_wv = NULL;
        s->prev_ticks = 0;
    } else if (old_is_real) {
        HRESULT nhr = s->wv->lpVtbl->Navigate(s->wv, old_uri);
        if (pw_wv2_dbg_on()) {
            fprintf(stderr, "[pw-wv2] handed off async nav %ls -> new wv hr=0x%08lx\n",
                    old_uri, (unsigned long)nhr);
            fflush(stderr);
        }
        s->prev_wv->lpVtbl->Release(s->prev_wv);
        s->prev_wv = NULL;
        s->prev_ticks = 0;
    } else if (++s->prev_ticks >= 25) { /* 5s max wait */
        s->prev_wv->lpVtbl->Release(s->prev_wv);
        s->prev_wv = NULL;
        s->prev_ticks = 0;
    }
    if (old_uri && g_real_CoTaskMemFree) g_real_CoTaskMemFree(old_uri);
    if (cur_uri && g_real_CoTaskMemFree) g_real_CoTaskMemFree(cur_uri);
}

static void pw_wv2_trigger_capture(PW_Wv2Slot* s) {
    if (!s || !s->used || !s->wv || !s->ctrl) return;
    if (s->prev_wv) pw_wv2_poll_prev_handoff(s);
    if (s->capturing) return;
    if (!g_real_CreateStreamOnHGlobal) return;
    if (g_u32_IsWindowVisible && !g_u32_IsWindowVisible(s->hwnd)) return;
    BOOL vis = TRUE;
    if (SUCCEEDED(s->ctrl->lpVtbl->get_IsVisible(s->ctrl, &vis)) && !vis)
        s->ctrl->lpVtbl->put_IsVisible(s->ctrl, TRUE);
    RECT b = {0, 0, 0, 0};
    if (SUCCEEDED(s->ctrl->lpVtbl->get_Bounds(s->ctrl, &b))) s->bounds = b;
    if ((s->bounds.right - s->bounds.left <= 0 || s->bounds.bottom - s->bounds.top <= 0) &&
        g_u32_GetClientRect) {
        RECT crc = {0, 0, 0, 0};
        if (g_u32_GetClientRect(s->hwnd, &crc) &&
            crc.right - crc.left > 0 && crc.bottom - crc.top > 0) {
            s->ctrl->lpVtbl->put_Bounds(s->ctrl, crc);
            s->bounds = crc;
        }
    }
    if (s->bounds.right - s->bounds.left <= 0 || s->bounds.bottom - s->bounds.top <= 0) return;
    PW_IStream* stm = NULL;
    if (FAILED(g_real_CreateStreamOnHGlobal(NULL, TRUE, (void**)&stm)) || !stm) return;
    PW_Wv2CapDone* cb = (PW_Wv2CapDone*)calloc(1, sizeof(PW_Wv2CapDone));
    if (!cb) { stm->lpVtbl->Release(stm); return; }
    cb->lpVtbl = &g_pw_cap_vtbl;
    cb->ref = 1;
    cb->hwnd = s->hwnd;
    cb->stm = stm;
    s->capturing = 1;
    HRESULT hr = s->wv->lpVtbl->CapturePreview(s->wv, 0 /* PNG */, stm, cb);
    if (FAILED(hr)) {
        s->capturing = 0;
        if (pw_wv2_dbg_on()) {
            fprintf(stderr, "[pw-wv2] CapturePreview call failed hr=0x%08lx\n", (unsigned long)hr);
            fflush(stderr);
        }
    }
    pw_cap_Release(cb);
}

static void CALLBACK pw_wv2_timer_proc(HWND hwnd, UINT msg, UINT_PTR id, DWORD now) {
    (void)msg; (void)id; (void)now;
    PW_Wv2Slot* s = pw_wv2_find_slot(hwnd);
    if (s) pw_wv2_trigger_capture(s);
}

static LRESULT CALLBACK pw_wv2_subclass_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    PW_Wv2Slot* s = pw_wv2_find_slot(hwnd);
    if (!s) return 0;
    WNDPROC orig = s->orig_proc;
    if (msg == WM_TIMER && wp == PW_WV2_TIMER_ID) {
        pw_wv2_trigger_capture(s);
        return 0;
    }
    if (msg == WM_NCDESTROY) {
        if (g_u32_KillTimer) g_u32_KillTimer(hwnd, PW_WV2_TIMER_ID);
        if (g_u32_SetWindowLongPtrW && orig)
            g_u32_SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)orig);
        if (s->bmp && g_gdi_DeleteObject) g_gdi_DeleteObject(s->bmp);
        if (s->prev_wv) s->prev_wv->lpVtbl->Release(s->prev_wv);
        if (s->wv) s->wv->lpVtbl->Release(s->wv);
        if (s->ctrl) s->ctrl->lpVtbl->Release(s->ctrl);
        memset(s, 0, sizeof(*s));
        return (orig && g_u32_CallWindowProcW) ? g_u32_CallWindowProcW(orig, hwnd, msg, wp, lp) : 0;
    }
    LRESULT lr = (orig && g_u32_CallWindowProcW)
                     ? g_u32_CallWindowProcW(orig, hwnd, msg, wp, lp)
                     : 0;
    if (msg == WM_PAINT && s->bmp) {
        if (g_u32_EnumChildWindows) g_u32_EnumChildWindows(hwnd, pw_wv2_hide_d3d_cb, 0);
        pw_wv2_blit_slot(s);
    }
    return lr;
}

static void pw_wv2_attach_controller(HWND parent_hwnd, PW_ICoreWebView2Controller* ctrl) {
    if (!parent_hwnd || !ctrl) return;
    pw_wv2_ensure_gdiplus();
    PW_ICoreWebView2* wv = NULL;
    if (FAILED(ctrl->lpVtbl->get_CoreWebView2(ctrl, &wv)) || !wv) return;
    PW_Wv2Slot* s = pw_wv2_find_slot(parent_hwnd);
    if (!s) {
        for (int i = 0; i < PW_WV2_MAX_SLOTS; ++i) {
            if (!g_wv2_slots[i].used) { s = &g_wv2_slots[i]; break; }
        }
    }
    if (!s) { wv->lpVtbl->Release(wv); return; }
    if (!s->used) {
        memset(s, 0, sizeof(*s));
        s->used = 1;
        s->hwnd = parent_hwnd;
        if (g_u32_SetWindowLongPtrW)
            s->orig_proc = (WNDPROC)(ULONG_PTR)g_u32_SetWindowLongPtrW(
                parent_hwnd, GWLP_WNDPROC, (LONG_PTR)pw_wv2_subclass_proc);
    } else {
        /* Stash previous ICoreWebView2 briefly so any in-flight async Navigate()
         * started right before the replacement controller completed gets handed off
         * instead of leaving the new controller stuck on about:blank. */
        if (s->prev_wv) s->prev_wv->lpVtbl->Release(s->prev_wv);
        s->prev_wv = s->wv; /* transfer ref */
        s->prev_ticks = 0;
        s->wv = NULL;
        if (s->ctrl) s->ctrl->lpVtbl->Release(s->ctrl);
        s->capturing = 0;
        s->frame_count = 0;
    }
    ctrl->lpVtbl->AddRef(ctrl);
    s->ctrl = ctrl;
    s->wv = wv;
    if (s->prev_wv) pw_wv2_poll_prev_handoff(s);
    record_hit(6);
    if (pw_wv2_dbg_on()) {
        fprintf(stderr, "[pw-wv2] attach_controller hwnd=%p ctrl=%p wv=%p orig_proc=%p\n",
                (void*)parent_hwnd, (void*)ctrl, (void*)wv, (void*)s->orig_proc);
        fflush(stderr);
    }
    if (g_u32_SetTimer) g_u32_SetTimer(parent_hwnd, PW_WV2_TIMER_ID, 200, pw_wv2_timer_proc);
}

typedef BOOL(WINAPI* PFN_PeekMessageW)(LPMSG, HWND, UINT, UINT, UINT);
typedef BOOL(WINAPI* PFN_TranslateMessage)(const MSG*);
typedef LRESULT(WINAPI* PFN_DispatchMessageW)(const MSG*);
typedef DWORD(WINAPI* PFN_MsgWaitForMultipleObjects)(DWORD, const HANDLE*, BOOL, DWORD, DWORD);
typedef void(WINAPI* PFN_PostQuitMessage)(int);

static PFN_PeekMessageW g_u32_PeekMessageW = NULL;
static PFN_TranslateMessage g_u32_TranslateMessage = NULL;
static PFN_DispatchMessageW g_u32_DispatchMessageW = NULL;
static PFN_MsgWaitForMultipleObjects g_u32_MsgWait = NULL;
static PFN_PostQuitMessage g_u32_PostQuitMessage = NULL;
static LONG g_wv2_ctrl_pending = 0;
static LONG g_wv2_ctrl_done = 0;
static int g_wv2_pumping = 0;

static void pw_wv2_pump_until_ready(volatile LONG* env_done_flag) {
    if (g_wv2_pumping) return;
    pw_wv2_ensure_gdiplus();
    if (!g_u32_PeekMessageW) {
        HMODULE u32 = GetModuleHandleA("user32.dll");
        if (u32) {
            g_u32_PeekMessageW = (PFN_PeekMessageW)(void*)raw_proc(u32, "PeekMessageW");
            g_u32_TranslateMessage = (PFN_TranslateMessage)(void*)raw_proc(u32, "TranslateMessage");
            g_u32_DispatchMessageW = (PFN_DispatchMessageW)(void*)raw_proc(u32, "DispatchMessageW");
            g_u32_MsgWait = (PFN_MsgWaitForMultipleObjects)(void*)raw_proc(u32, "MsgWaitForMultipleObjects");
            g_u32_PostQuitMessage = (PFN_PostQuitMessage)(void*)raw_proc(u32, "PostQuitMessage");
        }
    }
    if (!g_u32_PeekMessageW || !g_u32_TranslateMessage || !g_u32_DispatchMessageW) return;
    g_wv2_pumping = 1;
    DWORD start = GetTickCount();
    while ((DWORD)(GetTickCount() - start) < 8000u) {
        if (*env_done_flag && g_wv2_ctrl_pending <= g_wv2_ctrl_done) break;
        MSG msg;
        int got = 0;
        while (g_u32_PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            got = 1;
            if (msg.message == WM_QUIT) {
                if (g_u32_PostQuitMessage) g_u32_PostQuitMessage((int)msg.wParam);
                g_wv2_pumping = 0;
                return;
            }
            g_u32_TranslateMessage(&msg);
            g_u32_DispatchMessageW(&msg);
            if (*env_done_flag && g_wv2_ctrl_pending <= g_wv2_ctrl_done) break;
        }
        if (*env_done_flag && g_wv2_ctrl_pending <= g_wv2_ctrl_done) break;
        if (!got) {
            if (g_u32_MsgWait)
                g_u32_MsgWait(0, NULL, FALSE, 25, QS_ALLINPUT);
            else
                Sleep(15);
        }
    }
    g_wv2_pumping = 0;
}

/* Controller-created proxy */
typedef struct {
    const PW_Wv2HandlerVtbl* lpVtbl;
    LONG ref;
    HWND parent_hwnd;
    PW_Wv2Handler* app_handler;
} PW_CtrlDoneProxy;

static HRESULT WINAPI pw_ctrlp_QI(void* self, const void* riid, void** ppv) {
    (void)riid; if (!ppv) return E_POINTER;
    *ppv = self; InterlockedIncrement(&((PW_CtrlDoneProxy*)self)->ref); return S_OK;
}
static ULONG WINAPI pw_ctrlp_AddRef(void* self) {
    return (ULONG)InterlockedIncrement(&((PW_CtrlDoneProxy*)self)->ref);
}
static ULONG WINAPI pw_ctrlp_Release(void* self) {
    ULONG r = (ULONG)InterlockedDecrement(&((PW_CtrlDoneProxy*)self)->ref);
    if (r == 0) {
        PW_CtrlDoneProxy* p = (PW_CtrlDoneProxy*)self;
        if (p->app_handler) p->app_handler->lpVtbl->Release(p->app_handler);
        free(p);
    }
    return r;
}
static HRESULT WINAPI pw_ctrlp_Invoke(void* self, HRESULT hr, void* ctrl_p) {
    PW_CtrlDoneProxy* p = (PW_CtrlDoneProxy*)self;
    if (SUCCEEDED(hr) && ctrl_p)
        pw_wv2_attach_controller(p->parent_hwnd, (PW_ICoreWebView2Controller*)ctrl_p);
    HRESULT ret = p->app_handler ? p->app_handler->lpVtbl->Invoke(p->app_handler, hr, ctrl_p) : S_OK;
    InterlockedIncrement(&g_wv2_ctrl_done);
    return ret;
}
static const PW_Wv2HandlerVtbl g_pw_ctrlp_vtbl = {
    pw_ctrlp_QI, pw_ctrlp_AddRef, pw_ctrlp_Release, pw_ctrlp_Invoke
};

/* Thin ICoreWebView2Environment wrapper: intercepts CreateCoreWebView2Controller (slot 3),
 * forwards all other methods and QueryInterface directly to real_env! */
typedef struct {
    const PW_ICoreWebView2EnvVtbl* lpVtbl;
    LONG ref;
    PW_ICoreWebView2Env* real_env;
} PW_EnvWrap;

static const PW_GUID kPW_IID_ICoreWebView2Environment = {
    0xb96d755eu, 0x0319u, 0x4e92u,
    {0xa2, 0x96, 0x23, 0x43, 0x6f, 0x46, 0xa1, 0xfc}};

static ULONG WINAPI pw_envw_AddRef(void* self) {
    return (ULONG)InterlockedIncrement(&((PW_EnvWrap*)self)->ref);
}
static ULONG WINAPI pw_envw_Release(void* self) {
    ULONG r = (ULONG)InterlockedDecrement(&((PW_EnvWrap*)self)->ref);
    if (r == 0) {
        PW_EnvWrap* w = (PW_EnvWrap*)self;
        if (w->real_env) w->real_env->lpVtbl->Release(w->real_env);
        free(w);
    }
    return r;
}
static HRESULT WINAPI pw_envw_QI(void* self, const void* riid, void** ppv) {
    PW_EnvWrap* w = (PW_EnvWrap*)self;
    if (!ppv) return E_POINTER;
    if (pw_guid_eq(riid, &kPW_IID_IUnknown) || pw_guid_eq(riid, &kPW_IID_ICoreWebView2Environment)) {
        *ppv = w; pw_envw_AddRef(w); return S_OK;
    }
    return w->real_env->lpVtbl->QueryInterface(w->real_env, riid, ppv);
}
static HRESULT WINAPI pw_envw_CreateController(PW_ICoreWebView2Env* self, HWND parent_hwnd, void* app_handler) {
    PW_EnvWrap* w = (PW_EnvWrap*)self;
    PW_CtrlDoneProxy* proxy = (PW_CtrlDoneProxy*)calloc(1, sizeof(PW_CtrlDoneProxy));
    if (!proxy) return w->real_env->lpVtbl->CreateCoreWebView2Controller(w->real_env, parent_hwnd, app_handler);
    proxy->lpVtbl = &g_pw_ctrlp_vtbl;
    proxy->ref = 1;
    proxy->parent_hwnd = parent_hwnd;
    proxy->app_handler = (PW_Wv2Handler*)app_handler;
    if (proxy->app_handler) proxy->app_handler->lpVtbl->AddRef(proxy->app_handler);
    InterlockedIncrement(&g_wv2_ctrl_pending);
    HRESULT hr = w->real_env->lpVtbl->CreateCoreWebView2Controller(w->real_env, parent_hwnd, proxy);
    if (FAILED(hr)) InterlockedIncrement(&g_wv2_ctrl_done);
    pw_ctrlp_Release(proxy);
    return hr;
}
static HRESULT WINAPI pw_envw_CreateWebResourceResponse(PW_ICoreWebView2Env* self, void* c, int code, LPCWSTR reason, LPCWSTR hdrs, void** resp) {
    return ((PW_EnvWrap*)self)->real_env->lpVtbl->CreateWebResourceResponse(((PW_EnvWrap*)self)->real_env, c, code, reason, hdrs, resp);
}
static HRESULT WINAPI pw_envw_get_BrowserVersionString(PW_ICoreWebView2Env* self, LPWSTR* ver) {
    return ((PW_EnvWrap*)self)->real_env->lpVtbl->get_BrowserVersionString(((PW_EnvWrap*)self)->real_env, ver);
}
static HRESULT WINAPI pw_envw_add_NewVer(PW_ICoreWebView2Env* self, void* h, int64_t* tok) {
    return ((PW_EnvWrap*)self)->real_env->lpVtbl->add_NewBrowserVersionAvailable(((PW_EnvWrap*)self)->real_env, h, tok);
}
static HRESULT WINAPI pw_envw_rem_NewVer(PW_ICoreWebView2Env* self, int64_t tok) {
    return ((PW_EnvWrap*)self)->real_env->lpVtbl->remove_NewBrowserVersionAvailable(((PW_EnvWrap*)self)->real_env, tok);
}
static const PW_ICoreWebView2EnvVtbl g_pw_envw_vtbl = {
    pw_envw_QI, pw_envw_AddRef, pw_envw_Release,
    pw_envw_CreateController, pw_envw_CreateWebResourceResponse,
    pw_envw_get_BrowserVersionString, pw_envw_add_NewVer, pw_envw_rem_NewVer
};

/* Environment-created proxy */
typedef struct {
    const PW_Wv2HandlerVtbl* lpVtbl;
    LONG ref;
    PW_Wv2Handler* app_handler;
    volatile LONG done;
} PW_EnvDoneProxy;

static HRESULT WINAPI pw_envp_QI(void* self, const void* riid, void** ppv) {
    (void)riid; if (!ppv) return E_POINTER;
    *ppv = self; InterlockedIncrement(&((PW_EnvDoneProxy*)self)->ref); return S_OK;
}
static ULONG WINAPI pw_envp_AddRef(void* self) {
    return (ULONG)InterlockedIncrement(&((PW_EnvDoneProxy*)self)->ref);
}
static ULONG WINAPI pw_envp_Release(void* self) {
    ULONG r = (ULONG)InterlockedDecrement(&((PW_EnvDoneProxy*)self)->ref);
    if (r == 0) {
        PW_EnvDoneProxy* p = (PW_EnvDoneProxy*)self;
        if (p->app_handler) p->app_handler->lpVtbl->Release(p->app_handler);
        free(p);
    }
    return r;
}
static HRESULT WINAPI pw_envp_Invoke(void* self, HRESULT hr, void* env_p) {
    PW_EnvDoneProxy* p = (PW_EnvDoneProxy*)self;
    HRESULT ret = S_OK;
    if (SUCCEEDED(hr) && env_p && p->app_handler) {
        PW_EnvWrap* wrap = (PW_EnvWrap*)calloc(1, sizeof(PW_EnvWrap));
        if (wrap) {
            wrap->lpVtbl = &g_pw_envw_vtbl;
            wrap->ref = 1;
            wrap->real_env = (PW_ICoreWebView2Env*)env_p;
            wrap->real_env->lpVtbl->AddRef(wrap->real_env);
            ret = p->app_handler->lpVtbl->Invoke(p->app_handler, hr, wrap);
            pw_envw_Release(wrap);
            InterlockedExchange(&p->done, 1);
            return ret;
        }
    }
    ret = p->app_handler ? p->app_handler->lpVtbl->Invoke(p->app_handler, hr, env_p) : S_OK;
    InterlockedExchange(&p->done, 1);
    return ret;
}
static const PW_Wv2HandlerVtbl g_pw_envp_vtbl = {
    pw_envp_QI, pw_envp_AddRef, pw_envp_Release, pw_envp_Invoke
};

static HRESULT WINAPI hook_CreateCoreWebView2EnvironmentWithOptions(
    LPCWSTR browserFolder, LPCWSTR userDataFolder, void* envOptions, void* appHandler) {
    if (!g_real_CreateWV2EnvWithOpts) return E_FAIL;
    if (!(g_subsys_mask & PW_SUBSYS_WEBVIEW2) || !appHandler)
        return g_real_CreateWV2EnvWithOpts(browserFolder, userDataFolder, envOptions, appHandler);
    PW_EnvDoneProxy* proxy = (PW_EnvDoneProxy*)calloc(1, sizeof(PW_EnvDoneProxy));
    if (!proxy)
        return g_real_CreateWV2EnvWithOpts(browserFolder, userDataFolder, envOptions, appHandler);
    proxy->lpVtbl = &g_pw_envp_vtbl;
    proxy->ref = 1;
    proxy->app_handler = (PW_Wv2Handler*)appHandler;
    proxy->app_handler->lpVtbl->AddRef(proxy->app_handler);
    HRESULT hr = g_real_CreateWV2EnvWithOpts(browserFolder, userDataFolder, envOptions, proxy);
    if (SUCCEEDED(hr)) pw_wv2_pump_until_ready(&proxy->done);
    pw_envp_Release(proxy);
    return hr;
}

static HRESULT WINAPI hook_CreateCoreWebView2Environment(void* appHandler) {
    if (!g_real_CreateWV2Env) return E_FAIL;
    if (!(g_subsys_mask & PW_SUBSYS_WEBVIEW2) || !appHandler)
        return g_real_CreateWV2Env(appHandler);
    PW_EnvDoneProxy* proxy = (PW_EnvDoneProxy*)calloc(1, sizeof(PW_EnvDoneProxy));
    if (!proxy) return g_real_CreateWV2Env(appHandler);
    proxy->lpVtbl = &g_pw_envp_vtbl;
    proxy->ref = 1;
    proxy->app_handler = (PW_Wv2Handler*)appHandler;
    proxy->app_handler->lpVtbl->AddRef(proxy->app_handler);
    HRESULT hr = g_real_CreateWV2Env(proxy);
    if (SUCCEEDED(hr)) pw_wv2_pump_until_ready(&proxy->done);
    pw_envp_Release(proxy);
    return hr;
}

/* ===========================================================================
 * Dynamic resolution & lookup wiring
 * =========================================================================== */
void pw_subsys_resolve_procs(void) {
    HMODULE combase = GetModuleHandleA("combase.dll");
    if (combase) {
        if (!g_real_RoGetActivationFactory)
            g_real_RoGetActivationFactory = (PFN_RoGetActivationFactory)(void*)raw_proc(combase, "RoGetActivationFactory");
        if (!g_real_RoActivateInstance)
            g_real_RoActivateInstance = (PFN_RoActivateInstance)(void*)raw_proc(combase, "RoActivateInstance");
        if (!g_real_RoGetParameterizedTypeInstanceIID)
            g_real_RoGetParameterizedTypeInstanceIID = (PFN_RoGetParameterizedTypeInstanceIID)(void*)raw_proc(combase, "RoGetParameterizedTypeInstanceIID");
        if (!g_real_WindowsGetStringRawBuffer)
            g_real_WindowsGetStringRawBuffer = (PFN_WindowsGetStringRawBuffer)(void*)raw_proc(combase, "WindowsGetStringRawBuffer");
        if (!g_real_WindowsCreateString)
            g_real_WindowsCreateString = (PFN_WindowsCreateString)(void*)raw_proc(combase, "WindowsCreateString");
    }
    HMODULE ole = GetModuleHandleA("ole32.dll");
    if (!ole) ole = combase;
    if (ole) {
        if (!g_real_CoCreateInstance)
            g_real_CoCreateInstance = (PFN_CoCreateInstance)(void*)raw_proc(ole, "CoCreateInstance");
        if (!g_real_CoTaskMemAlloc)
            g_real_CoTaskMemAlloc = (PFN_CoTaskMemAlloc)(void*)raw_proc(ole, "CoTaskMemAlloc");
        if (!g_real_CoTaskMemFree)
            g_real_CoTaskMemFree = (PFN_CoTaskMemFree)(void*)raw_proc(ole, "CoTaskMemFree");
        if (!g_real_CreateStreamOnHGlobal)
            g_real_CreateStreamOnHGlobal = (PFN_CreateStreamOnHGlobal)(void*)raw_proc(ole, "CreateStreamOnHGlobal");
    }
    HMODULE shcore = GetModuleHandleA("shcore.dll");
    if (shcore) {
        if (!g_real_GetScaleFactorForMonitor)
            g_real_GetScaleFactorForMonitor = (PFN_GetScaleFactorForMonitor)(void*)raw_proc(shcore, "GetScaleFactorForMonitor");
        if (!g_real_GetDpiForMonitor)
            g_real_GetDpiForMonitor = (PFN_GetDpiForMonitor)(void*)raw_proc(shcore, "GetDpiForMonitor");
        if (!g_real_SetProcessDpiAwareness)
            g_real_SetProcessDpiAwareness = (PFN_SetProcessDpiAwareness)(void*)raw_proc(shcore, "SetProcessDpiAwareness");
    }
    HMODULE shell32 = GetModuleHandleA("shell32.dll");
    if (shell32) {
        if (!g_real_SetAppUserModelID)
            g_real_SetAppUserModelID = (PFN_SetAppUserModelID)(void*)raw_proc(shell32, "SetCurrentProcessExplicitAppUserModelID");
        if (!g_real_GetAppUserModelID)
            g_real_GetAppUserModelID = (PFN_GetAppUserModelID)(void*)raw_proc(shell32, "GetCurrentProcessExplicitAppUserModelID");
    }
    HMODULE dwm = GetModuleHandleA("dwmapi.dll");
    if (dwm) {
        if (!g_real_DwmSetWindowAttribute)
            g_real_DwmSetWindowAttribute = (PFN_DwmSetWindowAttribute)(void*)raw_proc(dwm, "DwmSetWindowAttribute");
        if (!g_real_DwmGetWindowAttribute)
            g_real_DwmGetWindowAttribute = (PFN_DwmGetWindowAttribute)(void*)raw_proc(dwm, "DwmGetWindowAttribute");
        if (!g_real_DwmIsCompositionEnabled)
            g_real_DwmIsCompositionEnabled = (PFN_DwmIsCompositionEnabled)(void*)raw_proc(dwm, "DwmIsCompositionEnabled");
        if (!g_real_DwmExtendFrameIntoClientArea)
            g_real_DwmExtendFrameIntoClientArea = (PFN_DwmExtendFrameIntoClientArea)(void*)raw_proc(dwm, "DwmExtendFrameIntoClientArea");
    }
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (u32) {
        if (!g_real_RegisterTouchWindow)
            g_real_RegisterTouchWindow = (PFN_RegisterTouchWindow)(void*)raw_proc(u32, "RegisterTouchWindow");
        if (!g_real_UnregisterTouchWindow)
            g_real_UnregisterTouchWindow = (PFN_UnregisterTouchWindow)(void*)raw_proc(u32, "UnregisterTouchWindow");
        if (!g_real_SetGestureConfig)
            g_real_SetGestureConfig = (PFN_SetGestureConfig)(void*)raw_proc(u32, "SetGestureConfig");
        if (!g_real_SetProcessDpiAwarenessContext)
            g_real_SetProcessDpiAwarenessContext = (PFN_SetProcessDpiAwarenessContext)(void*)raw_proc(u32, "SetProcessDpiAwarenessContext");
        if (!g_real_SetThreadDpiAwarenessContext)
            g_real_SetThreadDpiAwarenessContext = (PFN_SetThreadDpiAwarenessContext)(void*)raw_proc(u32, "SetThreadDpiAwarenessContext");
    }
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    if (gdi) {
        if (!g_real_RoundRect)
            g_real_RoundRect = (PFN_RoundRect)(void*)raw_proc(gdi, "RoundRect");
        if (!g_real_Rectangle)
            g_real_Rectangle = (PFN_Rectangle)(void*)raw_proc(gdi, "Rectangle");
        if (!g_real_Polyline)
            g_real_Polyline = (PFN_Polyline)(void*)raw_proc(gdi, "Polyline");
        if (!g_real_Polygon)
            g_real_Polygon = (PFN_Polygon)(void*)raw_proc(gdi, "Polygon");
        if (!g_real_PolyPolyline)
            g_real_PolyPolyline = (PFN_PolyPolyline)(void*)raw_proc(gdi, "PolyPolyline");
        if (!g_real_PolyPolygon)
            g_real_PolyPolygon = (PFN_PolyPolygon)(void*)raw_proc(gdi, "PolyPolygon");
    }
    HMODULE d2d = GetModuleHandleA("d2d1.dll");
    if (d2d) {
        if (!g_real_D2D1CreateFactory)
            g_real_D2D1CreateFactory = (PFN_D2D1CreateFactory)(void*)raw_proc(d2d, "D2D1CreateFactory");
        if (!g_real_D2D1CreateDevice)
            g_real_D2D1CreateDevice = (PFN_D2D1CreateDevice)(void*)raw_proc(d2d, "D2D1CreateDevice");
        if (!g_real_D2D1CreateDeviceContext)
            g_real_D2D1CreateDeviceContext = (PFN_D2D1CreateDeviceContext)(void*)raw_proc(d2d, "D2D1CreateDeviceContext");
    }
    HMODULE dxgi = GetModuleHandleA("dxgi.dll");
    if (dxgi) {
        if (!g_real_CreateDXGIFactory1)
            g_real_CreateDXGIFactory1 = (PFN_CreateDXGIFactory1)(void*)raw_proc(dxgi, "CreateDXGIFactory1");
        if (!g_real_CreateDXGIFactory2)
            g_real_CreateDXGIFactory2 = (PFN_CreateDXGIFactory2)(void*)raw_proc(dxgi, "CreateDXGIFactory2");
    }
    HMODULE d3d11 = GetModuleHandleA("d3d11.dll");
    if (d3d11) {
        if (!g_real_D3D11CreateDevice)
            g_real_D3D11CreateDevice = (PFN_D3D11CreateDevice)(void*)raw_proc(d3d11, "D3D11CreateDevice");
        if (!g_real_D3D11CreateDevSC)
            g_real_D3D11CreateDevSC = (PFN_D3D11CreateDevSC)(void*)raw_proc(d3d11, "D3D11CreateDeviceAndSwapChain");
    }
    HMODULE d3dc = GetModuleHandleA("d3dcompiler_47.dll");
    if (d3dc && !g_real_D3DReflect) {
        g_real_D3DReflect = (PFN_D3DReflect)(void*)raw_proc(d3dc, "D3DReflect");
    }
    HMODULE wts = GetModuleHandleA("wtsapi32.dll");
    if (wts) {
        if (!g_real_WTSOpenServerW)
            g_real_WTSOpenServerW = (PFN_WTSOpenServerW)(void*)raw_proc(wts, "WTSOpenServerW");
        if (!g_real_WTSOpenServerA)
            g_real_WTSOpenServerA = (PFN_WTSOpenServerA)(void*)raw_proc(wts, "WTSOpenServerA");
        if (!g_real_WTSQuerySessionInformationW)
            g_real_WTSQuerySessionInformationW = (PFN_WTSQuerySessionInformationW)(void*)raw_proc(wts, "WTSQuerySessionInformationW");
        if (!g_real_WTSFreeMemory)
            g_real_WTSFreeMemory = (PFN_WTSFreeMemory)(void*)raw_proc(wts, "WTSFreeMemory");
    }
    HMODULE wv2 = GetModuleHandleA("WebView2Loader.dll");
    if (wv2) {
        if (!g_real_CreateWV2EnvWithOpts)
            g_real_CreateWV2EnvWithOpts = (PFN_CreateWV2EnvWithOpts)(void*)raw_proc(wv2, "CreateCoreWebView2EnvironmentWithOptions");
        if (!g_real_CreateWV2Env)
            g_real_CreateWV2Env = (PFN_CreateWV2Env)(void*)raw_proc(wv2, "CreateCoreWebView2Environment");
    }
}

void* pw_subsys_lookup_iat(const char* dll, const char* fn) {
    if (!dll || !fn || !g_subsys_mask) return NULL;
    pw_subsys_resolve_procs();

    /* Subsystem 1: WinRT */
    if ((g_subsys_mask & PW_SUBSYS_WINRT) &&
        (_stricmp(dll, "combase.dll") == 0 ||
         _strnicmp(dll, "api-ms-win-core-winrt-", 22) == 0)) {
        if (strcmp(fn, "RoGetActivationFactory") == 0) return (void*)hook_RoGetActivationFactory;
        if (strcmp(fn, "RoActivateInstance") == 0) return (void*)hook_RoActivateInstance;
        if (strcmp(fn, "RoGetParameterizedTypeInstanceIID") == 0)
            return (void*)hook_RoGetParameterizedTypeInstanceIID;
    }

    /* CoCreateInstance shared by Shell (IFileOperation), DWM (UIAnimation), & GDI/WIC (ColorContext) */
    if ((g_subsys_mask & (PW_SUBSYS_SHELL | PW_SUBSYS_DWM | PW_SUBSYS_GDI)) &&
        (_stricmp(dll, "ole32.dll") == 0 || _stricmp(dll, "combase.dll") == 0 ||
         _strnicmp(dll, "api-ms-win-core-com-", 20) == 0) &&
        strcmp(fn, "CoCreateInstance") == 0 && g_real_CoCreateInstance) {
        return (void*)hook_CoCreateInstance;
    }

    /* Subsystem 2: Shell / IFileOperation / Shcore DPI / AppUserModelID */
    if (g_subsys_mask & PW_SUBSYS_SHELL) {
        if (_stricmp(dll, "shcore.dll") == 0) {
            if (strcmp(fn, "GetScaleFactorForMonitor") == 0) return (void*)hook_GetScaleFactorForMonitor;
            if (strcmp(fn, "GetDpiForMonitor") == 0) return (void*)hook_GetDpiForMonitor;
            if (strcmp(fn, "SetProcessDpiAwareness") == 0) return (void*)hook_SetProcessDpiAwareness;
        }
        if (_stricmp(dll, "shell32.dll") == 0) {
            if (strcmp(fn, "SetCurrentProcessExplicitAppUserModelID") == 0)
                return (void*)hook_SetCurrentProcessExplicitAppUserModelID;
            if (strcmp(fn, "GetCurrentProcessExplicitAppUserModelID") == 0)
                return (void*)hook_GetCurrentProcessExplicitAppUserModelID;
        }
    }

    /* Subsystem 3: DWM / Touch / DPI Awareness */
    if (g_subsys_mask & PW_SUBSYS_DWM) {
        if (_stricmp(dll, "dwmapi.dll") == 0) {
            if (strcmp(fn, "DwmSetWindowAttribute") == 0) return (void*)hook_DwmSetWindowAttribute;
            if (strcmp(fn, "DwmGetWindowAttribute") == 0) return (void*)hook_DwmGetWindowAttribute;
            if (strcmp(fn, "DwmIsCompositionEnabled") == 0) return (void*)hook_DwmIsCompositionEnabled;
            if (strcmp(fn, "DwmExtendFrameIntoClientArea") == 0) return (void*)hook_DwmExtendFrameIntoClientArea;
        }
        if (_stricmp(dll, "user32.dll") == 0) {
            if (strcmp(fn, "RegisterTouchWindow") == 0) return (void*)hook_RegisterTouchWindow;
            if (strcmp(fn, "UnregisterTouchWindow") == 0) return (void*)hook_UnregisterTouchWindow;
            if (strcmp(fn, "SetGestureConfig") == 0) return (void*)hook_SetGestureConfig;
            if (strcmp(fn, "SetProcessDpiAwarenessContext") == 0) return (void*)hook_SetProcessDpiAwarenessContext;
            if (strcmp(fn, "SetThreadDpiAwarenessContext") == 0) return (void*)hook_SetThreadDpiAwarenessContext;
        }
    }

    /* Subsystem 4: GDI dibdrv guards + Direct2D 1.1-1.7 + DXGI 1.5 / Composition SwapChain */
    if (g_subsys_mask & PW_SUBSYS_GDI) {
        if (_stricmp(dll, "gdi32.dll") == 0) {
            if (strcmp(fn, "RoundRect") == 0 && g_real_RoundRect) return (void*)hook_RoundRect;
            if (strcmp(fn, "Polyline") == 0 && g_real_Polyline) return (void*)hook_Polyline;
            if (strcmp(fn, "Polygon") == 0 && g_real_Polygon) return (void*)hook_Polygon;
            if (strcmp(fn, "PolyPolyline") == 0 && g_real_PolyPolyline) return (void*)hook_PolyPolyline;
            if (strcmp(fn, "PolyPolygon") == 0 && g_real_PolyPolygon) return (void*)hook_PolyPolygon;
        }
        if (_stricmp(dll, "d2d1.dll") == 0) {
            if (strcmp(fn, "D2D1CreateFactory") == 0 && g_real_D2D1CreateFactory)
                return (void*)hook_D2D1CreateFactory;
            if (strcmp(fn, "D2D1CreateDevice") == 0 && g_real_D2D1CreateDevice)
                return (void*)hook_D2D1CreateDevice;
            if (strcmp(fn, "D2D1CreateDeviceContext") == 0 && g_real_D2D1CreateDeviceContext)
                return (void*)hook_D2D1CreateDeviceContext;
        }
        if (_stricmp(dll, "dxgi.dll") == 0) {
            if (strcmp(fn, "CreateDXGIFactory1") == 0 && g_real_CreateDXGIFactory1)
                return (void*)hook_CreateDXGIFactory1;
            if (strcmp(fn, "CreateDXGIFactory2") == 0 && g_real_CreateDXGIFactory2)
                return (void*)hook_CreateDXGIFactory2;
            if (strcmp(fn, "DXGIDeclareAdapterRemovalSupport") == 0)
                return (void*)hook_DXGIDeclareAdapterRemovalSupport;
        }
        if (_stricmp(dll, "d3d11.dll") == 0) {
            if (strcmp(fn, "D3D11CreateDevice") == 0 && g_real_D3D11CreateDevice)
                return (void*)hook_D3D11CreateDevice;
            if (strcmp(fn, "D3D11CreateDeviceAndSwapChain") == 0 && g_real_D3D11CreateDevSC)
                return (void*)hook_D3D11CreateDevSC;
        }
        if (_strnicmp(dll, "d3dcompiler_", 12) == 0 && strcmp(fn, "D3DReflect") == 0) {
            if (!g_real_D3DReflect) {
                HMODULE m = GetModuleHandleA(dll);
                if (m) g_real_D3DReflect = (PFN_D3DReflect)(void*)raw_proc(m, "D3DReflect");
            }
            if (g_real_D3DReflect) return (void*)hook_D3DReflect;
        }
    }

    /* Subsystem 5: AppModel / MSIX Package Identity & AppPolicy */
    if ((g_subsys_mask & PW_SUBSYS_APPMODEL) &&
        (_stricmp(dll, "kernelbase.dll") == 0 ||
         _stricmp(dll, "kernel32.dll") == 0 ||
         _strnicmp(dll, "api-ms-win-appmodel-", 20) == 0)) {
        if (strcmp(fn, "GetCurrentPackageFullName") == 0) return (void*)hook_GetCurrentPackageFullName;
        if (strcmp(fn, "GetCurrentPackageFamilyName") == 0) return (void*)hook_GetCurrentPackageFamilyName;
        if (strcmp(fn, "GetCurrentPackageId") == 0) return (void*)hook_GetCurrentPackageId;
        if (strcmp(fn, "GetPackagesByPackageFamily") == 0) return (void*)hook_GetPackagesByPackageFamily;
        if (strcmp(fn, "AppPolicyGetProcessTerminationMethod") == 0) return (void*)hook_AppPolicyGetProcessTerminationMethod;
        if (strcmp(fn, "AppPolicyGetThreadInitializationType") == 0) return (void*)hook_AppPolicyGetThreadInitializationType;
    }

    /* Subsystem 6: Terminal Services / Session */
    if (g_subsys_mask & PW_SUBSYS_WTS) {
        if (_stricmp(dll, "kernel32.dll") == 0 && strcmp(fn, "WTSGetActiveConsoleSessionId") == 0)
            return (void*)hook_WTSGetActiveConsoleSessionId;
        if (_stricmp(dll, "wtsapi32.dll") == 0) {
            if (strcmp(fn, "WTSOpenServerW") == 0) return (void*)hook_WTSOpenServerW;
            if (strcmp(fn, "WTSOpenServerA") == 0) return (void*)hook_WTSOpenServerA;
            if (strcmp(fn, "WTSQuerySessionInformationW") == 0) return (void*)hook_WTSQuerySessionInformationW;
            if (strcmp(fn, "WTSFreeMemory") == 0) return (void*)hook_WTSFreeMemory;
        }
    }

    /* Subsystem 7: Edge WebView2 GDI Presentation Bridge */
    if ((g_subsys_mask & PW_SUBSYS_WEBVIEW2) && _stricmp(dll, "WebView2Loader.dll") == 0) {
        if (strcmp(fn, "CreateCoreWebView2EnvironmentWithOptions") == 0 && g_real_CreateWV2EnvWithOpts)
            return (void*)hook_CreateCoreWebView2EnvironmentWithOptions;
        if (strcmp(fn, "CreateCoreWebView2Environment") == 0 && g_real_CreateWV2Env)
            return (void*)hook_CreateCoreWebView2Environment;
    }

    return NULL;
}

FARPROC pw_subsys_intercept_getproc(HMODULE mod, LPCSTR proc_name) {
    /* Ordinal lookups have high word == 0; pass straight through. */
    if (!mod || !proc_name || ((ULONG_PTR)proc_name >> 16) == 0) return NULL;
    if (!g_subsys_mask) return NULL;
    char mod_path[MAX_PATH] = {0};
    DWORD n = GetModuleFileNameA(mod, mod_path, sizeof(mod_path));
    if (n == 0 || n >= sizeof(mod_path)) return NULL;
    const char* s1 = strrchr(mod_path, '\\');
    const char* s2 = strrchr(mod_path, '/');
    const char* base = (s1 > s2) ? s1 : s2;
    base = base ? base + 1 : mod_path;
    return (FARPROC)pw_subsys_lookup_iat(base, proc_name);
}

void pw_subsys_init(PW_PFN_GetProcAddress raw_get_proc_address) {
    g_raw_GetProcAddress = raw_get_proc_address;
    if (!g_subsys_lock_init) {
        InitializeCriticalSection(&g_subsys_lock);
        g_subsys_lock_init = 1;
    }
    parse_subsys_env();
    pw_subsys_resolve_procs();
}

void pw_subsys_shutdown(void) {
    if (g_subsys_lock_init) {
        EnterCriticalSection(&g_subsys_lock);
        for (int i = 0; i < PW_WTS_ALLOC_MAX; ++i) {
            if (g_wts_allocs[i]) { free(g_wts_allocs[i]); g_wts_allocs[i] = NULL; }
        }
        LeaveCriticalSection(&g_subsys_lock);
        DeleteCriticalSection(&g_subsys_lock);
        g_subsys_lock_init = 0;
    }
}

uint32_t pw_subsys_get_mask(void) { return g_subsys_mask; }

uint32_t pw_subsys_get_hits(uint32_t subsys_bit) {
    switch (subsys_bit) {
        case PW_SUBSYS_WINRT:    return (uint32_t)g_subsys_hits[0];
        case PW_SUBSYS_SHELL:    return (uint32_t)g_subsys_hits[1];
        case PW_SUBSYS_DWM:      return (uint32_t)g_subsys_hits[2];
        case PW_SUBSYS_GDI:      return (uint32_t)g_subsys_hits[3];
        case PW_SUBSYS_APPMODEL: return (uint32_t)g_subsys_hits[4];
        case PW_SUBSYS_WTS:      return (uint32_t)g_subsys_hits[5];
        case PW_SUBSYS_WEBVIEW2: return (uint32_t)g_subsys_hits[6];
        default: {
            uint32_t total = 0;
            for (int i = 0; i < PW_SUBSYS_COUNT; ++i) total += (uint32_t)g_subsys_hits[i];
            return total;
        }
    }
}
