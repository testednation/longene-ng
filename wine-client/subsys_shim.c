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
           wcscmp(cls, L"Windows.System.Launcher") == 0;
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
static HRESULT WINAPI pw_wf_ActivateInstance(PW_WinrtFactory* s, void** out) {
    if (!out) return E_POINTER;
    if (s->kind == 1) {
        PW_UISettings* u = pw_create_ui_settings();
        if (!u) return E_OUTOFMEMORY;
        *out = u;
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

/* --- 4B. Direct2D 1.1 & WIC ColorContext sRGB Fallback Translators --- */
static const PW_GUID kPW_IID_ID2D1Resource = {
    0x2cd90691u, 0x12e2u, 0x11dcu,
    {0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9}};
static const PW_GUID kPW_IID_ID2D1ColorContext = {
    0x1c4820bbu, 0x5771u, 0x4518u,
    {0xa5, 0x81, 0x2f, 0xe4, 0xdd, 0x0e, 0xc6, 0x57}};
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

/* ID2D1ColorContext sRGB fallback COM object */
typedef struct PW_D2DColorCtx PW_D2DColorCtx;
typedef struct {
    HRESULT(WINAPI* QueryInterface)(PW_D2DColorCtx*, const void*, void**);
    ULONG(WINAPI* AddRef)(PW_D2DColorCtx*);
    ULONG(WINAPI* Release)(PW_D2DColorCtx*);
    void(WINAPI* GetFactory)(PW_D2DColorCtx*, void**);
    int(WINAPI* GetColorSpace)(PW_D2DColorCtx*);
    UINT32(WINAPI* GetProfileSize)(PW_D2DColorCtx*);
    HRESULT(WINAPI* GetProfile)(PW_D2DColorCtx*, BYTE*, UINT32);
} PW_D2DColorCtxVtbl;

struct PW_D2DColorCtx {
    const PW_D2DColorCtxVtbl* lpVtbl;
    LONG ref;
    PW_ComUnk* factory;
    int color_space; /* 1=D2D1_COLOR_SPACE_SRGB, 2=SCRGB, 0=CUSTOM */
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
        pw_guid_eq(riid, &kPW_IID_ID2D1ColorContext)) {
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
static const PW_D2DColorCtxVtbl g_pw_d2dcc_vtbl = {
    pw_d2dcc_QueryInterface, pw_d2dcc_AddRef, pw_d2dcc_Release,
    pw_d2dcc_GetFactory, pw_d2dcc_GetColorSpace,
    pw_d2dcc_GetProfileSize, pw_d2dcc_GetProfile
};

static PW_D2DColorCtx* pw_create_d2d_color_ctx(void* dc_obj, int space,
                                               const BYTE* profile, UINT32 profile_size) {
    PW_D2DColorCtx* cc = (PW_D2DColorCtx*)calloc(1, sizeof(PW_D2DColorCtx));
    if (!cc) return NULL;
    cc->lpVtbl = &g_pw_d2dcc_vtbl;
    cc->ref = 1;
    cc->color_space = (space == 2) ? 2 : ((space == 0 && profile && profile_size > 0) ? 0 : 1);
    if (profile && profile_size > 0 && profile_size <= 4u * 1024u * 1024u) {
        cc->profile = (BYTE*)malloc(profile_size);
        if (cc->profile) {
            memcpy(cc->profile, profile, profile_size);
            cc->profile_size = profile_size;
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

/* Direct2D 1.1 factory -> device -> device context vtable hooks */
typedef HRESULT(WINAPI* PFN_D2D1CreateFactory)(int, const void*, const void*, void**);
typedef HRESULT(WINAPI* PFN_D2D1CreateDevice)(void*, const void*, void**);
typedef HRESULT(WINAPI* PFN_D2D1CreateDeviceContext)(void*, const void*, void**);
typedef HRESULT(WINAPI* PFN_D2D1Factory1_CreateDevice)(void*, void*, void**);
typedef HRESULT(WINAPI* PFN_D2D1Device_CreateDeviceContext)(void*, int, void**);
typedef HRESULT(WINAPI* PFN_D2D1DC_CreateColorContext)(void*, int, const BYTE*, UINT32, void**);
typedef HRESULT(WINAPI* PFN_D2D1DC_CreateColorContextFromFile)(void*, LPCWSTR, void**);
typedef HRESULT(WINAPI* PFN_D2D1DC_CreateColorContextFromWic)(void*, void*, void**);

static PFN_D2D1CreateFactory g_real_D2D1CreateFactory = NULL;
static PFN_D2D1CreateDevice g_real_D2D1CreateDevice = NULL;
static PFN_D2D1CreateDeviceContext g_real_D2D1CreateDeviceContext = NULL;
static PFN_D2D1Factory1_CreateDevice g_orig_D2D1Factory1_CreateDevice = NULL;
static PFN_D2D1Device_CreateDeviceContext g_orig_D2D1Device_CreateDeviceContext = NULL;
static PFN_D2D1DC_CreateColorContext g_orig_D2D1DC_CreateColorContext = NULL;
static PFN_D2D1DC_CreateColorContextFromFile g_orig_D2D1DC_CreateColorContextFromFile = NULL;
static PFN_D2D1DC_CreateColorContextFromWic g_orig_D2D1DC_CreateColorContextFromWic = NULL;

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

static void pw_d2d_patch_dc(void* dc) {
    if (!dc || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    pw_patch_vtable_slot(dc, 59, (void*)hook_D2D1DC_CreateColorContext,
                         (void**)&g_orig_D2D1DC_CreateColorContext);
    pw_patch_vtable_slot(dc, 60, (void*)hook_D2D1DC_CreateColorContextFromFile,
                         (void**)&g_orig_D2D1DC_CreateColorContextFromFile);
    pw_patch_vtable_slot(dc, 61, (void*)hook_D2D1DC_CreateColorContextFromWic,
                         (void**)&g_orig_D2D1DC_CreateColorContextFromWic);
}

static HRESULT WINAPI hook_D2D1Device_CreateDeviceContext(void* self, int opts, void** out_dc) {
    HRESULT hr = g_orig_D2D1Device_CreateDeviceContext
                     ? g_orig_D2D1Device_CreateDeviceContext(self, opts, out_dc)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_dc && *out_dc) pw_d2d_patch_dc(*out_dc);
    return hr;
}

static void pw_d2d_patch_device(void* dev) {
    if (!dev || !(g_subsys_mask & PW_SUBSYS_GDI)) return;
    pw_patch_vtable_slot(dev, 4, (void*)hook_D2D1Device_CreateDeviceContext,
                         (void**)&g_orig_D2D1Device_CreateDeviceContext);
}

static HRESULT WINAPI hook_D2D1Factory1_CreateDevice(void* self, void* dxgi_dev, void** out_dev) {
    HRESULT hr = g_orig_D2D1Factory1_CreateDevice
                     ? g_orig_D2D1Factory1_CreateDevice(self, dxgi_dev, out_dev)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_dev && *out_dev) pw_d2d_patch_device(*out_dev);
    return hr;
}

static HRESULT WINAPI hook_D2D1CreateFactory(int ftype, const void* riid,
                                             const void* opts, void** out_fac) {
    HRESULT hr = g_real_D2D1CreateFactory
                     ? g_real_D2D1CreateFactory(ftype, riid, opts, out_fac)
                     : E_FAIL;
    if (SUCCEEDED(hr) && out_fac && *out_fac && (g_subsys_mask & PW_SUBSYS_GDI)) {
        PW_ComUnk* unk = (PW_ComUnk*)(*out_fac);
        void* f1 = NULL;
        if (SUCCEEDED(unk->lpVtbl->QueryInterface(unk, &kPW_IID_ID2D1Factory1, &f1)) && f1) {
            pw_patch_vtable_slot(f1, 17, (void*)hook_D2D1Factory1_CreateDevice,
                                 (void**)&g_orig_D2D1Factory1_CreateDevice);
            ((PW_ComUnk*)f1)->lpVtbl->Release(f1);
        }
    }
    return hr;
}

static HRESULT WINAPI hook_D2D1CreateDevice(void* dxgi_dev, const void* props, void** out_dev) {
    HRESULT hr = g_real_D2D1CreateDevice
                     ? g_real_D2D1CreateDevice(dxgi_dev, props, out_dev)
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

    /* CoCreateInstance shared by Shell (IFileOperation) & GDI/WIC (ColorContext) */
    if ((g_subsys_mask & (PW_SUBSYS_SHELL | PW_SUBSYS_GDI)) &&
        (_stricmp(dll, "ole32.dll") == 0 || _stricmp(dll, "combase.dll") == 0) &&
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

    /* Subsystem 4: GDI dibdrv guards + Direct2D 1.1 ColorContext fallback */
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
