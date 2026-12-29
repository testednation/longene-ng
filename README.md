<p align="center">
  <img src="packaging/plugwine.png" alt="PlugWine Icon" width="112" height="112" />
</p>

<h1 align="center">PlugWine</h1>

<p align="center">
  <strong>Plug Windows USB dongles, software keys, and industrial hardware straight into Linux — in one click.</strong><br/>
  <em>Powered by Longene-ng · Native 64-bit (<code>x86_64</code>) &amp; 32-bit (<code>i386</code>) Linux · Zero kernel blobs</em>
</p>

<p align="center">
  <a href="https://github.com/testednation/longene-ng/releases/tag/v4.5.0">Download v4.5.0</a> ·
  <a href="docs/HOW_TO_USE.md">How to Use</a> ·
  <a href="docs/BEGINNERS.md">Beginner Guide</a> ·
  <a href="docs/WINE_GAPS.md">Wine Gaps Status</a>
</p>

---

<p align="center">
  <img src="screenshots/gui-home.png" alt="PlugWine 1-Click Beginner GUI" width="900" />
</p>

*The built-in zero-dependency 1-click GUI (`plugwine`) — install Wine inline, toggle modular Windows 10/11 Subsystem Translators, fix USB permissions in one click, create isolated App Bottles with curated recipes, fix blank WebView2 windows with PlugWine's live GDI Presentation Bridge, safely unpack `.msix`/`.appx`/`.adix` (ZIP64 + `Registry.dat`) packages, bridge live licence services, watch live dongle/Smart Card I/O, and launch Turnkey Tier 4 Seamless RemoteApp micro-VMs.*

## Quick Start (No Terminal Needed)

1. **Universal single-file runner** (any 64-bit Linux distro):
   Download [`PlugWine-v4.5.0-x86_64.run`](https://github.com/testednation/longene-ng/releases/download/v4.5.0/PlugWine-v4.5.0-x86_64.run), make it executable, and run or double-click it:
   ```bash
   chmod +x PlugWine-v4.5.0-x86_64.run && ./PlugWine-v4.5.0-x86_64.run
   ```
2. **Debian / Ubuntu `.deb`** (adds **PlugWine** to your Applications Menu):
   ```bash
   sudo apt install ./plugwine-v4.5.0-linux-x86_64.deb
   ```
3. **Terminal / Power Users**:
   ```bash
   plugwine                                                # open the 1-click GUI
   plugwine install-wine --portable                        # download portable Wine 11.23 WoW64 inline (no password needed)
   plugwine subsystems list                                # inspect / toggle Windows 10/11 subsystem translators
   plugwine subsystems audit App.exe                       # inspect which PlugWine translators match a PE binary
   plugwine bottle create "Quicken" --recipe finance-quicken  # isolated bottle + WebView2 black-screen fix
   plugwine webview2 setup                                 # 1-click Chromium WebView2 Wine compatibility fix
   plugwine msix unpack App.msix --save                    # safely unpack .msix/.appx/.adix (ZIP64 + VFS + Registry.dat)
   plugwine discover                                       # scan localhost/LAN for Sentinel, CodeMeter, Guardant, FlexNet
   plugwine vm quickstart --disk ~/win11.qcow2 --iso Win.iso  # turnkey KVM micro-VM + Seamless RemoteApp
   plugwine run --bridge-dlls --bottle quicken App.exe
   ```

## What PlugWine Does

- **Modular Windows 10/11 Subsystem Translation Layer** *(7 in-process PE translators + hardware IPC bridge — zero extra PE link dependencies, process-wide multi-DLL IAT hooking across main `.exe` and all dynamically loaded non-system DLLs via `CreateToolhelp32Snapshot` + `LdrRegisterDllNotification` + `LoadLibrary{,Ex}{A,W}`)*:
  - **`webview2`** (`WebView2Loader.dll` / `msedgewebview2.exe`): **Live GDI Presentation Bridge** that fixes Wine's blank/transparent embedded WebView2 bug (`vis=(0,0)-(0,0)` on cross-process `Chrome_WidgetWin_1`) by transparently intercepting `CreateCoreWebView2Environment(WithOptions)`, capturing live in-memory Chromium frames via `CreateStreamOnHGlobal` → `ICoreWebView2::CapturePreview` → `gdiplus.dll`, and `BitBlt`ing them into the exact `get_Bounds()` rect on `parent_hwnd` while `Chrome_RenderWidgetHostHWND` handles real clicks, scrolling, and keyboard input natively. Scopes `dcomp=""` per-app to `AppDefaults\msedgewebview2.exe` so host apps statically importing `dcomp.dll` (like Affinity Studio 3.3+) run out of the box.
  - **`winrt`** (`combase.dll` / `api-ms-win-core-winrt-*`): `RoGetActivationFactory`, `RoActivateInstance`, and **RFC 4122 v5 SHA-1 `RoGetParameterizedTypeInstanceIID`** synthesis + **`Windows.System.DispatcherQueue`** (`GetForCurrentThread`, `DispatcherQueueTimer`), **`Windows.UI.Composition`** (`CompositorController`, `Compositor`, `ICompositorDesktopInterop::CreateDesktopWindowTarget`, `ICompositorInterop::CreateCompositionSurfaceForSwapChain`, `DesktopWindowTarget`, `SpriteVisual`, `CompositionSurfaceBrush`), `AsyncCausalityTracer`, `WebAuthenticationCoreManager`, `UISettings` (`IUISettings3::GetColorValue`), `ApiInformation`, `NetworkInformation` (`IConnectionProfile`), telemetry/education/MSIX runtime classes.
  - **`shell`** (`ole32.dll`, `shell32.dll`, `shcore.dll`): Full `IFileOperation` COM implementation (`CopyItem`/`CopyItems`, `MoveItem`/`MoveItems`, `DeleteItem`/`DeleteItems` recursive, `RenameItem`/`RenameItems`, `NewItem`, `IShellItemArray` enumeration), `GetScaleFactorForMonitor`, `GetDpiForMonitor`, `SetProcessDpiAwareness`, and `Set/GetCurrentProcessExplicitAppUserModelID`.
  - **`dwm`** (`dwmapi.dll`, `user32.dll`, `uianimation.dll`): Win10/11 `DwmSetWindowAttribute`/`DwmGetWindowAttribute` (Dark Mode, rounded corners, Mica backdrop), `DwmIsCompositionEnabled`, `DwmExtendFrameIntoClientArea`, `RegisterTouchWindow`/`SetGestureConfig`, `SetProcess/ThreadDpiAwarenessContext`, and full zero-dep **Windows `UIAnimation` COM** (`IUIAnimationManager`, `IUIAnimationTimer`, `IUIAnimationTransitionLibrary`, `Variable`, `Storyboard`, `Transition`).
  - **`gdi`** (`gdi32.dll`, `d2d1.dll`, `dxgi.dll`, `d3d11.dll`, `d3dcompiler_47.dll`, `windowscodecs.dll`):
    - **Direct2D 1.1–1.7 Translator**: `ID2D1ColorContext1` backed by an LCMS2-verified 1008-byte IEC 61966-2.1 sRGB ICC v2.1 profile (`ID2D1DeviceContext5` DXGI/Simple color context), `ID2D1EffectContext1`/`2` (`GetMaximumSupportedFeatureLevel`, `CheckFeatureSupport`, `LoadPixelShader`/`IsShaderLoaded`, `CreateTransformNodeFromEffect`), `ID2D1TransformGraph` & `ID2D1DrawInfo`, `ID2D1GradientStopCollection1` wrapper/unwrapper, `ID2D1Geometry::Widen`/`Outline`/`CombineWithGeometry`, `ID2D1CommandList::Close` state guard, `GetImageLocalBounds`/`GetImageWorldBounds`, `CreateSharedBitmap(IWICBitmapLock)` real pixel upload, built-in `CLSID_D2D1*` metadata & passthrough fallback, and **upstream Wine 11.x `d2d_effect_create` missing-`QI(ID2D1EffectImpl)` bug fix** (64-slot static factory trampoline).
    - **DXGI 1.5 & D3DCompiler Translators**: `IDXGIDevice4` (`OfferResources1`/`ReclaimResources1`), `IDXGIFactory2::CreateSwapChainForComposition` → `CreateSwapChainForHwnd`, `DXGIDeclareAdapterRemovalSupport`, and `D3DReflect` → `ID3D11ShaderReflection::GetMinFeatureLevel`.
    - **GDI `dibdrv` & WIC Guards**: `RoundRect(w<2 || h<2)` → `Rectangle` fallback + degenerate `<2`-point `Polyline`/`Polygon`/`PolyPolyline`/`PolyPolygon` guards + `IWICPixelFormatInfo::GetColorContext` sRGB Exif fallback.
  - **`appmodel`** (`kernelbase.dll`, `kernel32.dll`): `GetCurrentPackageFullName`, `GetCurrentPackageFamilyName`, `GetCurrentPackageId`, `GetPackagesByPackageFamily`, `AppPolicyGetProcessTerminationMethod`, and `AppPolicyGetThreadInitializationType`.
  - **`wts`** (`wtsapi32.dll`, `kernel32.dll`): `WTSGetActiveConsoleSessionId`, `WTSOpenServerW/A`, `WTSQuerySessionInformationW`, and tracked `WTSFreeMemory`.
  - Intercepts both PE IAT imports (across main `.exe` and every loaded non-system DLL) and dynamic `GetProcAddress`/`LoadLibraryExA/W` lookups, auto-resolves sibling `<exe>.config` `<probing privatePath="..."/>` & nested SxS assembly folders into `WINEPATH` (fixes Autodesk ODIS & hybrid installers), guards cross-arch (`IsWow64Process`) child injection, exports live hit telemetry (`LongeneSubsysGetMask`/`LongeneSubsysGetHits`/`LongenePatchedModuleCount`), and is controllable per layer via `PLUGWINE_SUBSYS`, `plugwine subsystems`, and the GUI **Subsystems** tab.
- **1-Click Beginner GUI (`plugwine`)**: visual `.exe` file picker, **My Saved Apps** library with 1-click Linux Applications Menu shortcuts, **Subsystems** translator toggles, **App Bottles & Curated Recipes**, drag-and-drop **MSIX / AppX Unpacker**, 1-click **WebView2 Black-Login Fix**, **Fix USB Permissions**, inline **Wine 11.23 WoW64 installer** (distro package manager or passwordless portable Wine), 32-bit WoW64/VC++/WineASIO health checks, **LAN Licence Server Scanner**, **Live I/O Activity Monitor**, and **Turnkey Tier 4 Micro-VM / Seamless RemoteApp** controls.
- **Open-Source App Bottles, WebView2 Fix & Safe ZIP64 MSIX/ADIX Unpacker** *(closes top CrossOver gaps)*:
  - Curated isolated Wine bottles (`finance-quicken`, `cad-solidworks`, `creative-affinity`, `audio-daw`, `industrial-plc`, `legacy-32bit`) with 1-click `vcrun`, `.NET`, `corefonts`, `DXVK`, `WebView2`, and `WineASIO` setup.
  - **WebView2 Wine Fix**: writes official Edge WebView2 `AdditionalBrowserArguments` (`--no-sandbox --disable-gpu --disable-gpu-compositing --disable-gpu-sandbox --disable-software-rasterizer --disable-direct-composition`) & optional `BrowserExecutableFolder` policies + per-app `AppDefaults\msedgewebview2.exe` `dcomp=""` override.
  - **Safe ZIP64 MSIX / AppX / ADIX Unpacker**: unpacks large ZIP64 `.msix`/`.appx`/`.adix` packages safely (zero Store / `Add-AppxPackage` needed), URL-decodes `VFS/` paths, parses `AppxManifest.xml` (including `uap10:Parameters`), exports binary `Registry.dat` (`regf` hives with VFS token expansion) into Wine-importable `.reg` files, and saves runnable `.exe` entry points directly into **My Apps**.
- **64-bit & 32-bit Wine Hardware & Launcher Shims**:
  - `longene_wine{,32}.dll` + `longene_launcher{,32}.exe`: `CreateFileA/W`, `DeviceIoControl`, `ReadFile`, `WriteFile`, `CancelIo`/`CancelIoEx`, `GetOverlappedResult` (`OVERLAPPED` event signaling), `WM_DEVICECHANGE` hot-plug broadcasts, same-arch `CreateProcessA/W` child injection propagation, and **managed `.NET` CLR detection** (`IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR`) so `.NET 4.8` apps like SOLIDWORKS eDrawings launch cleanly without pre-`_CorExeMain` remote-thread faults.
  - `winusb_longene{,32}.dll`, `hid_longene{,32}.dll`, `setupapi_longene{,32}.dll`, and `winscard_longene{,32}.dll`: WinUSB, HID, SetupAPI device-interface discovery, and WinSCard Smart Card / CCID token forwarding (target-process-only hooking).
- **Real User-Space Hardware Backends & Persistent Driver Registry**:
  - Linux `hidraw` (`/dev/hidraw*`), `tty` serial (`/dev/ttyUSB*`/`/dev/ttyACM*` + RS-485), `parport` (`/dev/parport*` legacy LPT), deterministic USB Descriptor & URB Replay backend, 26-device Hardware Compatibility DB, and persistent `DriverRegistry` + INF `AddReg` parser wired into `Zw*Key` inside the seccomp `.sys` sandbox (64-bit & 32-bit).
- **Commercial Licence Service Bridge & Remote LAN Dongle Relay**: persistent TCP proxy + LAN auto-discovery (`plugwine discover`) + token-authenticated remote dongle sharing (`plugwine share` / `plugwine connect`), covering CodeMeter, Guardant, Sentinel, WibuKey, MARX, FlexNet/Autodesk, PACE iLok, and Steinberg eLicenser.
- **Tier 3 VFIO & Turnkey Tier 4 KVM Seamless Micro-VM**: PCI BAR/DMA/IRQ data path (`plugwine pci-probe`) and turnkey QEMU/KVM + OVMF + USB passthrough + FreeRDP Seamless RemoteApp (`plugwine vm quickstart` & `plugwine vm launch-app`) for Ring-0 kernel drivers and full GPU-dependent Windows suites.

### Real-World Desktop App Showcases

<p align="center">
  <img src="screenshots/paintnet-5.png" alt="Paint.NET 5.2.1 running live on Linux via PlugWine v4.5.0" width="285" />
  <img src="screenshots/affinity-studio-3.png" alt="Affinity Studio 3.3.4 running live on Linux via PlugWine" width="285" />
  <img src="screenshots/pace-ilok-license-manager.png" alt="PACE iLok License Manager v5.10.5 running live on Linux via PlugWine" width="285" />
</p>
<p align="center">
  <img src="screenshots/xara-designer-pro-plus.png" alt="Xara Designer Pro+ v25.1 running on Linux under PlugWine" width="285" />
  <img src="screenshots/solidworks-edrawings-2027.png" alt="SOLIDWORKS eDrawings 2027 SP0 running on Linux under PlugWine" width="285" />
  <img src="screenshots/webview2-gdi-bridge.png" alt="SOLIDWORKS 2024 SP0.1 WebView2 UI rendered live via PlugWine GDI Bridge" width="285" />
</p>

*Top row: **Paint.NET 5.2.1** (`.NET 11.0`, Direct2D 1.1–1.7, DXGI 1.5, WinRT Composition, `UIAnimation`, and `D3DReflect` translators — crash-free live editor window), **Affinity Studio 3.3.4** (ZIP64 MSIX + per-app `AppDefaults\msedgewebview2.exe` `dcomp` fix), and **PACE iLok License Manager v5.10.5**. Bottom row: **Xara Designer Pro+ v25.1** (`IFileOperation` + `dibdrv` guard), **SOLIDWORKS eDrawings 2027 SP0** (`.NET 4.8`), and **SOLIDWORKS 2024 SP0.1 Installation Manager** (WebView2 Live GDI Presentation Bridge).*

## Build From Source

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j
ctest --test-dir build --output-on-failure
```

Optional sanitizers (`ASan+UBSan`):

```bash
cmake -S . -B build-asan -DLONGENE_SANITIZERS=ON
cmake --build build-asan -j && ctest --test-dir build-asan
```

## Non-Goals

No dongle emulation, no licence-response synthesis, no patching out licence checks, no kernel anti-cheat/DRM support, and no loading arbitrary `.sys` files into the Linux kernel. The physical or legitimately licensed device must be present and answer for itself, exactly as on Windows.

## Repository Layout

| Path | Contents |
|---|---|
| `broker/` | `longened` device broker (PnP, INF, policy, routing) |
| `host/` | `longene-host` sandboxed driver host + 64/32-bit `.sys` shims |
| `backends/` | usbfs / tty / hidraw / parport / sg / VFIO / TAP backends |
| `wine-client/` | 64-bit & 32-bit Wine shims (`longene_wine`, `subsys_shim`, `winusb`, `hid`, `setupapi`, `winscard`) |
| `kernel/` | Optional `longene.ko` shim (C11, DKMS) |
| `vm/` | Tier 4 KVM micro-VM & Seamless RemoteApp provisioning |
| `tools/` | `longenectl` CLI + `plugwine` 1-click wrapper |
| `include/`, `src/common/` | Shared C++23 library (GUI, Subsystems, Bottles, WebView2, MSIX, Wine/USB installers, Registry, Net Relay, HW backends) |
| `packaging/` | Icons (`plugwine.png`, `plugwine.svg`), `.desktop` launcher, udev & systemd units |
| `tests/` | Unit tests, synthetic drivers, HIL and fuzz harnesses |

<!-- latest-release:start -->
## Latest Release: PlugWine 4.5.0 *(powered by Longene-ng)*

Released 2026-12-29. [Release notes](https://github.com/testednation/longene-ng/releases/tag/v4.5.0)

Downloads:
- [PlugWine-v4.5.0-x86_64.run](https://github.com/testednation/longene-ng/releases/download/v4.5.0/PlugWine-v4.5.0-x86_64.run) *(1-click universal Linux runner)*
- [plugwine-v4.5.0-linux-x86_64.deb](https://github.com/testednation/longene-ng/releases/download/v4.5.0/plugwine-v4.5.0-linux-x86_64.deb)
- [plugwine-v4.5.0-linux-x86_64.tar.gz](https://github.com/testednation/longene-ng/releases/download/v4.5.0/plugwine-v4.5.0-linux-x86_64.tar.gz)
- [plugwine-v4.5.0-linux-i386.tar.gz](https://github.com/testednation/longene-ng/releases/download/v4.5.0/plugwine-v4.5.0-linux-i386.tar.gz)
- [SHA256SUMS.txt](https://github.com/testednation/longene-ng/releases/download/v4.5.0/SHA256SUMS.txt)

<!-- latest-release:end -->

**Mirrors:** [GitHub](https://github.com/testednation/longene-ng) · [GitLab](https://gitlab.com/ibay770/longene-ng) · [GitFlic](https://gitflic.ru/project/ibay770/longene-ng)
