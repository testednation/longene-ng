# Closing Wine's device gaps — status

Wine runs Windows *programs* well, but hardware access is where it
stops: vendor `.sys` drivers cannot load, WinUSB/HID/serial support
is partial, and there is no PnP/driver-store story. Longene-ng fills
exactly that layer. Honest status per gap:

| Gap | Longene-ng answer | Status |
|---|---|---|
| Vendor `.sys` won't load | PE loader + 100+ `ntoskrnl`/`HAL`/`USBD`/`KMDF` shims + sandboxed host (Tier 2) | Working: synthetic `.sys` full I/O + 5 real signed commercial USB `.sys` drivers (`cbusb64_10.sys`, `usbkey64.Sys`, `grdusb.sys`, `grdkey.sys`, `WibuKey2_64_w100.sys`) pass sandboxed `DriverEntry` |
| INF / driver install | INF parser + hash-pinned driver store + Authenticode SFX ZIP / `SZDD` `.sy_` / PE `.rsrc` / MSI / CAB extractor | Working (proven on MARX, KEYLOK, Guardant, and WibuKey 6.72 installers) |
| Which driver for which device | Broker policy + claiming + `longenectl plan` | Working |
| WinUSB (`winusb.dll`) | 64-bit & 32-bit `winusb_longene{,32}.dll` Wine shims + URB/usbfs IOCTL dispatch | Working (live Wine 9.0 + FakeUsbBackend + SoftwareDongle + `usbfs` host dispatch) |
| HID reports (`hid.dll`) | 64-bit & 32-bit `hid_longene{,32}.dll` Wine shims + GET/SET_REPORT over control transfers | Working (live Wine 9.0 + FakeUsbBackend + SoftwareDongle + `usbfs` host dispatch) |
| Serial DCB / COM config | DCB→termios translation + persistent COM mapping | Working (mark/space/1.5-stop approximated, warned) |
| KMDF drivers | Genuine 48-byte `WDF_BIND_INFO` + KMDF function table (`WdfDriverCreate`, `WdfDeviceCreate`, `WdfIoQueueCreate`, `WdfRequest*`, `WdfObjectGetTypedContextWorker`) | Working (`usbkey64.Sys` KMDF 1.15 binds & succeeds `DriverEntry`) |
| App ↔ driver IOCTL | Binary-safe IPC + 64-bit & 32-bit Wine shim DLLs (`longene_wine{,32}.dll`) + `longenectl run` loopback bridge | Working (live Wine 9.0 tested against `longened --software-dongle` and sandboxed `longene-host serve`) |
| Licence services & software dongles | Persistent multi-request TCP proxy + Wine service supervisor (`longenectl service-shim`) | Working (verified live with WIBU CodeMeter 9.10b + `CmDust.exe` and Guardant Control Center 4.6.0 + `license_wizard` + Wine client) |
| DMA/IRQ industrial cards | Tier 3 VFIO user-space data path (`LinuxVfioBackend` / `FakeVfioBackend`), `longenectl pci-probe`, `longene.ko` UAPI v2 | Data path & unit tests working (policy-gated off by default; physical VT-d card validation pending) |
| Storage/anti-tamper drivers | Tier 4 KVM micro-VM provisioning + RemoteApp `.rdp` generator (`longenectl vm plan|create|rdp`) | Provisioning & RemoteApp CLI working; policy-gated off by default |
| Anti-cheat/security filters | Honestly refused (whole-machine) | By design |

## Closing Wine's Windows 10/11 Subsystem Gaps (v4.3–v4.5)

Beyond hardware/dongles, modern commercial Windows desktop apps depend on Windows 10/11 WinRT, Direct2D 1.1–1.7, DXGI 1.5, UIAnimation, WebView2, and MSIX APIs that are missing or stubbed in upstream Wine 11.x. PlugWine injects zero-extra-dependency in-process translators (`longene_wine{,32}.dll`, importing only `KERNEL32.dll`, `msvcrt.dll`, `WS2_32.dll`) process-wide across the main executable and every dynamically loaded non-system DLL (`CreateToolhelp32Snapshot` + `LdrRegisterDllNotification` + `LoadLibrary{,Ex}{A,W}`):

| Subsystem Gap | PlugWine Translator | Live-Verified Result |
|---|---|---|
| Embedded Edge WebView2 blank/transparent UI | Live GDI Presentation Bridge (`CapturePreview` → `gdiplus` → `BitBlt`) + per-app `AppDefaults\msedgewebview2.exe` `dcomp=""` | Working: SOLIDWORKS 2024 SP0.1 IM live interactive pages + Affinity Studio 3.3.4 |
| Direct2D 1.1–1.7 (`ColorContext1`, `EffectContext1/2`, `GradientStopCollection1`, `Widen`/`Outline`/`Combine`, `TransformGraph`/`DrawInfo`, `CommandList::Close`, `GetImageLocalBounds`, `CreateSharedBitmap(IWICBitmapLock)`, Wine `d2d_effect_create` QI bug, missing built-in effects) | Full zero-dep Direct2D 1.1–1.7 COM translator + LCMS2-verified 1008-byte IEC 61966-2.1 sRGB ICC profile + 64-slot effect factory trampoline | Working: Paint.NET 5.2.1 (.NET 11.0) launches crash-free to live main editor window with all 4 palettes (`Tool`, `Colors`, `History`, `Layers`) |
| DXGI 1.5 & Composition SwapChain | `IDXGIDevice4` (`OfferResources1`/`ReclaimResources1`), `CreateSwapChainForComposition` → `CreateSwapChainForHwnd`, `DXGIDeclareAdapterRemovalSupport` | Working: verified live on Paint.NET 5.2.1 & 21-check Wine 11.23 suite |
| D3DCompiler shader reflection (`vkd3d` stub) | `D3DReflect` → `ID3D11ShaderReflection::GetMinFeatureLevel` computed from `GetDesc().Version` | Working: unblocks ComputeSharp / Paint.NET 5.2.1 D2D1 pixel shaders |
| WinRT `DispatcherQueue` & `Windows.UI.Composition` | `Windows.System.DispatcherQueue` + `CompositorController` / `Compositor` (`ICompositorDesktopInterop`, `ICompositorInterop`, `DesktopWindowTarget`, `SpriteVisual`, `CompositionSurfaceBrush`) + RFC 4122 v5 `RoGetParameterizedTypeInstanceIID` | Working: verified live on Paint.NET 5.2.1 & Power BI / WinRT probes |
| Windows `UIAnimation` COM stubs | Full zero-dep `IUIAnimationManager`, `IUIAnimationTimer` (`QPC`), `IUIAnimationTransitionLibrary`, `Variable`, `Storyboard`, `Transition` | Working: Paint.NET 5.2.1 reports `Animations: True` |
| Modern Shell / `IFileOperation` & GDI `dibdrv` crashes | Full `IFileOperation` COM + `RoundRect`/`Polyline`/`Polygon` guards | Working: Xara Designer Pro+ v25.1 & SOLIDWORKS eDrawings 2027 SP0 |
| ZIP64 MSIX / AppX / ADIX & `.exe.config` `privatePath` | Safe ZIP64 unpacker + `Registry.dat` (`regf`) `.reg` exporter + automatic `<probing privatePath>` → `WINEPATH` | Working: Affinity Studio 3.3.4 & Autodesk ODIS probing |

## Beginner path today

1. `plugwine` — open the 1-click GUI (or `longenectl start` in a terminal).
2. `plugwine install-wine --portable` — install portable Wine 11.23 WoW64 inline (no password needed).
3. `plugwine install <vendor driver folder>` — installs + hash-pins vendor drivers.
4. `plugwine plan` — plain-language hardware/driver readiness check.
5. `plugwine run <app.exe>` — runs the Windows app under Wine with automatic 64-bit/32-bit hardware + Windows 10/11 subsystem translation.
