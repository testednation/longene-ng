# Dongle manufacturers: will the installer work with Longene-ng?

Checked 2026-12-16 against each maker's current official
distribution. "Works" here means: can Longene-ng use what the
installer contains, with the real dongle plugged in? Run
`longenectl check-installer <file>` on any package to classify it
yourself; it never executes vendor code.

| Maker / family | What they ship | Longene-ng verdict |
|---|---|---|
| Thales Sentinel / HASP / LDK (ex-Gemalto, SafeNet, Aladdin) | GUI/command-line runtime installer (`HASPUserSetup.exe`, `haspdinst.exe`) via support portal, EULA click | **Service runtime.** Installs licence-manager service + USB driver. Needs service shim or Tier 4 micro-VM; INF alone is not the product. |
| WIBU CodeMeter / WibuKey | `CodeMeterRuntime.exe` (~222 MB) / MSI, admin rights | **Service runtime.** Same shape as Sentinel: service + driver + web admin. Tier 4 or service shim. |
| Guardant (Aktiv) | `GrdDrivers.exe` / `GrdDriversEN.msi`; newer dongles HID | **Mixed.** Newer models driverless/HID (Tier 1). Older Stealth needs the INF driver package (hosted-driver path). |
| Senselock / SenseShield Virbox | Driver zip (`senselock_windows_*.zip`), Elite5/Virbox runtime service | **Mixed.** Older Elite = INF package; Virbox = licence service (Tier 4 / shim). Some models HID. |
| Feitian ROCKEY | Old ROCKEY4 INF+.sys (VID 096E); newer ROCKEY-ARM/ND driverless | **Mixed.** Old = INF package; new = HID/driverless Tier 1. |
| KEYLOK | `Install.exe` utility; KL3 driverless HID, KEYLOK2 USB driver (`usbkey.sys`) + optional server | **Mixed.** KL3 Tier 1; KEYLOK2 INF/hosted path, network mode adds a server service. |
| Microcosm Dinkey / Dinkey Pro | Dinkey Pro driverless (built-in Windows drivers, Linux udev script); legacy Dinkey `setupdrv` (`usbkey.sys`/`ddusbkey.sys`, EOL) | **Driverless** for Pro (Tier 1). Legacy = INF/hosted path, drivers ageing out of Windows policy. |
| SecuTech UniKey | Driverless by design, SDK only | **Driverless** (Tier 1 HID-style). Nothing to install. |
| Matrix (TechnoData) Matrixlock | API download; HID mode, no proprietary USB driver (hw ≥5.0) | **Driverless** (Tier 1) for current hardware; legacy LPT/USB drivers in API bundle. |
| MARX CryptoBox | `CBUSetup.exe` self-extracting driver installer, quiet switches, merge module | **INF package inside an installer.** Extract, then hosted-driver path; COM objects may need Wine registration. |
| Eutron SmartKey | Legacy; Eutron folded into Gemalto → Thales Sentinel HL | **Legacy INF** if you still have the package; no current official installer. Plan on Sentinel path. |

## Verified on the real files (2026-12-16)

Downloaded from the makers' official sites and classified with
`check-installer` (nothing was run):

- **Guardant `GrdDrivers.exe`** (12,067,928 B, sha256
  `711bdbcc…f12`): WiX Burn bundle, payload compressed —
  *installer only* until extracted on Windows/Wine. The MSI
  inside is the INF package the hosted path wants.
- **KEYLOK `install072026.zip` → `Install.exe`** (6,189,016 B,
  sha256 `6e005872…90`): .NET installer with embedded INF
  packages for x86/x64/ARM64 (`usbkey.sys`, `usbkey64.sys`,
  co-installer, VID_07F2&PID_0001) plus optional `klserver`
  network service. Standalone mode = INF/hosted path; network
  mode = service runtime. The outer ZIP extracts with
  `longenectl extract-installer` (verified 2.6.0, byte-identical
  `Install.exe`); the .NET installer's embedded payload is not an
  embedded ZIP, so that step still needs the maker's INF folder or
  a disposable Windows/Wine extraction.
- **MARX `CBUSetup_13Oct2025.zip` → `CBUSetup.exe`** (3,940,600 B,
  sha256 `95050dea…6`): *INF driver package* — `cbusb*.inf/.sys/.cat`
  for x86/x64/ARM64 visible. The outer ZIP extracts with
  `longenectl extract-installer`; the inner `CBUSetup.exe` payload
  is not an embedded ZIP, so that step still needs the maker's INF
  folder or a disposable Windows/Wine extraction before
  `longenectl install`.
- **WIBU CodeMeter Runtime 9.10b** (184 MB): public download, no
  account; not fetched (size), classified service runtime from
  WIBU's distribution shape.
- **Thales Sentinel LDK Runtime 10.41** (51 MB zip): public after
  EULA accept on the support portal; download window needs a
  human click to finish, so not yet classified from the file.
- **Senselock** 3.1.0.0 zip link is dead (senselock.ru); older
  packages circulate via resellers — treat as legacy INF.

## How to check your own package

```sh
longenectl check-installer HASPUserSetup.exe
longenectl check-installer drivers.zip
longenectl extract-installer drivers.zip            # unpack, never runs it
longenectl extract-installer setup.exe --out drivers-out
```

`check-installer` reports the installer kind (NSIS/Inno/MSI/ZIP/…),
any embedded `.inf`/`.sys`/`.cat`/`.msi` files it can see, service
components, and a plain-language verdict. It does not run the
installer.

`extract-installer` (2.6.0) unpacks the payload without executing
vendor code when the payload is a ZIP archive (stored or deflate
entries) or a ZIP embedded in a Windows program (self-extracting
style). It refuses absolute paths, `..` traversal, symlinks,
duplicates and oversized archives, and never overwrites existing
files unless the output folder is empty or `--force` is given. It
then names the INF driver package folders it found and the exact
next command (`longenectl install <folder>`). MSI, WiX Burn, NSIS,
Inno Setup and InstallShield payloads cannot be unpacked yet:
the command detects them and explains what to do instead (ask the
maker for the INF folder, or unpack in a disposable Windows/Wine
setup) rather than pretending to succeed.

## Honest limits

- No vendor package above has been run end-to-end with its real
  dongle yet; classification is from the makers' current
  distribution shape, verified per-file with `check-installer`
  where a public download exists.
- Service-runtime families (Sentinel, CodeMeter, Virbox) are the
  hard case: the driver is only half the product. Tier 4
  micro-VM is the reliable route today; a service shim is roadmap.
- Driverless/HID families are the easy win: Tier 1 needs no
  installer at all, just the dongle and `longenectl plan`.
