# How to Use PlugWine (powered by Longene-ng)

PlugWine lets you run Windows dongle-protected and industrial-hardware applications on Linux (64-bit `x86_64` and 32-bit `i386`) without rebooting into Windows and without loading untrusted `.sys` drivers into the Linux kernel.

---

## 1. Install & Open the 1-Click GUI (Easiest Way)

### Option A — Universal Single-File Runner (Any 64-bit Linux Distro)
```bash
chmod +x PlugWine-v4.2.0-x86_64.run
./PlugWine-v4.2.0-x86_64.run
```
Double-click or run it once — it unpacks into `~/.cache/plugwine-v4.2.0` and immediately opens the **PlugWine** 1-click GUI.

### Option B — Debian / Ubuntu (64-bit `.deb`, adds Applications Menu icon)
```bash
sudo apt install ./plugwine-v4.2.0-linux-x86_64.deb
```
Then click **PlugWine** in your Applications Menu (or run `plugwine`) to open the 1-click graphical interface — no terminal commands required! If Wine or USB permissions are missing, click **Install Wine Now** or **Fix USB Permissions** right inside the GUI.

### Option C — Portable Tarball (64-bit `x86_64` or 32-bit `i386`)
```bash
# 64-bit Linux:
tar -xzf plugwine-v4.2.0-linux-x86_64.tar.gz
cd plugwine-4.2.0 && ./plugwine

# Or 32-bit Linux (i386, supports native 32-bit .sys drivers):
tar -xzf plugwine-v4.2.0-linux-i386.tar.gz
cd plugwine-4.2.0-i386 && ./plugwine
```

### Option D — Build From Source
```bash
# 64-bit Linux + 64-bit & 32-bit Windows PE Wine/WinUSB/HID/SetupAPI/WinSCard shims:
cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
cmake --build build -j

# Optional 32-bit Linux (i386) build (requires g++-multilib lib32z1-dev):
cmake -S . -B build-i386 -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_FLAGS="-m32" -DCMAKE_CXX_FLAGS="-m32" -DCMAKE_EXE_LINKER_FLAGS="-m32" \
  -DZLIB_LIBRARY=/usr/lib32/libz.so -DZLIB_INCLUDE_DIR=/usr/include
cmake --build build-i386 -j
```

### Installing Wine, Bottles, WebView2 Fix, MSIX & USB Permissions Inline
- **In the 1-click GUI (`plugwine`)**:
  - Click **Install Wine Now** (or **Portable (No Password)**) if Wine is missing.
  - Use **Step 2 → App Bottles** to create isolated Wine bottles with curated recipes (`Quicken/QuickBooks + WebView2 Fix`, `CAD/SOLIDWORKS`, `Creative/MSIX`, `Pro Audio DAW`, `Industrial/PLC`, `Legacy 32-Bit`).
  - Use **Step 2 → MSIX / AppX** to drop any `.msix`/`.appx` package and automatically register it in **My Saved Apps** without Microsoft Store.
  - Click **Show Details** for 1-click **Fix WebView2**, 32-bit WoW64/VC++/WineASIO checks, LAN licence scanning, Live I/O Activity, and **Turnkey Tier 4 Micro-VM / Seamless RemoteApp**.
- **From the terminal**:
```bash
plugwine install-wine --portable                            # download portable Wine (no password)
plugwine bottle recipes                                     # list curated CrossTie-style app recipes
plugwine bottle create "Quicken" --recipe finance-quicken   # isolated bottle + WebView2 fix
plugwine webview2 setup [--cab WebView2Fixed.cab]           # fix black WebView2 login windows
plugwine msix unpack App.msix --save                        # safely unpack .msix/.appx & save to My Apps
plugwine vm check                                           # inspect KVM/QEMU/OVMF/FreeRDP readiness
plugwine vm quickstart --disk ~/win11.qcow2 --iso Win.iso   # turnkey KVM micro-VM + RDP forwarding
plugwine vm launch-app --app 'C:\Program Files\App\App.exe' # open VM app as seamless Linux window
plugwine discover [host...]                                 # scan localhost + LAN licence servers
plugwine hw-probe                                           # inspect USB, hidraw, serial, parport & Compat DB
plugwine run --bridge-dlls --bottle quicken App.exe
```

Check your machine readiness at any time:
```bash
plugwine start    # beginner-friendly check + next steps
plugwine doctor   # detailed host capabilities (USB, udev, Wine/WoW64/VC++, WebView2, WineASIO, CCID, KVM/QEMU/FreeRDP)
```

---

## 2. Try It With No Hardware (Software Dongle)

Test the entire Wine → IPC → Broker → Driver path without any USB dongle plugged in:

```bash
# 1. Interactive step-by-step demo:
longenectl demo

# 2. Quick self-test over a real Unix socket:
longenectl software-dongle --selftest

# 3. Start the broker daemon serving the synthetic software dongle:
longened --software-dongle &

# 4. Run any Windows .exe under Wine with Longene's device shim injected:
longenectl run /path/to/your_app.exe
```

`longenectl run` automatically:
1. Detects whether `your_app.exe` is **64-bit (`PE32+`)** or **32-bit (`PE32`)**.
2. Starts a localhost-only TCP ↔ Unix-socket bridge (`LONGENE_BROKER_TCP`).
3. Injects `longene_wine.dll` (64-bit) or `longene_wine32.dll` (32-bit) via `longene_launcher{,32}.exe`, intercepting `CreateFileA/W`, `DeviceIoControl`, and `CloseHandle` for `\\.\...` device paths while leaving normal files untouched.

> **32-bit Windows apps under Wine**: `longene_wine32.dll`, `longene_launcher32.exe`, `winusb_longene32.dll`, and `hid_longene32.dll` are shipped in every release. On 64-bit Linux desktops, make sure `wine32` / WoW64 is installed (`sudo dpkg --add-architecture i386 && sudo apt update && sudo apt install wine32`).

### WinUSB / HID Drop-In Shims
If a Windows program uses `winusb.dll` or `hid.dll`, place `winusb_longene.dll` / `hid_longene.dll` (or the `32` variants for 32-bit apps) next to the app as `winusb.dll` / `hid.dll` and run with:
```bash
WINEDLLOVERRIDES="winusb,hid=n,b" longenectl run /path/to/app.exe
```

---

## 3. Use With Commercial Software-Dongle & Network Licence Services

Many dongles and software keys (CmActLicense, Guardant DL/SL, Sentinel SL, WibuKey, MARX CBIOS) talk to a localhost TCP licence service. Use `longenectl service-shim` to inspect known ports, proxy a Linux/remote daemon onto localhost, or supervise a Windows licence service under Wine:

```bash
# List known commercial licence service profiles & default TCP ports:
longenectl service-shim --list

# Self-test the persistent TCP service-shim:
longenectl service-shim --selftest

# Example 1: Proxy WIBU CodeMeter Runtime (TCP 22350):
longenectl service-shim --proxy 22350 <server-ip>:22350

# Example 2: Proxy Guardant Control Center (Guardant DL/SL, TCP 3189):
longenectl service-shim --proxy 3189 <server-ip>:3189

# Example 3: Proxy WIBU WibuKey WkLAN Server (TCP 22347):
longenectl service-shim --proxy 22347 <server-ip>:22347

# Example 4: Proxy MARX CRYPTO-BOX CBIOS Server (TCP 8765):
longenectl service-shim --proxy 8765 <server-ip>:8765

# Example 5: Proxy Thales Sentinel LDK (hasplms, TCP 1947):
longenectl service-shim --proxy 1947 <server-ip>:1947

# Example 6: Supervise a Windows licence service .exe under Wine with auto-restart:
longenectl service-shim --run-wine /path/to/hasplms.exe --port 1947
```

---

## 4. Unpack, Install & Sandbox Real Vendor `.sys` Drivers

Never run untrusted vendor setup `.exe` installers blindly as root. Longene-ng unpacks ZIP, Authenticode-signed SFX ZIP (with automatic Microsoft `SZDD` `.sy_` → `.sys` expansion), MSI/MSM, CAB, PE `.rsrc`, NSIS, and Inno payloads **without executing any vendor code**:

```bash
# 1. Inspect an installer safely:
longenectl check-installer VendorDriverSetup.exe

# 2. Extract its driver files without running it:
longenectl extract-installer VendorDriverSetup.exe --out ./unpacked

# 3. Hash-pin and install the extracted INF/.sys folder into your driver store:
longenectl install ./unpacked
longenectl drivers

# 4. Test DriverEntry inside Longene's seccomp/rlimit sandbox:
longene-host load ./unpacked/vendor_driver.sys --call-entry

# 5. Plug in hardware, check the plan, and start the broker:
longenectl probe
longenectl plan
longened
```

---

## 5. Industrial Hardware: Serial COM, Tier 3 PCI/VFIO & Tier 4 Micro-VM

```bash
# Persistent USB-serial COM port names (same adapter -> same COMn across replugs):
longenectl com-ports

# Tier 3 PCI / IOMMU / VFIO device readiness scan:
longenectl pci-probe

# Tier 4 KVM micro-VM provisioning (uses your own licensed Windows ISO):
longenectl vm plan --iso /path/to/windows.iso --disk ~/longene-win.qcow2
longenectl vm create --iso /path/to/windows.iso --disk ~/longene-win.qcow2

# Generate a seamless FreeRDP RemoteApp command & .rdp profile:
longenectl vm rdp --app 'C:\Program Files\MyApp\app.exe' --out myapp.rdp
```
