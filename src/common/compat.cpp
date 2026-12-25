#include "longene/compat.hpp"
#include <sstream>

namespace longene {

std::vector<CompatEntry> parse_compat_db(const std::string& text) {
    std::vector<CompatEntry> entries;
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        size_t first = line.find_first_not_of(" \t\r");
        if (first == std::string::npos || line[first] == '#') continue;
        std::istringstream fields(line);
        std::string id, tier;
        if (!(fields >> id >> tier)) continue;
        size_t colon = id.find(':');
        if (colon == std::string::npos) continue;
        try {
            CompatEntry entry;
            entry.vendor_id = static_cast<uint16_t>(
                std::stoul(id.substr(0, colon), nullptr, 16));
            entry.product_id = static_cast<uint16_t>(
                std::stoul(id.substr(colon + 1), nullptr, 16));
            entry.tier = tier;
            std::string rest;
            std::getline(fields, rest);
            size_t start = rest.find_first_not_of(" \t");
            entry.note = start == std::string::npos ? "" : rest.substr(start);
            entries.push_back(entry);
        } catch (...) {
            continue;  // skip malformed lines, never crash on data
        }
    }
    return entries;
}

std::optional<CompatEntry> lookup_compat(const std::vector<CompatEntry>& db,
                                         uint16_t vendor_id,
                                         uint16_t product_id) {
    for (const auto& entry : db)
        if (entry.vendor_id == vendor_id && entry.product_id == product_id)
            return entry;
    return std::nullopt;
}

std::vector<CompatEntry> builtin_compat_db() {
    return parse_compat_db(
        "# PlugWine / Longene-ng hardware compatibility database\n"
        "# VID:PID tier recipe/guidance\n"
        "1209:4c4e 1 PlugWine Practice Software Dongle (WinUSB/HID/SetupAPI/WinSCard self-test)\n"
        "0529:0001 2 Thales/Aladdin Sentinel HASP/LDK USB key -- use Sentinel LDK service-shim (TCP 1947) or hosted aksclass/akshasp/akshhl .sys\n"
        "0529:0600 1 SafeNet eToken Pro/5110 CCID smart-card dongle -- enable pcscd + winscard_longene bridge\n"
        "04b9:0300 2 SafeNet/Rainbow Sentinel SuperPro/UltraPro -- hosted Tier 2 driver or Sentinel Protection Server\n"
        "064f:03e9 0 WIBU CodeMeter CmStick -- install Linux CodeMeter Runtime (TCP 22350) + PlugWine service bridge\n"
        "064f:0bd7 0 WIBU CodeMeter CmStick/M -- install Linux CodeMeter Runtime (TCP 22350) + PlugWine service bridge\n"
        "064f:0bd8 2 WIBU WibuKey WkBox/U -- hosted WibuKey2_64_w100.sys or WkSvLin service bridge (TCP 22347)\n"
        "0a89:0003 2 Guardant Stealth II USB dongle -- hosted grdusb.sys/grdkey.sys + Guardant Control Center (TCP 3189)\n"
        "0a89:0006 2 Guardant Stealth III Sign/Time -- hosted grdusb.sys + Guardant Control Center (TCP 3189)\n"
        "0a89:000c 1 Guardant Code/Sign HID dongle -- hidraw/HID shim + Guardant Control Center (TCP 3189)\n"
        "0a89:0025 1 Guardant Sign/Time CCID/HID -- Guardant Control Center (TCP 3189) + pcscd/hidraw\n"
        "0d7a:0001 2 MARX CRYPTO-BOX USB -- hosted cbusb64_10.sys + MARX CBIOS server bridge (TCP 8765)\n"
        "07c4:a600 2 KEYLOK 2/3 USB dongle -- hosted KMDF usbkey64.Sys or hidraw bridge\n"
        "096e:0006 1 Feitian ROCKEY4 ND HID dongle -- hidraw + hid_longene bridge\n"
        "096e:0201 1 Feitian ePass2003/ROCKEY-ARM CCID -- pcscd + winscard_longene bridge\n"
        "08e6:3437 1 Gemalto/Thales USB SmartCard Reader (CCID) -- pcscd + winscard_longene bridge\n"
        "1050:0407 1 Yubico YubiKey CCID/FIDO -- pcscd + winscard_longene / hidraw\n"
        "0403:6001 1 FTDI FT232R USB-Serial adapter -- persistent COM port via 'plugwine com-ports' + tty backend\n"
        "0403:6010 1 FTDI FT2232H Dual USB-Serial/JTAG -- persistent COM port + WinUSB/tty backend\n"
        "10c4:ea60 1 Silicon Labs CP210x USB-UART -- persistent COM port via 'plugwine com-ports'\n"
        "1a86:7523 1 WCH CH340 USB-Serial -- persistent COM port via 'plugwine com-ports'\n"
        "067b:2303 1 Prolific PL2303 USB-Serial -- persistent COM port via 'plugwine com-ports'\n"
        "0c72:000c 2 PEAK-System PCAN-USB industrial CAN -- Linux SocketCAN (native) or Tier 2 hosted driver\n"
        "21a9:1004 1 Saleae Logic USB analyzer -- WinUSB/usbfs Tier 1 bridge\n"
        "3923:709b 2 National Instruments GPIB-USB-HS -- Tier 2 hosted driver or linux-gpib\n"
        "0000:0000 unsupported placeholder, not a real device\n");
}

}  // namespace longene
