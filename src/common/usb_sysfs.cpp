#include "longene/usb.hpp"
#include <filesystem>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;
namespace longene {
namespace {
std::string read_trim(const fs::path& p) {
    std::ifstream in(p);
    if (!in) return {};
    std::string s;
    std::getline(in, s);
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' '))
        s.pop_back();
    return s;
}
}  // namespace

bool parse_hex_u16(const std::string& text, uint16_t& out) {
    if (text.empty() || text.size() > 6) return false;
    unsigned long v = 0;
    std::istringstream ss(text);
    ss >> std::hex >> v;
    if (ss.fail() || v > 0xffff) return false;
    out = static_cast<uint16_t>(v);
    return true;
}

std::vector<DeviceInfo> enumerate_usb_sysfs(const std::string& root) {
    std::vector<DeviceInfo> devices;
    std::error_code ec;
    if (!fs::exists(root, ec)) return devices;
    for (const auto& entry : fs::directory_iterator(root, ec)) {
        const fs::path dir = entry.path();
        uint16_t vid = 0, pid = 0;
        if (!parse_hex_u16(read_trim(dir / "idVendor"), vid)) continue;
        if (!parse_hex_u16(read_trim(dir / "idProduct"), pid)) continue;
        DeviceInfo info;
        info.vendor_id = vid;
        info.product_id = pid;
        uint16_t cls = 0, sub = 0, proto = 0;
        if (parse_hex_u16(read_trim(dir / "bDeviceClass"), cls))
            info.usb_class = static_cast<uint8_t>(cls);
        if (parse_hex_u16(read_trim(dir / "bDeviceSubClass"), sub))
            info.usb_subclass = static_cast<uint8_t>(sub);
        if (parse_hex_u16(read_trim(dir / "bDeviceProtocol"), proto))
            info.usb_protocol = static_cast<uint8_t>(proto);
        info.product = read_trim(dir / "product");
        info.manufacturer = read_trim(dir / "manufacturer");
        info.serial = read_trim(dir / "serial");
        info.sysfs_path = dir.string();
        devices.push_back(std::move(info));
    }
    return devices;
}

}  // namespace longene
