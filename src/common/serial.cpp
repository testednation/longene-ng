#include "longene/serial.hpp"
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fstream>
#include <linux/serial.h>
#include <sys/ioctl.h>

namespace fs = std::filesystem;
namespace longene {
namespace {

std::string read_trimmed(const fs::path& path) {
    std::ifstream in(path);
    std::string value;
    std::getline(in, value);
    while (!value.empty() &&
           (value.back() == '\n' || value.back() == '\r' ||
            value.back() == ' '))
        value.pop_back();
    return value;
}

uint16_t parse_hex(const std::string& text) {
    try {
        return static_cast<uint16_t>(std::stoul(text, nullptr, 16));
    } catch (...) {
        return 0;
    }
}

}  // namespace

std::vector<SerialDevice> enumerate_serial(
    const std::string& sysfs_class_tty) {
    std::vector<SerialDevice> devices;
    std::error_code ec;
    for (const auto& entry :
         fs::directory_iterator(sysfs_class_tty, ec)) {
        std::string name = entry.path().filename().string();
        if (!name.starts_with("ttyUSB") && !name.starts_with("ttyACM"))
            continue;
        SerialDevice device;
        device.tty = name;
        // Walk up from .../ttyUSB0/device to the USB device dir.
        std::error_code canon_ec;
        fs::path usb = fs::canonical(entry.path() / "device", canon_ec);
        if (canon_ec) usb = entry.path() / "device";
        for (int depth = 0; depth < 4; ++depth) {
            if (fs::exists(usb / "idVendor")) break;
            usb = usb.parent_path();
        }
        device.vendor_id = parse_hex(read_trimmed(usb / "idVendor"));
        device.product_id = parse_hex(read_trimmed(usb / "idProduct"));
        std::string serial = read_trimmed(usb / "serial");
        char id[32];
        std::snprintf(id, sizeof(id), "%04x:%04x", device.vendor_id,
                      device.product_id);
        device.identity = serial.empty()
                              ? std::string(id) + ":" + entry.path().string()
                              : std::string(id) + ":" + serial;
        devices.push_back(device);
    }
    std::sort(devices.begin(), devices.end(),
              [](const SerialDevice& a, const SerialDevice& b) {
                  return a.tty < b.tty;
              });
    return devices;
}

ComPortMap::ComPortMap(fs::path file) : file_(std::move(file)) {
    std::ifstream in(file_);
    std::string line;
    while (std::getline(in, line)) {
        // "COM3 0403:6001:SERIAL"
        if (!line.starts_with("COM")) continue;
        size_t space = line.find(' ');
        if (space == std::string::npos) continue;
        try {
            int number = std::stoi(line.substr(3, space - 3));
            std::string identity = line.substr(space + 1);
            if (number >= 1 && !identity.empty())
                by_identity_[identity] = number;
        } catch (...) {
        }
    }
}

std::string ComPortMap::com_name(const SerialDevice& device) {
    auto it = by_identity_.find(device.identity);
    if (it != by_identity_.end())
        return "COM" + std::to_string(it->second);
    int number = 3;  // COM1/2 are legacy motherboard ports
    for (;; ++number) {
        bool used = false;
        for (const auto& [identity, assigned] : by_identity_)
            if (assigned == number) used = true;
        if (!used) break;
    }
    by_identity_[device.identity] = number;
    save();
    return "COM" + std::to_string(number);
}

std::string ComPortMap::save() const {
    std::error_code ec;
    fs::create_directories(file_.parent_path(), ec);
    std::ofstream out(file_);
    if (!out) return "could not save COM port map to " + file_.string();
    out << "# Longene-ng stable COM names. Edit with care: the\n"
           "# number stays with the device identity on the right.\n";
    for (const auto& [identity, number] : by_identity_)
        out << "COM" << number << " " << identity << "\n";
    return out ? "" : "could not save COM port map";
}

Rs485Flags rs485_flags(const Rs485Config& config) {
    Rs485Flags out;
    if (config.enabled) out.flags |= SER_RS485_ENABLED;
    if (config.rts_on_send) out.flags |= SER_RS485_RTS_ON_SEND;
    if (config.rts_after_send) out.flags |= SER_RS485_RTS_AFTER_SEND;
    if (config.rx_during_tx) out.flags |= SER_RS485_RX_DURING_TX;
    out.delay_rts_before_send = config.delay_rts_before_send_ms;
    out.delay_rts_after_send = config.delay_rts_after_send_ms;
    return out;
}

std::string apply_rs485(int fd, const Rs485Config& config) {
    Rs485Flags flags = rs485_flags(config);
    serial_rs485 rs485{};
    rs485.flags = flags.flags;
    rs485.delay_rts_before_send = flags.delay_rts_before_send;
    rs485.delay_rts_after_send = flags.delay_rts_after_send;
    if (::ioctl(fd, TIOCSRS485, &rs485) != 0)
        return std::string("this serial adapter does not accept "
                           "RS-485 settings (") +
               std::strerror(errno) +
               ") -- it may need its vendor driver or a jumper";
    return "";
}

}  // namespace longene
