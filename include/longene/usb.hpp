#pragma once
#include "longene/device.hpp"
#include <string>
#include <vector>

namespace longene {

// Enumerate USB devices from sysfs (/sys/bus/usb/devices).
std::vector<DeviceInfo> enumerate_usb_sysfs(
    const std::string& root = "/sys/bus/usb/devices");

bool parse_hex_u16(const std::string& text, uint16_t& out);

}  // namespace longene
