#pragma once
// Stable COM naming + RS-485. Windows programs expect COM3 to be
// the same adapter every time; Linux ttyUSB numbering is not
// stable. Longene-ng remembers identity -> COM number in a small
// file, reuses it on replug, and never renumbers a known device.
#include <cstdint>
#include <filesystem>
#include <map>
#include <string>
#include <vector>

namespace longene {

struct SerialDevice {
    std::string tty;       // "ttyUSB0"
    std::string identity;  // serial, else VID:PID:path
    uint16_t vendor_id = 0;
    uint16_t product_id = 0;
};

// Enumerate ttyUSB*/ttyACM* under a sysfs class dir
// (/sys/class/tty). Identity from USB serial when present.
std::vector<SerialDevice> enumerate_serial(
    const std::string& sysfs_class_tty = "/sys/class/tty");

class ComPortMap {
  public:
    // Load/save the remembered mapping (plain text, one
    // "COMn identity" per line; beginners can read/edit it).
    explicit ComPortMap(std::filesystem::path file);
    // COM name for a device, assigning the lowest free number
    // (starting at COM3, like Windows USB serial) if new.
    std::string com_name(const SerialDevice& device);
    const std::map<std::string, int>& assignments() const {
        return by_identity_;
    }
    std::string save() const;  // "" or plain error

  private:
    std::filesystem::path file_;
    std::map<std::string, int> by_identity_;
};

// RS-485 transceiver settings -> Linux TIOCSRS485 flags (pure).
struct Rs485Config {
    bool enabled = true;
    bool rts_on_send = true;    // drive RTS high while sending
    bool rts_after_send = false;
    bool rx_during_tx = false;  // echo off by default
    uint32_t delay_rts_before_send_ms = 0;
    uint32_t delay_rts_after_send_ms = 0;
};
struct Rs485Flags {
    uint32_t flags = 0;  // SER_RS485_* bits
    uint32_t delay_rts_before_send = 0;
    uint32_t delay_rts_after_send = 0;
};
Rs485Flags rs485_flags(const Rs485Config& config);
// Apply to an open tty fd via TIOCSRS485; "" or plain error
// (many adapters need the vendor driver to support it).
std::string apply_rs485(int fd, const Rs485Config& config);

}  // namespace longene
