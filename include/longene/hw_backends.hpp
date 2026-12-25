#pragma once
// Real Linux user-space hardware backends (hidraw, tty serial, parport) +
// deterministic USB Descriptor & URB Replay backend for offline driver testing.
#include "longene/urb.hpp"

#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

namespace longene {

// ---- 1. Linux hidraw (/dev/hidraw*) backend ----
struct HidrawInfo {
    std::string dev_path;    // e.g. /dev/hidraw0
    uint16_t vendor_id = 0;
    uint16_t product_id = 0;
    std::string name;
};

std::vector<HidrawInfo> enumerate_hidraw(
    const std::filesystem::path& sys_hidraw = "/sys/class/hidraw");

class HidrawHandle {
  public:
    HidrawHandle() = default;
    ~HidrawHandle();
    HidrawHandle(const HidrawHandle&) = delete;
    HidrawHandle& operator=(const HidrawHandle&) = delete;

    bool open(const std::string& dev_path, std::string& err);
    void close();
    bool is_open() const { return fd_ >= 0; }

    bool write_report(const std::vector<uint8_t>& data, size_t& written, std::string& err);
    bool read_report(std::vector<uint8_t>& out, size_t max_len, int timeout_ms, std::string& err);
    bool set_feature(const std::vector<uint8_t>& data, std::string& err);
    bool get_feature(uint8_t report_id, std::vector<uint8_t>& out, size_t max_len, std::string& err);

  private:
    int fd_ = -1;
};

// ---- 2. Linux tty serial (/dev/ttyUSB*, /dev/ttyACM*) backend ----
struct SerialConfig {
    uint32_t baud = 9600;
    uint8_t data_bits = 8;
    uint8_t stop_bits = 1;
    char parity = 'N';       // 'N', 'E', 'O'
    bool rts_cts = false;
    bool rs485 = false;
};

class SerialHandle {
  public:
    SerialHandle() = default;
    ~SerialHandle();
    SerialHandle(const SerialHandle&) = delete;
    SerialHandle& operator=(const SerialHandle&) = delete;

    bool open(const std::string& tty_path, const SerialConfig& cfg, std::string& err);
    void close();
    bool is_open() const { return fd_ >= 0; }

    bool write_bytes(const std::vector<uint8_t>& data, size_t& written, std::string& err);
    bool read_bytes(std::vector<uint8_t>& out, size_t max_len, int timeout_ms, std::string& err);
    bool set_modem_lines(bool dtr, bool rts, std::string& err);

  private:
    int fd_ = -1;
};

// ---- 3. Linux parport (/dev/parport*) backend for legacy LPT dongles ----
struct ParportInfo {
    std::string dev_path;  // e.g. /dev/parport0
    std::string name;
};

std::vector<ParportInfo> enumerate_parports(
    const std::filesystem::path& dev_root = "/dev");

class ParportHandle {
  public:
    ParportHandle() = default;
    ~ParportHandle();
    ParportHandle(const ParportHandle&) = delete;
    ParportHandle& operator=(const ParportHandle&) = delete;

    bool open_and_claim(const std::string& dev_path, std::string& err);
    void close();
    bool is_open() const { return fd_ >= 0; }

    bool write_data(uint8_t value, std::string& err);
    bool read_data(uint8_t& out, std::string& err);
    bool read_status(uint8_t& out, std::string& err);
    bool write_control(uint8_t value, std::string& err);

  private:
    int fd_ = -1;
    bool claimed_ = false;
};

// ---- 4. USB Descriptor & URB Replay Backend (offline driver I/O verification) ----
struct UrbReplayRule {
    UrbFunction function = UrbFunction::ControlTransfer;
    uint8_t endpoint = 0;
    uint8_t request = 0;         // for ControlTransfer (e.g. 0x06 GET_DESCRIPTOR)
    uint16_t value = 0;          // optional wValue match (0 = wildcard)
    std::vector<uint8_t> reply;
    NtStatus status = NtStatus::Success;
};

class ReplayUsbBackend final : public IUsbBackend {
  public:
    void add_rule(UrbReplayRule rule);
    void add_standard_dongle_descriptors(uint16_t vid, uint16_t pid,
                                         const std::string& product);

    UrbResult submit(Urb& urb) override;
    std::string describe() const override { return "replay-usb"; }
    size_t submitted_count() const { return history_.size(); }
    const std::vector<Urb>& history() const { return history_; }

  private:
    std::vector<UrbReplayRule> rules_;
    std::vector<Urb> history_;
    std::vector<uint8_t> last_bulk_out_;
};

}  // namespace longene
