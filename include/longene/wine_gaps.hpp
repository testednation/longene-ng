#pragma once
// Closing Wine's device gaps (Tier 1): the APIs Windows programs use
// to talk to hardware directly, where Wine's support is partial.
//   * WinUSB  (winusb.dll)  -- many dongles/industrial devices
//   * HID     (hid.dll)     -- feature/input/output reports
//   * Serial  (DCB config)  -- COM ports, RS-232/RS-485 adapters
// Each maps onto the same URB/backend layer the hosted-driver path
// uses, so one device claim serves both routes.
#include "longene/urb.hpp"
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace longene::wine {

// ---- WinUSB-style API over any IUsbBackend ----
class WinUsb {
  public:
    explicit WinUsb(IUsbBackend& backend) : backend_(backend) {}
    // WinUsb_ControlTransfer equivalent.
    UrbResult control_transfer(uint8_t request_type, uint8_t request,
                               uint16_t value, uint16_t index,
                               std::vector<uint8_t>& buffer,
                               uint32_t timeout_ms = 5000);
    // WinUsb_ReadPipe / WinUsb_WritePipe equivalents.
    UrbResult read_pipe(uint8_t endpoint, std::vector<uint8_t>& buffer,
                        uint32_t timeout_ms = 5000);
    UrbResult write_pipe(uint8_t endpoint, const std::vector<uint8_t>& data,
                         uint32_t timeout_ms = 5000);
    UrbResult reset_pipe(uint8_t endpoint);

  private:
    IUsbBackend& backend_;
};

// ---- HID reports (hid.dll equivalents over control transfers) ----
// Report types: 1=input, 2=output, 3=feature (USB HID class spec).
UrbResult hid_get_report(IUsbBackend& backend, uint8_t report_type,
                         uint8_t report_id, std::vector<uint8_t>& buffer);
UrbResult hid_set_report(IUsbBackend& backend, uint8_t report_type,
                         uint8_t report_id, const std::vector<uint8_t>& data);

// ---- Serial DCB -> termios translation (pure, testable) ----
struct DcbConfig {
    uint32_t baud_rate = 9600;
    uint8_t byte_size = 8;      // 5..8
    uint8_t parity = 0;         // 0 none, 1 odd, 2 even, 3 mark, 4 space
    uint8_t stop_bits = 0;      // 0 = 1, 1 = 1.5, 2 = 2
    bool rts_cts_flow = false;
    bool xon_xoff_flow = false;
};
struct TermiosSettings {
    uint32_t baud_rate = 9600;
    int data_bits = 8;
    bool parity_enable = false;
    bool parity_odd = false;
    bool two_stop_bits = false;
    bool hardware_flow = false;
    bool software_flow = false;
    std::string warning;  // e.g. mark/space parity approximated
};
std::optional<TermiosSettings> translate_dcb(const DcbConfig& dcb,
                                             std::string& error);

// ---- Standardized WinUSB/HID Wine-shim IPC IOCTL opcodes ----
inline constexpr uint32_t kIoctlWinUsbControl = 0x0022A000u;
inline constexpr uint32_t kIoctlWinUsbReadPipe = 0x0022A004u;
inline constexpr uint32_t kIoctlWinUsbWritePipe = 0x0022A008u;
inline constexpr uint32_t kIoctlWinUsbResetPipe = 0x0022A00Cu;
inline constexpr uint32_t kIoctlHidGetAttributes = 0x0022B000u;
inline constexpr uint32_t kIoctlHidGetFeature = 0x0022B004u;
inline constexpr uint32_t kIoctlHidSetFeature = 0x0022B008u;
inline constexpr uint32_t kIoctlHidGetInput = 0x0022B00Cu;
inline constexpr uint32_t kIoctlHidSetOutput = 0x0022B010u;
inline constexpr uint32_t kIoctlHidGetString = 0x0022B014u;

bool is_winusb_or_hid_ioctl(uint32_t code);

// Dispatch a WinUSB or HID Wine-shim IOCTL against an IUsbBackend.
// Returns true if code was handled.
bool dispatch_winusb_hid_ioctl(IUsbBackend& backend, uint32_t code,
                               const std::vector<uint8_t>& input,
                               std::vector<uint8_t>& output,
                               NtStatus& out_status);

}  // namespace longene::wine
