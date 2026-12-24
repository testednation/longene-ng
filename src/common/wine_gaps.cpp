#include "longene/wine_gaps.hpp"

namespace longene::wine {

UrbResult WinUsb::control_transfer(uint8_t request_type, uint8_t request,
                                   uint16_t value, uint16_t index,
                                   std::vector<uint8_t>& buffer,
                                   uint32_t timeout_ms) {
    Urb urb;
    urb.function = UrbFunction::ControlTransfer;
    urb.endpoint = 0;
    urb.setup = UsbSetupPacket{request_type, request, value, index,
                               static_cast<uint16_t>(buffer.size())};
    urb.buffer = buffer;
    urb.timeout_ms = timeout_ms;
    UrbResult result = backend_.submit(urb);
    buffer = urb.buffer;
    return result;
}

UrbResult WinUsb::read_pipe(uint8_t endpoint, std::vector<uint8_t>& buffer,
                            uint32_t timeout_ms) {
    Urb urb;
    urb.function = UrbFunction::BulkOrInterruptTransfer;
    urb.endpoint = endpoint | 0x80;
    urb.buffer.assign(buffer.size(), 0);
    urb.timeout_ms = timeout_ms;
    UrbResult result = backend_.submit(urb);
    buffer.assign(urb.buffer.begin(),
                  urb.buffer.begin() + static_cast<long>(result.actual_length));
    return result;
}

UrbResult WinUsb::write_pipe(uint8_t endpoint,
                             const std::vector<uint8_t>& data,
                             uint32_t timeout_ms) {
    Urb urb;
    urb.function = UrbFunction::BulkOrInterruptTransfer;
    urb.endpoint = endpoint & 0x7f;
    urb.buffer = data;
    urb.timeout_ms = timeout_ms;
    return backend_.submit(urb);
}

UrbResult WinUsb::reset_pipe(uint8_t endpoint) {
    Urb urb;
    urb.function = UrbFunction::ResetPipe;
    urb.endpoint = endpoint;
    return backend_.submit(urb);
}

UrbResult hid_get_report(IUsbBackend& backend, uint8_t report_type,
                         uint8_t report_id, std::vector<uint8_t>& buffer) {
    WinUsb winusb(backend);
    // GET_REPORT: bmRequestType 0xA1, bRequest 0x01,
    // wValue = (report_type << 8) | report_id, wIndex = interface 0.
    return winusb.control_transfer(
        0xa1, 0x01,
        static_cast<uint16_t>((report_type << 8) | report_id), 0, buffer);
}

UrbResult hid_set_report(IUsbBackend& backend, uint8_t report_type,
                         uint8_t report_id, const std::vector<uint8_t>& data) {
    WinUsb winusb(backend);
    std::vector<uint8_t> buffer = data;
    // SET_REPORT: bmRequestType 0x21, bRequest 0x09.
    return winusb.control_transfer(
        0x21, 0x09,
        static_cast<uint16_t>((report_type << 8) | report_id), 0, buffer);
}

std::optional<TermiosSettings> translate_dcb(const DcbConfig& dcb,
                                             std::string& error) {
    static const uint32_t kBauds[] = {110,   300,   600,   1200,  2400,
                                      4800,  9600,  14400, 19200, 28800,
                                      38400, 57600, 115200, 128000, 230400,
                                      256000, 460800, 500000, 576000, 921600,
                                      1000000, 2000000, 3000000, 4000000};
    bool baud_ok = false;
    for (uint32_t b : kBauds) baud_ok = baud_ok || b == dcb.baud_rate;
    if (!baud_ok) {
        error = "unsupported baud rate " + std::to_string(dcb.baud_rate);
        return std::nullopt;
    }
    if (dcb.byte_size < 5 || dcb.byte_size > 8) {
        error = "byte size must be 5-8";
        return std::nullopt;
    }
    TermiosSettings out;
    out.baud_rate = dcb.baud_rate;
    out.data_bits = dcb.byte_size;
    switch (dcb.parity) {
        case 0: break;
        case 1: out.parity_enable = true; out.parity_odd = true; break;
        case 2: out.parity_enable = true; break;
        case 3:  // mark: approximated as odd parity + CMSPAR where present
            out.parity_enable = true; out.parity_odd = true;
            out.warning = "mark parity approximated (needs CMSPAR support)";
            break;
        case 4:  // space
            out.parity_enable = true;
            out.warning = "space parity approximated (needs CMSPAR support)";
            break;
        default:
            error = "unknown parity setting";
            return std::nullopt;
    }
    out.two_stop_bits = dcb.stop_bits == 2;
    if (dcb.stop_bits == 1)
        out.warning = "1.5 stop bits approximated as 1 (Linux has no 1.5)";
    out.hardware_flow = dcb.rts_cts_flow;
    out.software_flow = dcb.xon_xoff_flow;
    error.clear();
    return out;
}

bool is_winusb_or_hid_ioctl(uint32_t code) {
    return (code >= kIoctlWinUsbControl && code <= kIoctlWinUsbResetPipe) ||
           (code >= kIoctlHidGetAttributes && code <= kIoctlHidGetString);
}

bool dispatch_winusb_hid_ioctl(IUsbBackend& backend, uint32_t code,
                               const std::vector<uint8_t>& input,
                               std::vector<uint8_t>& output,
                               NtStatus& out_status) {
    if (!is_winusb_or_hid_ioctl(code)) return false;
    WinUsb winusb(backend);
    output.clear();
    if (code == kIoctlWinUsbControl) {
        if (input.size() < 8) {
            out_status = NtStatus::InvalidParameter;
            return true;
        }
        uint8_t req_type = input[0], req = input[1];
        uint16_t val = static_cast<uint16_t>(input[2] | (input[3] << 8));
        uint16_t idx = static_cast<uint16_t>(input[4] | (input[5] << 8));
        uint16_t len = static_cast<uint16_t>(input[6] | (input[7] << 8));
        std::vector<uint8_t> buf;
        if (req_type & 0x80)
            buf.resize(len, 0);
        else
            buf.assign(input.begin() + 8, input.end());
        auto res = winusb.control_transfer(req_type, req, val, idx, buf);
        out_status = res.status;
        if (res.ok() && (req_type & 0x80)) output = std::move(buf);
        return true;
    }
    if (code == kIoctlWinUsbReadPipe) {
        if (input.size() < 5) {
            out_status = NtStatus::InvalidParameter;
            return true;
        }
        uint8_t ep = input[0];
        uint32_t want = static_cast<uint32_t>(
            input[1] | (input[2] << 8) | (input[3] << 16) | (input[4] << 24));
        if (want > 65536) want = 65536;
        std::vector<uint8_t> buf(want, 0);
        auto res = winusb.read_pipe(ep, buf);
        out_status = res.status;
        if (res.ok()) output = std::move(buf);
        return true;
    }
    if (code == kIoctlWinUsbWritePipe) {
        if (input.empty()) {
            out_status = NtStatus::InvalidParameter;
            return true;
        }
        uint8_t ep = input[0];
        std::vector<uint8_t> data(input.begin() + 1, input.end());
        auto res = winusb.write_pipe(ep, data);
        out_status = res.status;
        return true;
    }
    if (code == kIoctlWinUsbResetPipe) {
        if (input.empty()) {
            out_status = NtStatus::InvalidParameter;
            return true;
        }
        auto res = winusb.reset_pipe(input[0]);
        out_status = res.status;
        return true;
    }
    if (code == kIoctlHidGetFeature || code == kIoctlHidGetInput) {
        uint8_t report_id = input.empty() ? 0 : input[0];
        uint8_t rtype = (code == kIoctlHidGetFeature) ? 3 : 1;
        std::vector<uint8_t> buf(64, 0);
        auto res = hid_get_report(backend, rtype, report_id, buf);
        out_status = res.status;
        if (res.ok()) output = std::move(buf);
        return true;
    }
    if (code == kIoctlHidSetFeature || code == kIoctlHidSetOutput) {
        if (input.empty()) {
            out_status = NtStatus::InvalidParameter;
            return true;
        }
        uint8_t rtype = (code == kIoctlHidSetFeature) ? 3 : 2;
        auto res = hid_set_report(backend, rtype, input[0], input);
        out_status = res.status;
        return true;
    }
    out_status = NtStatus::NotSupported;
    return true;
}

}  // namespace longene::wine
