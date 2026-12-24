#include "longene/urb.hpp"
#include <algorithm>
#include <cstring>

namespace longene {

UrbResult validate_urb(const Urb& urb) {
    auto bad = [](const std::string& msg) {
        return UrbResult{NtStatus::InvalidParameter, 0, msg};
    };
    switch (urb.function) {
        case UrbFunction::ControlTransfer: {
            if ((urb.endpoint & 0x7f) != 0)
                return bad("control transfers must use endpoint 0");
            bool setup_in = (urb.setup.request_type & 0x80) != 0;
            if (urb.setup.length != urb.buffer.size() &&
                !(urb.setup.length == 0 && urb.buffer.empty()))
                return bad("control transfer length does not match its buffer");
            if (setup_in && urb.buffer.empty() && urb.setup.length > 0)
                return bad("control IN transfer has nowhere to put the reply");
            return UrbResult{};
        }
        case UrbFunction::BulkOrInterruptTransfer:
            if ((urb.endpoint & 0x7f) == 0)
                return bad("bulk/interrupt transfers cannot use endpoint 0");
            if (urb.buffer.empty())
                return bad("transfer has an empty buffer");
            if (urb.buffer.size() > 16u * 1024 * 1024)
                return bad("transfer is larger than 16 MB; split it up");
            return UrbResult{};
        case UrbFunction::IsochronousTransfer:
            if ((urb.endpoint & 0x7f) == 0)
                return bad("isochronous transfers cannot use endpoint 0");
            if (urb.packet_size == 0 || urb.packet_size > 3072)
                return bad("isochronous packet size must be 1..3072 bytes");
            if (urb.buffer.empty() ||
                urb.buffer.size() % urb.packet_size != 0)
                return bad("isochronous buffer must hold a whole number "
                           "of packets");
            if (urb.packet_count() > 1024)
                return bad("isochronous transfer has too many packets; "
                           "split it up");
            return UrbResult{};
        case UrbFunction::SelectConfiguration:
        case UrbFunction::SelectInterface:
        case UrbFunction::AbortPipe:
        case UrbFunction::ResetPipe:
            return UrbResult{};
    }
    return bad("unknown URB function");
}

UrbResult FakeUsbBackend::submit(Urb& urb) {
    if (auto valid = validate_urb(urb); !valid.ok()) return valid;
    seen_.push_back(urb);
    if (next_ >= script_.size())
        return UrbResult{NtStatus::DeviceNotConnected, 0,
                         "the (fake) device did not answer -- it may have "
                         "been unplugged"};
    Scripted response = script_[next_++];
    if (response.status != NtStatus::Success)
        return UrbResult{response.status, 0, "the device reported an error"};
    bool in = urb.function == UrbFunction::ControlTransfer
                  ? (urb.setup.request_type & 0x80) != 0
                  : urb.direction_in();
    if (in) {
        size_t n = std::min(urb.buffer.size(), response.in_data.size());
        if (!urb.short_packet_ok && n < urb.buffer.size())
            return UrbResult{NtStatus::InvalidParameter, n,
                             "device sent less data than expected"};
        if (n > 0) std::memcpy(urb.buffer.data(), response.in_data.data(), n);
        return UrbResult{NtStatus::Success, n, ""};
    }
    return UrbResult{NtStatus::Success, urb.buffer.size(), ""};
}

}  // namespace longene
