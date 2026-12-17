#include "longene/ipc.hpp"
#include <cstring>

namespace longene::ipc {
namespace {
constexpr size_t kHeaderSize = 20;
void put_u16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v));
    out.push_back(static_cast<uint8_t>(v >> 8));
}
void put_u32(std::vector<uint8_t>& out, uint32_t v) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<uint8_t>(v >> (i * 8)));
}
uint16_t get_u16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}
uint32_t get_u32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, 4);
    return v;
}
bool parse_header(const std::vector<uint8_t>& bytes, uint16_t& type,
                  uint32_t& request_id, uint32_t& code, size_t& payload_len,
                  size_t& consumed) {
    if (bytes.size() < kHeaderSize) return false;
    if (get_u32(bytes.data()) != kMagic) return false;
    if (get_u16(bytes.data() + 4) != kVersion) return false;
    type = get_u16(bytes.data() + 6);
    request_id = get_u32(bytes.data() + 8);
    code = get_u32(bytes.data() + 12);
    payload_len = get_u32(bytes.data() + 16);
    if (payload_len > kMaxPayload) return false;
    consumed = kHeaderSize + payload_len;
    return bytes.size() >= consumed;
}
}  // namespace

std::vector<uint8_t> encode(const Message& message) {
    std::vector<uint8_t> out;
    put_u32(out, kMagic);
    put_u16(out, kVersion);
    put_u16(out, static_cast<uint16_t>(message.type));
    put_u32(out, message.request_id);
    put_u32(out, message.ioctl_code);
    put_u32(out, static_cast<uint32_t>(message.payload.size()));
    out.insert(out.end(), message.payload.begin(), message.payload.end());
    return out;
}

std::vector<uint8_t> encode(const Response& response) {
    // Response reuses the frame: type 0, ioctl_code carries NTSTATUS,
    // payload is output bytes; message appended after a NUL separator
    // only when present (kept simple and debuggable).
    std::vector<uint8_t> payload = response.payload;
    if (!response.message.empty()) {
        payload.push_back(0);
        payload.insert(payload.end(), response.message.begin(),
                       response.message.end());
    }
    Message frame;
    frame.type = static_cast<MessageType>(0);
    frame.request_id = response.request_id;
    frame.ioctl_code = static_cast<uint32_t>(response.status);
    frame.payload = payload;
    return encode(frame);
}

bool decode_message(const std::vector<uint8_t>& bytes, Message& out,
                    size_t& consumed) {
    uint16_t type = 0;
    uint32_t code = 0;
    size_t payload_len = 0;
    if (!parse_header(bytes, type, out.request_id, code, payload_len, consumed))
        return false;
    out.type = static_cast<MessageType>(type);
    out.ioctl_code = code;
    out.payload.assign(bytes.begin() + kHeaderSize,
                       bytes.begin() + static_cast<long>(consumed));
    return true;
}

bool decode_response(const std::vector<uint8_t>& bytes, Response& out,
                     size_t& consumed) {
    uint16_t type = 0;
    uint32_t code = 0;
    size_t payload_len = 0;
    if (!parse_header(bytes, type, out.request_id, code, payload_len, consumed))
        return false;
    out.status = static_cast<NtStatus>(static_cast<int32_t>(code));
    const uint8_t* payload = bytes.data() + kHeaderSize;
    size_t nul = payload_len;
    for (size_t i = 0; i < payload_len; ++i)
        if (payload[i] == 0) { nul = i; break; }
    out.payload.assign(payload, payload + nul);
    out.message.clear();
    if (nul < payload_len)
        out.message.assign(reinterpret_cast<const char*>(payload + nul + 1),
                           payload_len - nul - 1);
    return true;
}

Response dispatch(const Message& message, const IoctlHandler& handler) {
    Response response;
    response.request_id = message.request_id;
    switch (message.type) {
        case MessageType::Ping:
            response.status = NtStatus::Success;
            return response;
        case MessageType::OpenDevice:
        case MessageType::CloseDevice:
        case MessageType::Ioctl:
            if (!handler) {
                response.status = NtStatus::DeviceNotConnected;
                response.message = "no device is ready yet -- plug it in "
                                   "and check 'longenectl plan'";
                return response;
            }
            response = handler(message);
            response.request_id = message.request_id;
            return response;
    }
    response.status = NtStatus::InvalidParameter;
    response.message = "unknown request type";
    return response;
}

}  // namespace longene::ipc
