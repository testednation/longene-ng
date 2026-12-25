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

static constexpr uint16_t kRespRawPayload = 0;
static constexpr uint16_t kRespWithMessage = 0x8000;

std::vector<uint8_t> encode(const Response& response) {
    // Binary-safe response framing:
    //   type == 0:      raw binary payload only (0x00 bytes preserved verbatim).
    //   type == 0x8000: [uint32_t data_len][binary payload][UTF-8 message].
    Message frame;
    frame.request_id = response.request_id;
    frame.ioctl_code = static_cast<uint32_t>(response.status);
    if (response.message.empty()) {
        frame.type = static_cast<MessageType>(kRespRawPayload);
        frame.payload = response.payload;
    } else {
        frame.type = static_cast<MessageType>(kRespWithMessage);
        uint32_t data_len = static_cast<uint32_t>(response.payload.size());
        frame.payload.reserve(4 + response.payload.size() +
                              response.message.size());
        put_u32(frame.payload, data_len);
        frame.payload.insert(frame.payload.end(), response.payload.begin(),
                             response.payload.end());
        frame.payload.insert(frame.payload.end(), response.message.begin(),
                             response.message.end());
    }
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
    out.message.clear();
    if (type == kRespWithMessage) {
        if (payload_len < 4) return false;
        uint32_t data_len = get_u32(payload);
        if (4u + data_len > payload_len) return false;
        out.payload.assign(payload + 4, payload + 4 + data_len);
        out.message.assign(reinterpret_cast<const char*>(payload + 4 + data_len),
                           payload_len - 4 - data_len);
    } else {
        out.payload.assign(payload, payload + payload_len);
    }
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
        case MessageType::EnumInterfaces:
        case MessageType::ReadFile:
        case MessageType::WriteFile:
        case MessageType::SmartCard:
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
