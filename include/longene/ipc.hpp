#pragma once
// Wine client <-> broker/host IPC. A Windows program under Wine opens
// \\.\DongleName; the Wine-side shim forwards DeviceIoControl over a
// Unix socket to longened, which routes it to the hosted driver.
// This is the wire protocol: small, versioned, bounds-checked, and
// beginner-debuggable (every failure is a plain-language message).
#include "longene/irp.hpp"
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace longene::ipc {

constexpr uint32_t kMagic = 0x4c4f4e47;  // "LONG"
constexpr uint16_t kVersion = 1;
constexpr size_t kMaxPayload = 16u * 1024 * 1024;

enum class MessageType : uint16_t {
    OpenDevice = 1,      // payload: device name (UTF-8)
    Ioctl = 2,           // payload: input buffer; header carries code
    CloseDevice = 3,
    Ping = 4,
    EnumInterfaces = 5,  // payload: optional GUID string; reply: path|vid:pid|guid|name lines
    ReadFile = 6,        // ioctl_code: max bytes to read; reply: raw bytes
    WriteFile = 7,       // payload: bytes to write; reply: 4-byte LE written count
    SmartCard = 8,       // ioctl_code: 1=ListReaders, 2=Connect, 3=Transmit, 4=Disconnect
};

struct Message {
    MessageType type = MessageType::Ping;
    uint32_t request_id = 0;
    uint32_t ioctl_code = 0;
    std::vector<uint8_t> payload;
};

struct Response {
    uint32_t request_id = 0;
    NtStatus status = NtStatus::Success;
    std::vector<uint8_t> payload;
    std::string message;  // plain language when status != Success
};

// Wire format: magic u32, version u16, type u16, request_id u32,
// ioctl_code u32, payload_len u32, payload. All little-endian.
std::vector<uint8_t> encode(const Message& message);
std::vector<uint8_t> encode(const Response& response);
// Returns false on garbage/truncation; `consumed` set on success so
// stream readers can frame consecutive messages.
bool decode_message(const std::vector<uint8_t>& bytes, Message& out,
                    size_t& consumed);
bool decode_response(const std::vector<uint8_t>& bytes, Response& out,
                     size_t& consumed);

// Server side: dispatch one message to a device handler.
using IoctlHandler = std::function<Response(const Message&)>;
Response dispatch(const Message& message, const IoctlHandler& handler);

}  // namespace longene::ipc
