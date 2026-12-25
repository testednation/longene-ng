#include "longene/software_dongle.hpp"

#include <cerrno>
#include <cstring>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace fs = std::filesystem;
namespace longene {
namespace {

bool read_exact(int fd, uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::read(fd, buf + got, len - got);
        if (n <= 0) return false;
        got += static_cast<size_t>(n);
    }
    return true;
}

bool write_exact(int fd, const std::vector<uint8_t>& bytes) {
    size_t sent = 0;
    while (sent < bytes.size()) {
        ssize_t n = ::write(fd, bytes.data() + sent, bytes.size() - sent);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

bool is_our_name(const std::string& name) {
    return name == synthetic::kDevicePath ||
           name == R"(\\.\SyntheticDongle)" || name == R"(\\.\DNG0)" ||
           name == "SyntheticDongle" || name == "DNG0";
}

}  // namespace

SoftwareDongle::SoftwareDongle(std::string serial)
    : serial_(std::move(serial)),
      driver_(std::make_shared<synthetic::DongleDriver>(serial_)) {
    engine_.attach(synthetic::kDevicePath, driver_);
}

NtStatus SoftwareDongle::plug_in() {
    NtStatus st = engine_.pnp(synthetic::kDevicePath, PnpMinor::StartDevice);
    plugged_in_ = st == NtStatus::Success;
    return st;
}

NtStatus SoftwareDongle::unplug() {
    open_ = false;
    NtStatus st =
        engine_.pnp(synthetic::kDevicePath, PnpMinor::SurpriseRemoval);
    plugged_in_ = false;
    return st;
}

ipc::Response SoftwareDongle::handle(const ipc::Message& message) {
    ipc::Response response;
    response.request_id = message.request_id;
    auto fail = [&](NtStatus status, const std::string& text) {
        response.status = status;
        response.message = text;
        return response;
    };
    switch (message.type) {
        case ipc::MessageType::Ping:
            response.status = NtStatus::Success;
            return response;
        case ipc::MessageType::EnumInterfaces: {
            if (plugged_in_) {
                std::string lines =
                    std::string(R"(\\.\SyntheticDongle|1209:4c4e|{a5dcbf10-6530-11d2-901f-00c04fb951ed}|PlugWine Synthetic Dongle ()") +
                    serial_ + ")\n" +
                    R"(\\.\SyntheticDongle|1209:4c4e|{4d1e55b2-f16f-11cf-88cb-001111000030}|PlugWine Synthetic HID Dongle ()" +
                    serial_ + ")\n";
                response.payload.assign(lines.begin(), lines.end());
            }
            response.status = NtStatus::Success;
            return response;
        }
        case ipc::MessageType::OpenDevice: {
            std::string name(message.payload.begin(), message.payload.end());
            if (!is_our_name(name))
                return fail(NtStatus::ObjectNameNotFound,
                            "no device by that name here -- the software "
                            "dongle answers to \\\\.\\SyntheticDongle");
            if (!plugged_in_)
                return fail(NtStatus::DeviceNotConnected,
                            "the software dongle is not plugged in -- "
                            "start it with 'longenectl software-dongle'");
            open_ = true;
            response.status = NtStatus::Success;
            return response;
        }
        case ipc::MessageType::CloseDevice:
            open_ = false;
            response.status = NtStatus::Success;
            return response;
        case ipc::MessageType::WriteFile: {
            if (!plugged_in_)
                return fail(NtStatus::DeviceRemoved,
                            "the software dongle was unplugged");
            if (!open_)
                return fail(NtStatus::InvalidHandle,
                            "open the device before writing to it");
            last_hid_report_ = message.payload;
            uint32_t written = static_cast<uint32_t>(message.payload.size());
            response.payload.resize(4);
            std::memcpy(response.payload.data(), &written, 4);
            response.status = NtStatus::Success;
            return response;
        }
        case ipc::MessageType::ReadFile: {
            if (!plugged_in_)
                return fail(NtStatus::DeviceRemoved,
                            "the software dongle was unplugged");
            if (!open_)
                return fail(NtStatus::InvalidHandle,
                            "open the device before reading from it");
            std::vector<uint8_t> data =
                !last_hid_report_.empty()
                    ? last_hid_report_
                    : std::vector<uint8_t>(serial_.begin(), serial_.end());
            if (message.ioctl_code > 0 && data.size() > message.ioctl_code)
                data.resize(message.ioctl_code);
            response.payload = std::move(data);
            response.status = NtStatus::Success;
            return response;
        }
        case ipc::MessageType::SmartCard: {
            // 1 = ListReaders, 2 = Connect (ATR), 3 = Transmit (APDU echo + 90 00), 4 = Disconnect
            if (message.ioctl_code == 1) {
                if (plugged_in_) {
                    std::string reader = "PlugWine Practice CCID Reader (" + serial_ + ")";
                    response.payload.assign(reader.begin(), reader.end());
                    response.payload.push_back('\0');
                    response.payload.push_back('\0');
                }
                response.status = NtStatus::Success;
                return response;
            }
            if (!plugged_in_)
                return fail(NtStatus::DeviceNotConnected, "no CCID smart card inserted");
            if (message.ioctl_code == 2) {
                // Synthetic ISO 7816 ATR ("PWLN").
                response.payload = {0x3b, 0x67, 0x00, 0x00, 0x50, 0x57, 0x4c, 0x4e, 0x00, 0x00, 0x00};
                response.status = NtStatus::Success;
                return response;
            }
            if (message.ioctl_code == 3) {
                // Synthetic APDU response: echo payload bytes (or serial) + SW1/SW2 0x90 0x00.
                if (message.payload.size() >= 5) {
                    response.payload.assign(serial_.begin(), serial_.end());
                } else {
                    response.payload = message.payload;
                }
                response.payload.push_back(0x90);
                response.payload.push_back(0x00);
                response.status = NtStatus::Success;
                return response;
            }
            response.status = NtStatus::Success;
            return response;
        }
        case ipc::MessageType::Ioctl: {
            if (!plugged_in_)
                return fail(NtStatus::DeviceRemoved,
                            "the software dongle was unplugged");
            if (!open_)
                return fail(NtStatus::InvalidHandle,
                            "open the device before sending it requests");
            // Synthetic WinUSB/HID Wine-shim test endpoints (no vendor keys).
            if (message.ioctl_code == 0x0022B000u /* HID_GET_ATTRIBUTES */) {
                // Synthetic VID 0x1209, PID 0x4C4E ("LN"), Version 0x0360.
                response.payload = {0x09, 0x12, 0x4e, 0x4c, 0x60, 0x03};
                response.status = NtStatus::Success;
                return response;
            }
            if (message.ioctl_code == 0x0022B014u /* HID_GET_STRING */) {
                uint8_t kind = message.payload.empty() ? 0 : message.payload[0];
                std::string s = (kind == 1) ? "Longene-ng"
                                : (kind == 2) ? "Synthetic Dongle"
                                              : serial_;
                response.payload.assign(s.begin(), s.end());
                response.status = NtStatus::Success;
                return response;
            }
            if (message.ioctl_code == 0x0022B008u /* HID_SET_FEATURE */ ||
                message.ioctl_code == 0x0022B010u /* HID_SET_OUTPUT */) {
                last_hid_report_ = message.payload;
                response.status = NtStatus::Success;
                return response;
            }
            if (message.ioctl_code == 0x0022A008u /* WINUSB_WRITE_PIPE */) {
                // First byte is PipeID; store the pipe data for ReadPipe echo.
                if (message.payload.size() > 1) {
                    last_hid_report_.assign(message.payload.begin() + 1,
                                            message.payload.end());
                } else {
                    last_hid_report_.clear();
                }
                response.status = NtStatus::Success;
                return response;
            }
            if (message.ioctl_code == 0x0022B004u /* HID_GET_FEATURE */ ||
                message.ioctl_code == 0x0022B00Cu /* HID_GET_INPUT */ ||
                message.ioctl_code == 0x0022A004u /* WINUSB_READ_PIPE */) {
                if (!last_hid_report_.empty()) {
                    response.payload = last_hid_report_;
                } else {
                    response.payload.assign(serial_.begin(), serial_.end());
                }
                response.status = NtStatus::Success;
                return response;
            }
            if (message.ioctl_code == 0x0022A000u /* WINUSB_CONTROL */) {
                response.payload.assign(serial_.begin(), serial_.end());
                response.status = NtStatus::Success;
                return response;
            }
            if (message.ioctl_code == 0x0022A00Cu /* WINUSB_RESET_PIPE */) {
                last_hid_report_.clear();
                response.status = NtStatus::Success;
                return response;
            }
            NtStatus st = engine_.device_io_control(
                synthetic::kDevicePath, message.ioctl_code, message.payload,
                response.payload, 64 * 1024);
            response.status = st;
            if (st != NtStatus::Success)
                response.message = status_explain(st);
            return response;
        }
    }
    return fail(NtStatus::InvalidParameter, "unknown request type");
}

std::string serve_software_dongle(const fs::path& socket_path,
                                  SoftwareDongle& dongle, int max_messages) {
    if (socket_path.string().size() >= sizeof(sockaddr_un::sun_path))
        return "socket path is too long: " + socket_path.string();
    std::error_code ec;
    fs::remove(socket_path, ec);  // stale socket from an earlier run

    int listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0)
        return std::string("could not create socket: ") + std::strerror(errno);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path.c_str(),
                 sizeof(addr.sun_path) - 1);
    if (::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(listener, 4) != 0) {
        std::string error =
            std::string("could not listen on ") + socket_path.string() +
            ": " + std::strerror(errno);
        ::close(listener);
        return error;
    }
    ::chmod(socket_path.c_str(), 0600);

    int answered = 0;
    std::string error;
    while (max_messages == 0 || answered < max_messages) {
        int conn = ::accept(listener, nullptr, nullptr);
        if (conn < 0) {
            if (errno == EINTR) continue;
            error = std::string("accept failed: ") + std::strerror(errno);
            break;
        }
        // One client at a time; each request is one IPC frame.
        while (max_messages == 0 || answered < max_messages) {
            uint8_t header[20];
            if (!read_exact(conn, header, sizeof(header))) break;
            uint32_t payload_len = 0;
            std::memcpy(&payload_len, header + 16, 4);
            if (payload_len > ipc::kMaxPayload) break;
            std::vector<uint8_t> frame(header, header + 20);
            frame.resize(20 + payload_len);
            if (payload_len &&
                !read_exact(conn, frame.data() + 20, payload_len))
                break;
            ipc::Message message;
            size_t consumed = 0;
            if (!ipc::decode_message(frame, message, consumed)) break;
            ipc::Response response = dongle.handle(message);
            if (!write_exact(conn, ipc::encode(response))) break;
            ++answered;
        }
        ::close(conn);
    }
    ::close(listener);
    fs::remove(socket_path, ec);
    return error;
}

fs::path default_broker_socket() {
    const char* env = std::getenv("LONGENE_BROKER_SOCKET");
    return env && *env ? fs::path(env) : fs::path("/tmp/longene-broker.sock");
}

}  // namespace longene
