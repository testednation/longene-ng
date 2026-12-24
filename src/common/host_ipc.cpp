#include "longene/host_ipc.hpp"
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

bool fill_addr(const fs::path& path, sockaddr_un& addr) {
    if (path.string().size() >= sizeof(addr.sun_path)) return false;
    addr = {};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
    return true;
}

// Read one frame; header is 20 bytes, payload length at offset 16.
bool read_frame(int fd, std::vector<uint8_t>& frame) {
    uint8_t header[20];
    if (!read_exact(fd, header, sizeof(header))) return false;
    uint32_t payload_len = 0;
    std::memcpy(&payload_len, header + 16, 4);
    if (payload_len > ipc::kMaxPayload) return false;
    frame.assign(header, header + 20);
    frame.resize(20 + payload_len);
    return payload_len == 0 ||
           read_exact(fd, frame.data() + 20, payload_len);
}

}  // namespace

fs::path host_socket_path(const std::string& device_key) {
    // FNV-1a hash: stable, short, no device details in the name.
    uint64_t hash = 1469598103934665603ull;
    for (unsigned char c : device_key) {
        hash ^= c;
        hash *= 1099511628211ull;
    }
    char name[64];
    std::snprintf(name, sizeof(name), "longene-host-%016llx.sock",
                  static_cast<unsigned long long>(hash));
    return fs::temp_directory_path() / name;
}

int open_ipc_listener(const fs::path& socket_path, std::string& error) {
    sockaddr_un addr;
    if (!fill_addr(socket_path, addr)) {
        error = "socket path is too long: " + socket_path.string();
        return -1;
    }
    std::error_code ec;
    fs::remove(socket_path, ec);
    int listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0) {
        error = std::string("could not create socket: ") + std::strerror(errno);
        return -1;
    }
    if (::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) !=
            0 ||
        ::listen(listener, 4) != 0) {
        error = "could not listen on " + socket_path.string() + ": " +
                std::strerror(errno);
        ::close(listener);
        return -1;
    }
    ::chmod(socket_path.c_str(), 0600);
    error.clear();
    return listener;
}

std::string serve_ipc_listener(
    int listener, const fs::path& socket_path,
    const std::function<ipc::Response(const ipc::Message&)>& handler,
    int max_messages) {
    int answered = 0;
    while (max_messages == 0 || answered < max_messages) {
        int conn = ::accept(listener, nullptr, nullptr);
        if (conn < 0) {
            if (errno == EINTR) continue;
            break;
        }
        timeval timeout{5, 0};
        setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        std::vector<uint8_t> frame;
        while ((max_messages == 0 || answered < max_messages) &&
               read_frame(conn, frame)) {
            ipc::Message message;
            size_t consumed = 0;
            if (!ipc::decode_message(frame, message, consumed)) break;
            if (!write_exact(conn, ipc::encode(handler(message)))) break;
            ++answered;
        }
        ::close(conn);
    }
    ::close(listener);
    std::error_code ec;
    fs::remove(socket_path, ec);
    return "";
}

std::string serve_ipc_socket(
    const fs::path& socket_path,
    const std::function<ipc::Response(const ipc::Message&)>& handler,
    int max_messages) {
    std::string error;
    int listener = open_ipc_listener(socket_path, error);
    if (listener < 0) return error;
    return serve_ipc_listener(listener, socket_path, handler, max_messages);
}

std::optional<ipc::Response> forward_ipc(const fs::path& socket_path,
                                         const ipc::Message& message) {
    sockaddr_un addr;
    if (!fill_addr(socket_path, addr)) return std::nullopt;
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return std::nullopt;
    timeval timeout{5, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    std::optional<ipc::Response> result;
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ==
            0 &&
        write_exact(fd, ipc::encode(message))) {
        std::vector<uint8_t> frame;
        if (read_frame(fd, frame)) {
            ipc::Response response;
            size_t consumed = 0;
            if (ipc::decode_response(frame, response, consumed))
                result = response;
        }
    }
    ::close(fd);
    return result;
}

}  // namespace longene
