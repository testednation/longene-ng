#include "longene/service_shim.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace longene {

std::vector<ServiceProfile> known_service_profiles() {
    return {
        {"Sentinel LDK License Manager", "hasplms", 1947,
         "Thales Sentinel/HASP: apps query the service, service "
         "talks to the dongle driver."},
        {"CodeMeter License Server", "CodeMeter", 22350,
         "WIBU CodeMeter: service + CmDongle driver + WebAdmin."},
        {"KEYLOK network server", "klserver", 0,
         "KEYLOK network mode only; standalone needs no service."},
        {"Virbox License Service", "virbox", 0,
         "SenseShield Virbox user licence service."},
    };
}

ServiceShim::ServiceShim(ServiceProfile profile, ServiceHandler handler)
    : profile_(std::move(profile)), handler_(std::move(handler)) {}

ServiceShim::~ServiceShim() { stop(); }

std::string ServiceShim::start(uint16_t port_override) {
    if (running_) return "service is already running";
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0)
        return std::string("could not create socket: ") + std::strerror(errno);
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);  // localhost only, ever
    addr.sin_port = htons(port_override ? port_override : profile_.tcp_port);
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::string error = std::string("could not listen on port ") +
            std::to_string(ntohs(addr.sin_port)) + ": " + std::strerror(errno) +
            " (is the real vendor service already running?)";
        ::close(listen_fd_);
        listen_fd_ = -1;
        return error;
    }
    if (::listen(listen_fd_, 8) != 0) {
        std::string error = std::string("listen failed: ") + std::strerror(errno);
        ::close(listen_fd_);
        listen_fd_ = -1;
        return error;
    }
    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    ::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &len);
    port_ = ntohs(bound.sin_port);
    running_ = true;
    thread_ = std::thread(&ServiceShim::serve_loop, this);
    return "";
}

void ServiceShim::serve_loop() {
    while (running_) {
        sockaddr_in client{};
        socklen_t len = sizeof(client);
        int fd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&client), &len);
        if (fd < 0) {
            if (running_) continue;
            break;
        }
        // One request per connection: read until EOF or 64 KiB,
        // hand to the handler, write its reply, close. Vendor
        // protocols that need sessions plug in as handlers.
        std::vector<uint8_t> request;
        uint8_t buffer[8192];
        while (request.size() < 65536) {
            ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            request.insert(request.end(), buffer, buffer + n);
            if (n < static_cast<ssize_t>(sizeof(buffer))) break;
        }
        ++requests_;
        std::vector<uint8_t> reply;
        try {
            reply = handler_(request);
        } catch (...) {
            reply.clear();
        }
        size_t sent = 0;
        while (sent < reply.size()) {
            ssize_t n = ::send(fd, reply.data() + sent, reply.size() - sent, 0);
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
        ::close(fd);
    }
}

void ServiceShim::stop() {
    if (!running_.exchange(false)) return;
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (thread_.joinable()) thread_.join();
}

}  // namespace longene
