#include "longene/service_shim.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace longene {
namespace {

bool send_all_fd(int fd, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) return false;
        sent += static_cast<size_t>(n);
    }
    return true;
}

int connect_tcp(const std::string& host, uint16_t port, int timeout_ms) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int flags = ::fcntl(fd, F_GETFL, 0);
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        ::close(fd);
        return -1;
    }
    int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        ::close(fd);
        return -1;
    }
    if (rc != 0) {
        pollfd pfd{fd, POLLOUT, 0};
        int ready = ::poll(&pfd, 1, timeout_ms);
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (ready <= 0 ||
            ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 ||
            so_err != 0) {
            ::close(fd);
            return -1;
        }
    }
    ::fcntl(fd, F_SETFL, flags);
    return fd;
}

}  // namespace

std::vector<ServiceProfile> known_service_profiles() {
    return {
        {"Sentinel LDK License Manager", "hasplms", 1947,
         "Thales Sentinel/HASP: apps query the service, service "
         "talks to the dongle driver or SL software container."},
        {"CodeMeter License Server", "CodeMeter", 22350,
         "WIBU CodeMeter: service + CmDongle/CmActLicense + WebAdmin (22352)."},
        {"Guardant Control Center", "grdcontrol", 3189,
         "Guardant Sign/Time/DL software & network license server + Web UI."},
        {"Guardant 7 License Server", "gldsd", 3185,
         "Guardant Net dongle license server + Web admin (TCP 3185)."},
        {"WibuKey Network Server", "wksvw32", 22347,
         "WIBU WibuKey WkLAN network licence server (TCP 22347)."},
        {"MARX CRYPTO-BOX CBIOS Server", "netcbios_server", 8765,
         "MARX CRYPTO-BOX network server (TCP 8765 / UDP 8766)."},
        {"KEYLOK network server", "klserver", 0,
         "KEYLOK network mode only; standalone needs no service."},
        {"Virbox License Service", "virbox", 0,
         "SenseShield Virbox user licence service."},
        {"PACE iLok License Manager", "PACELicenseDServices", 0,
         "PACE iLok USB dongle / machine licence daemon (Pro Tools, audio DAW plugins)."},
        {"Steinberg eLicenser / Activation", "eLicenser", 0,
         "Steinberg / Cubase USB-eLicenser & Activation Manager bridge."},
        {"Autodesk / FlexNet License Server", "lmgrd", 27000,
         "FlexNet / FlexLM / Autodesk / SOLIDWORKS floating network licence server (TCP 27000)."},
    };
}

bool tcp_port_ready(const std::string& host, uint16_t port, int timeout_ms) {
    if (port == 0) return false;
    int fd = connect_tcp(host, port, timeout_ms);
    if (fd < 0) return false;
    ::close(fd);
    return true;
}

ServiceShim::ServiceShim(ServiceProfile profile, ServiceHandler handler)
    : profile_(std::move(profile)), handler_(std::move(handler)) {}

ServiceShim::ServiceShim(ServiceProfile profile, std::string target_host,
                         uint16_t target_port)
    : profile_(std::move(profile)),
      proxy_mode_(true),
      target_host_(std::move(target_host)),
      target_port_(target_port) {}

std::unique_ptr<ServiceShim> ServiceShim::tcp_proxy(
    ServiceProfile profile, std::string target_host, uint16_t target_port) {
    return std::unique_ptr<ServiceShim>(new ServiceShim(
        std::move(profile), std::move(target_host), target_port));
}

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
    if (::listen(listen_fd_, 16) != 0) {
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

void ServiceShim::handle_client(int fd) {
    // Persistent multi-request session: keep reading messages until the client
    // closes the TCP connection or the shim stops.
    timeval tv{5, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    uint8_t buffer[8192];
    while (running_) {
        ssize_t n = ::recv(fd, buffer, sizeof(buffer), 0);
        if (n <= 0) break;
        std::vector<uint8_t> request(buffer, buffer + n);
        // Drain any immediately queued bytes for this message without blocking.
        while (request.size() < 65536) {
            pollfd pfd{fd, POLLIN, 0};
            if (::poll(&pfd, 1, 0) <= 0 || !(pfd.revents & POLLIN)) break;
            ssize_t more = ::recv(fd, buffer, sizeof(buffer), 0);
            if (more <= 0) break;
            request.insert(request.end(), buffer, buffer + more);
        }
        ++requests_;
        std::vector<uint8_t> reply;
        try {
            if (handler_) reply = handler_(request);
        } catch (...) {
            reply.clear();
        }
        if (!reply.empty() && !send_all_fd(fd, reply.data(), reply.size()))
            break;
    }
    ::close(fd);
}

void ServiceShim::handle_proxy_client(int client_fd) {
    int upstream = connect_tcp(target_host_, target_port_, 2000);
    if (upstream < 0) {
        ::close(client_fd);
        return;
    }
    pollfd pfds[2] = {
        {client_fd, POLLIN, 0},
        {upstream, POLLIN, 0},
    };
    uint8_t buf[16384];
    while (running_) {
        int ready = ::poll(pfds, 2, 500);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (ready == 0) continue;
        if (pfds[0].revents & POLLIN) {
            ssize_t n = ::recv(client_fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            ++requests_;
            if (!send_all_fd(upstream, buf, static_cast<size_t>(n))) break;
        }
        if (pfds[1].revents & POLLIN) {
            ssize_t n = ::recv(upstream, buf, sizeof(buf), 0);
            if (n <= 0) break;
            if (!send_all_fd(client_fd, buf, static_cast<size_t>(n))) break;
        }
        if ((pfds[0].revents | pfds[1].revents) & (POLLHUP | POLLERR | POLLNVAL))
            break;
    }
    ::close(upstream);
    ::close(client_fd);
}

void ServiceShim::serve_loop() {
    while (running_) {
        sockaddr_in client{};
        socklen_t len = sizeof(client);
        int fd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&client), &len);
        if (fd < 0) {
            if (running_ && errno == EINTR) continue;
            if (running_) continue;
            break;
        }
        ++sessions_;
        if (proxy_mode_) {
            std::thread(&ServiceShim::handle_proxy_client, this, fd).detach();
        } else {
            handle_client(fd);
        }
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

// ---- WineServiceSupervisor ------------------------------------------
WineServiceSupervisor::WineServiceSupervisor(ServiceProfile profile,
                                             std::vector<std::string> command)
    : profile_(std::move(profile)), command_(std::move(command)) {}

WineServiceSupervisor::~WineServiceSupervisor() { stop(); }

std::string WineServiceSupervisor::start() {
    if (command_.empty()) return "no service command configured";
    if (alive()) return "";
    pid_t pid = ::fork();
    if (pid < 0)
        return std::string("could not launch service: ") + std::strerror(errno);
    if (pid == 0) {
        std::vector<char*> argv;
        argv.reserve(command_.size() + 1);
        for (auto& s : command_) argv.push_back(s.data());
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    pid_ = static_cast<int>(pid);
    return "";
}

void WineServiceSupervisor::stop() {
    if (pid_ <= 0) return;
    ::kill(pid_, SIGTERM);
    int status = 0;
    for (int i = 0; i < 20; ++i) {
        if (::waitpid(pid_, &status, WNOHANG) == pid_) {
            pid_ = -1;
            return;
        }
        ::usleep(25000);
    }
    ::kill(pid_, SIGKILL);
    ::waitpid(pid_, &status, 0);
    pid_ = -1;
}

bool WineServiceSupervisor::alive() {
    if (pid_ <= 0) return false;
    int status = 0;
    pid_t done = ::waitpid(pid_, &status, WNOHANG);
    if (done == pid_) {
        pid_ = -1;
        return false;
    }
    return true;
}

bool WineServiceSupervisor::poll_and_supervise(uint32_t max_restarts) {
    if (alive()) return true;
    if (restarts_ >= max_restarts) return false;
    ++restarts_;
    return start().empty();
}

}  // namespace longene
