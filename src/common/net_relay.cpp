#include "longene/net_relay.hpp"

#include "longene/service_shim.hpp"
#include "longene/wine_installer.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace longene {
namespace {

void pump_bidirectional(int fd1, int fd2) {
    struct pollfd pfds[2] = {{fd1, POLLIN, 0}, {fd2, POLLIN, 0}};
    uint8_t buf[8192];
    for (;;) {
        int r = ::poll(pfds, 2, 1000);
        if (r < 0) break;
        if (r == 0) continue;
        for (int idx = 0; idx < 2; ++idx) {
            if (pfds[idx].revents & POLLIN) {
                int src = pfds[idx].fd;
                int dst = pfds[1 - idx].fd;
                ssize_t n = ::read(src, buf, sizeof(buf));
                if (n <= 0) return;
                ssize_t off = 0;
                while (off < n) {
                    ssize_t w = ::write(dst, buf + off, static_cast<size_t>(n - off));
                    if (w <= 0) return;
                    off += w;
                }
            }
        }
        if ((pfds[0].revents | pfds[1].revents) & (POLLHUP | POLLERR)) break;
    }
}

bool write_all(int fd, const void* buf, size_t len) {
    const auto* p = static_cast<const uint8_t*>(buf);
    while (len > 0) {
        ssize_t n = ::write(fd, p, len);
        if (n <= 0) return false;
        p += n;
        len -= static_cast<size_t>(n);
    }
    return true;
}

bool read_line_capped(int fd, std::string& out, size_t max_len) {
    out.clear();
    char ch = 0;
    while (out.size() < max_len) {
        ssize_t n = ::read(fd, &ch, 1);
        if (n <= 0) return false;
        if (ch == '\n') return true;
        out.push_back(ch);
    }
    return false;
}

int connect_tcp(const std::string& host, uint16_t port, int timeout_ms) {
    struct addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    std::string pstr = std::to_string(port);
    if (::getaddrinfo(host.c_str(), pstr.c_str(), &hints, &res) != 0 || !res)
        return -1;
    int fd = ::socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { ::freeaddrinfo(res); return -1; }
    int flags = ::fcntl(fd, F_GETFL, 0);
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int rc = ::connect(fd, res->ai_addr, res->ai_addrlen);
    ::freeaddrinfo(res);
    if (rc != 0 && errno != EINPROGRESS) { ::close(fd); return -1; }
    if (rc != 0) {
        pollfd pfd{fd, POLLOUT, 0};
        if (::poll(&pfd, 1, timeout_ms) <= 0) { ::close(fd); return -1; }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            ::close(fd);
            return -1;
        }
    }
    ::fcntl(fd, F_SETFL, flags);
    return fd;
}

bool cmd_exists(const char* prog) {
    const char* raw = std::getenv("PATH");
    if (!raw) return false;
    std::string p(raw);
    size_t pos = 0;
    while (pos <= p.size()) {
        size_t c = p.find(':', pos);
        std::string dir = p.substr(pos, c == std::string::npos ? std::string::npos : c - pos);
        if (!dir.empty() && ::access((fs::path(dir) / prog).c_str(), X_OK) == 0)
            return true;
        if (c == std::string::npos) break;
        pos = c + 1;
    }
    return false;
}

}  // namespace

// ---- 1. LAN Licence Server Discovery ----

std::vector<DiscoveredLicenceServer> discover_licence_servers(
    const std::vector<std::string>& extra_hosts, int timeout_ms) {
    std::vector<std::string> hosts = {"127.0.0.1"};
    for (const auto& h : extra_hosts) {
        if (!h.empty() && h != "127.0.0.1" && h != "localhost")
            hosts.push_back(h);
    }

    auto profiles = known_service_profiles();
    std::vector<DiscoveredLicenceServer> found;
    for (const auto& host : hosts) {
        bool is_local = (host == "127.0.0.1" || host == "localhost");
        for (const auto& p : profiles) {
            if (p.tcp_port == 0) continue;
            if (tcp_port_ready(host, p.tcp_port, timeout_ms)) {
                found.push_back({host, p.service, p.name, p.tcp_port, is_local});
            }
        }
    }
    return found;
}

// ---- 2. Remote Dongle Broker Relay ----

RemoteBrokerServer::~RemoteBrokerServer() { stop(); }

std::string RemoteBrokerServer::start(const std::string& bind_ip, uint16_t port,
                                      fs::path broker_unix_socket,
                                      std::string auth_token) {
    if (running_.load()) return "";
    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0)
        return std::string("Could not create relay socket: ") + std::strerror(errno);
    int yes = 1;
    ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, bind_ip.c_str(), &addr.sin_addr) != 1) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        return "Invalid bind IP address: " + bind_ip;
    }
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(listen_fd_, 8) != 0) {
        std::string err = "Could not bind relay on " + bind_ip + ":" +
                          std::to_string(port) + ": " + std::strerror(errno);
        ::close(listen_fd_);
        listen_fd_ = -1;
        return err;
    }
    sockaddr_in bound{};
    socklen_t blen = sizeof(bound);
    ::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &blen);
    port_ = ntohs(bound.sin_port);
    unix_sock_ = std::move(broker_unix_socket);
    token_ = std::move(auth_token);
    running_.store(true);
    thread_ = std::thread(&RemoteBrokerServer::accept_loop, this);
    return "";
}

void RemoteBrokerServer::stop() {
    if (!running_.exchange(false)) return;
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (thread_.joinable()) thread_.join();
}

void RemoteBrokerServer::accept_loop() {
    while (running_.load()) {
        pollfd pfd{listen_fd_, POLLIN, 0};
        if (::poll(&pfd, 1, 200) <= 0) continue;
        int cfd = ::accept(listen_fd_, nullptr, nullptr);
        if (cfd < 0) continue;
        std::string expected_tok = token_;
        fs::path usock = unix_sock_;
        std::thread([cfd, expected_tok, usock]() {
            if (!expected_tok.empty()) {
                std::string line;
                if (!read_line_capped(cfd, line, 256) ||
                    line != "PLUGWINE-TOKEN:" + expected_tok) {
                    ::close(cfd);
                    return;
                }
            }
            int ufd = ::socket(AF_UNIX, SOCK_STREAM, 0);
            sockaddr_un uaddr{};
            uaddr.sun_family = AF_UNIX;
            std::strncpy(uaddr.sun_path, usock.c_str(), sizeof(uaddr.sun_path) - 1);
            if (ufd < 0 ||
                ::connect(ufd, reinterpret_cast<sockaddr*>(&uaddr), sizeof(uaddr)) != 0) {
                if (ufd >= 0) ::close(ufd);
                ::close(cfd);
                return;
            }
            pump_bidirectional(cfd, ufd);
            ::close(ufd);
            ::close(cfd);
        }).detach();
    }
}

RemoteBrokerClient::~RemoteBrokerClient() { stop(); }

std::string RemoteBrokerClient::start(const fs::path& local_unix_socket,
                                      const std::string& remote_host,
                                      uint16_t remote_port,
                                      std::string auth_token) {
    if (running_.load()) return "";
    if (local_unix_socket.string().size() >= sizeof(sockaddr_un::sun_path))
        return "Local Unix socket path too long.";
    std::error_code ec;
    fs::remove(local_unix_socket, ec);
    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (listen_fd_ < 0)
        return std::string("Could not create local Unix socket: ") + std::strerror(errno);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, local_unix_socket.c_str(), sizeof(addr.sun_path) - 1);
    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(listen_fd_, 8) != 0) {
        std::string err = "Could not bind " + local_unix_socket.string() + ": " + std::strerror(errno);
        ::close(listen_fd_);
        listen_fd_ = -1;
        return err;
    }
    ::chmod(local_unix_socket.c_str(), 0600);
    unix_sock_ = local_unix_socket;
    host_ = remote_host;
    port_ = remote_port;
    token_ = std::move(auth_token);
    running_.store(true);
    thread_ = std::thread(&RemoteBrokerClient::accept_loop, this);
    return "";
}

void RemoteBrokerClient::stop() {
    if (!running_.exchange(false)) return;
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (thread_.joinable()) thread_.join();
    std::error_code ec;
    if (!unix_sock_.empty()) fs::remove(unix_sock_, ec);
}

void RemoteBrokerClient::accept_loop() {
    while (running_.load()) {
        pollfd pfd{listen_fd_, POLLIN, 0};
        if (::poll(&pfd, 1, 200) <= 0) continue;
        int cfd = ::accept(listen_fd_, nullptr, nullptr);
        if (cfd < 0) continue;
        std::string host = host_;
        uint16_t port = port_;
        std::string tok = token_;
        std::thread([cfd, host, port, tok]() {
            int tfd = connect_tcp(host, port, 3000);
            if (tfd < 0) { ::close(cfd); return; }
            if (!tok.empty()) {
                std::string hdr = "PLUGWINE-TOKEN:" + tok + "\n";
                if (!write_all(tfd, hdr.data(), hdr.size())) {
                    ::close(tfd);
                    ::close(cfd);
                    return;
                }
            }
            pump_bidirectional(cfd, tfd);
            ::close(tfd);
            ::close(cfd);
        }).detach();
    }
}

// ---- 3. Wine 32-bit (WoW64/wine32) & VC++ Runtime Health Helper ----

WineRuntimeHealth inspect_wine_runtime_health(const fs::path& prefix_override) {
    WineRuntimeHealth h;
    h.wine_path = find_wine_binary();
    h.wine_found = !h.wine_path.empty();
    h.winetricks_found = cmd_exists("winetricks");

    // Detect 32-bit Wine support: either wine32 binary, WoW64 portable Wine, or i386 wine libs.
    h.wine32_ready =
        cmd_exists("wine32") ||
        ::access("/usr/lib/wine/wine", X_OK) == 0 ||
        ::access("/usr/lib/i386-linux-gnu/wine/i386-unix/ntdll.so", F_OK) == 0 ||
        h.wine_path.find("longene-ng/wine") != std::string::npos;

    fs::path pfx = prefix_override;
    if (pfx.empty()) {
        if (const char* wp = std::getenv("WINEPREFIX"); wp && *wp)
            pfx = wp;
        else if (const char* home = std::getenv("HOME"); home && *home)
            pfx = fs::path(home) / ".wine";
    }
    std::error_code ec;
    if (!pfx.empty()) {
        fs::path s32 = pfx / "drive_c" / "windows" / "system32";
        h.vcrun_present = fs::exists(s32 / "vcruntime140.dll", ec) ||
                          fs::exists(s32 / "msvcp140.dll", ec);
    }

    if (!h.wine_found) {
        h.summary = "Wine is not installed yet.";
        h.fix_hint = "Click 'Install Wine Now' (or run: plugwine install-wine --portable).";
    } else if (!h.wine32_ready) {
        h.summary = "64-bit Wine is ready; 32-bit Wine (wine32 / WoW64) was not detected.";
        h.fix_hint = "For 32-bit Windows apps, run: sudo dpkg --add-architecture i386 && sudo apt update && sudo apt install wine32 (or download Portable WoW64 Wine in Details).";
    } else if (!h.vcrun_present) {
        h.summary = "Wine (64-bit & 32-bit) is ready; VC++ 2015-2022 runtime not yet detected in default prefix.";
        h.fix_hint = h.winetricks_found
                         ? "Optional for apps needing vcruntime140.dll: winetricks -q vcrun2022"
                         : "Optional if an app asks for vcruntime140.dll: install winetricks and run 'winetricks -q vcrun2022'.";
    } else {
        h.summary = "Wine (64-bit & 32-bit) + VC++ runtime look ready.";
        h.fix_hint = "";
    }
    return h;
}

}  // namespace longene
