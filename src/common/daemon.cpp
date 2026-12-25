#include "longene/daemon.hpp"

#include "longene/host_ipc.hpp"
#include "longene/pe.hpp"
#include "longene/supervisor.hpp"
#include "longene/usb.hpp"

#include <atomic>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace fs = std::filesystem;
namespace longene {
namespace {

std::string device_label(const DeviceInfo& d) {
    char id[16];
    std::snprintf(id, sizeof(id), "%04x:%04x", d.vendor_id, d.product_id);
    std::string label = id;
    if (!d.product.empty()) label += " " + d.product;
    return label;
}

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

std::atomic<bool> g_stop{false};
void on_signal(int) { g_stop = true; }

}  // namespace

std::string DeviceWatcher::device_key(const DeviceInfo& device) {
    if (!device.sysfs_path.empty()) return device.sysfs_path;
    char id[16];
    std::snprintf(id, sizeof(id), "%04x:%04x", device.vendor_id,
                  device.product_id);
    return std::string(id) + ":" + device.product + ":" + device.serial;
}

DeviceWatcher::DeviceWatcher(std::vector<StoredDriver> installed,
                             Policy policy,
                             const DriverStore* store_for_verify, Log log)
    : installed_(std::move(installed)),
      policy_(policy),
      store_(store_for_verify),
      log_(std::move(log)) {}

std::vector<DeviceWatcher::Event> DeviceWatcher::poll(
    const std::vector<DeviceInfo>& devices) {
    std::vector<Event> events;
    std::map<std::string, DeviceInfo> now;
    for (const auto& d : devices) now[device_key(d)] = d;

    // Unplugged since last look: release any claim so the device is
    // free the moment it comes back (or for another program).
    for (auto it = present_.begin(); it != present_.end();) {
        if (now.count(it->first)) {
            ++it;
            continue;
        }
        Event event;
        event.added = false;
        event.device = it->second.device;
        event.plan = it->second.plan;
        if (it->second.claim) claims_.release(*it->second.claim);
        if (log_)
            log_("unplugged: " + device_label(event.device) +
                 " -- claim released");
        events.push_back(event);
        it = present_.erase(it);
    }

    // Still here: heartbeat claims so they never expire under us.
    for (auto& [key, present] : present_)
        if (present.claim) claims_.heartbeat(*present.claim);

    // New arrivals: plan each one out loud, claim the ones whose
    // installed vendor driver we will host.
    for (const auto& [key, device] : now) {
        if (present_.count(key)) continue;
        Present present;
        present.device = device;
        present.plan = plan_for_device(device, installed_, policy_, store_);
        Event event;
        event.added = true;
        event.device = device;
        event.plan = present.plan;
        if (present.plan.action == PlanAction::UseInstalledDriver) {
            std::string identity = device.serial.empty()
                                       ? key
                                       : device.serial;
            auto claim_key = ClaimManager::usb_key(
                device.vendor_id, device.product_id, identity);
            std::string held_by;
            auto claim = claims_.claim(claim_key, "longened", held_by);
            if (claim.valid) {
                present.claim = claim;
                event.claimed = true;
            } else {
                event.held_by = held_by;
            }
        }
        if (log_) {
            std::string line = "plugged in: " + device_label(device) +
                               " [" + tier_name(present.plan.tier) +
                               "] " + present.plan.explanation;
            if (event.claimed)
                line += " (claimed by longened)";
            else if (!event.held_by.empty())
                line += " (already claimed by " + event.held_by + ")";
            log_(line);
        }
        present_[key] = std::move(present);
        events.push_back(event);
    }
    return events;
}

std::vector<DeviceWatcher::Event> DeviceWatcher::snapshot() const {
    std::vector<Event> out;
    for (const auto& [key, present] : present_) {
        Event event;
        event.added = true;
        event.device = present.device;
        event.plan = present.plan;
        event.claimed = present.claim.has_value();
        out.push_back(event);
    }
    return out;
}

ipc::Response daemon_handle(const ipc::Message& message,
                            const DeviceWatcher& watcher,
                            SoftwareDongle* software_dongle,
                            const fs::path& host_socket) {
    if (software_dongle) return software_dongle->handle(message);
    // A supervised host owns the claimed device: it answers.
    if (!host_socket.empty() &&
        message.type != ipc::MessageType::Ping) {
        if (auto forwarded = forward_ipc(host_socket, message))
            return *forwarded;
    }
    ipc::Response response;
    response.request_id = message.request_id;
    if (message.type == ipc::MessageType::Ping) {
        response.status = NtStatus::Success;
        return response;
    }
    if (message.type == ipc::MessageType::EnumInterfaces) {
        std::string lines;
        for (const auto& ev : watcher.snapshot()) {
            char vidpid[16];
            std::snprintf(vidpid, sizeof(vidpid), "%04x:%04x",
                          ev.device.vendor_id, ev.device.product_id);
            std::string name = ev.device.product.empty()
                                   ? "USB Device"
                                   : ev.device.product;
            lines += std::string(R"(\\.\PlugWineUSB_)") + vidpid + "|" +
                     vidpid + "|{a5dcbf10-6530-11d2-901f-00c04fb951ed}|" +
                     name + "\n";
        }
        response.payload.assign(lines.begin(), lines.end());
        response.status = NtStatus::Success;
        return response;
    }
    response.status = NtStatus::DeviceNotConnected;
    auto devices = watcher.snapshot();
    if (devices.empty()) {
        response.message =
            "longened is running and watching, but no USB device is "
            "plugged in yet -- plug in your dongle or device, or try "
            "'longened --software-dongle' to test with the pretend one";
    } else {
        response.message =
            "longened can see " + std::to_string(devices.size()) +
            " device(s), but no hosted driver is answering yet -- "
            "first seen: " + device_label(devices[0].device) + ". " +
            devices[0].plan.explanation;
    }
    return response;
}

std::string run_daemon(const DaemonOptions& options,
                       const std::vector<StoredDriver>& installed,
                       const Policy& policy,
                       const DriverStore* store_for_verify,
                       DeviceWatcher::Log log) {
    fs::path socket_path = options.socket_path.empty()
                               ? default_broker_socket()
                               : options.socket_path;
    if (socket_path.string().size() >= sizeof(sockaddr_un::sun_path))
        return "socket path is too long: " + socket_path.string();
    std::error_code ec;
    fs::remove(socket_path, ec);  // stale socket from an earlier run

    int listener = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (listener < 0)
        return std::string("could not create socket: ") +
               std::strerror(errno);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socket_path.c_str(),
                 sizeof(addr.sun_path) - 1);
    if (::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) !=
            0 ||
        ::listen(listener, 4) != 0) {
        std::string error = "could not listen on " + socket_path.string() +
                            ": " + std::strerror(errno) +
                            " (is longened already running?)";
        ::close(listener);
        return error;
    }
    ::chmod(socket_path.c_str(), 0600);

    DeviceWatcher watcher(installed, policy, store_for_verify, log);
    HostSupervisor supervisor(log);
    std::optional<SoftwareDongle> dongle;
    if (options.software_dongle) {
        dongle.emplace();
        dongle->plug_in();
    }
    if (log)
        log("longened watching " + options.usb_root + ", serving " +
            socket_path.string() +
            (options.software_dongle
                 ? " (software dongle plugged in: \\\\.\\SyntheticDongle)"
                 : "") +
            " -- Ctrl-C to stop");

    g_stop = false;
    struct sigaction action {};
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    struct sigaction old_int {}, old_term {};
    sigaction(SIGINT, &action, &old_int);
    sigaction(SIGTERM, &action, &old_term);

    int polls = 0;
    int answered = 0;
    std::string error;
    while (!g_stop &&
           (options.max_polls == 0 || polls < options.max_polls) &&
           (options.max_messages == 0 || answered < options.max_messages)) {
        for (const auto& event :
             watcher.poll(enumerate_usb_sysfs(options.usb_root))) {
            std::string key = DeviceWatcher::device_key(event.device);
            if (!event.added) {
                supervisor.stop(key);
            } else if (event.claimed && event.plan.driver) {
                // Prefer an x86_64 (PE32+) .sys in the stored package; fall back
                // to the first .sys if architecture cannot be distinguished.
                std::string sys;
                std::string fallback_sys;
                std::error_code walk_ec;
                for (const auto& entry : fs::recursive_directory_iterator(
                         event.plan.driver->path, walk_ec)) {
                    if (!entry.is_regular_file()) continue;
                    std::string name = entry.path().filename().string();
                    if (name.size() > 4 &&
                        (name.ends_with(".sys") || name.ends_with(".SYS"))) {
                        if (fallback_sys.empty()) fallback_sys = entry.path().string();
                        std::ifstream f(entry.path(), std::ios::binary);
                        std::vector<uint8_t> head(4096);
                        f.read(reinterpret_cast<char*>(head.data()),
                               static_cast<std::streamsize>(head.size()));
                        head.resize(static_cast<size_t>(f.gcount()));
                        auto pe = parse_pe(head);
                        if (pe.ok && pe.info.machine == 0x8664 &&
                            pe.info.is_pe32_plus) {
                            sys = entry.path().string();
                            break;
                        }
                    }
                }
                if (sys.empty()) sys = fallback_sys;
                if (sys.empty()) {
                    if (log)
                        log("no .sys file in the installed driver "
                            "package, so no driver host was started");
                } else {
                    std::vector<std::string> argv = {
                        options.host_program, "serve", sys, "--socket",
                        host_socket_path(key).string()};
                    // If sysfs exposes busnum/devnum, pass /dev/bus/usb/BBB/DDD.
                    if (!event.device.sysfs_path.empty()) {
                        std::ifstream bf(fs::path(event.device.sysfs_path) / "busnum");
                        std::ifstream df(fs::path(event.device.sysfs_path) / "devnum");
                        int bus = 0, dev = 0;
                        if ((bf >> bus) && (df >> dev) && bus > 0 && dev > 0) {
                            char node[64];
                            std::snprintf(node, sizeof(node),
                                          "/dev/bus/usb/%03d/%03d", bus, dev);
                            if (fs::exists(node, walk_ec)) {
                                argv.push_back("--usb-node");
                                argv.push_back(node);
                            }
                        }
                    }
                    std::string host_error = supervisor.start({key, argv});
                    if (!host_error.empty() && log) log(host_error);
                }
            }
        }
        supervisor.poll();
        ++polls;

        pollfd pfd{listener, POLLIN, 0};
        int ready = ::poll(&pfd, 1, options.poll_ms);
        if (ready < 0) {
            if (errno == EINTR) continue;
            error = std::string("poll failed: ") + std::strerror(errno);
            break;
        }
        if (ready == 0 || !(pfd.revents & POLLIN)) continue;

        int conn = ::accept(listener, nullptr, nullptr);
        if (conn < 0) continue;
        // Short per-frame timeout so a quiet client never stalls USB polling.
        timeval timeout{1, 0};
        setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        fs::path pinned_host_socket;
        while (!g_stop &&
               (options.max_messages == 0 ||
                answered < options.max_messages)) {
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
            fs::path host_socket = pinned_host_socket;
            if (message.type == ipc::MessageType::OpenDevice) {
                std::string target(message.payload.begin(), message.payload.end());
                host_socket.clear();
                for (const auto& device : watcher.snapshot()) {
                    if (!device.claimed) continue;
                    fs::path cand = host_socket_path(
                        DeviceWatcher::device_key(device.device));
                    if (host_socket.empty()) host_socket = cand;
                    if (!device.device.product.empty() &&
                        target.find(device.device.product) != std::string::npos) {
                        host_socket = cand;
                        break;
                    }
                }
                pinned_host_socket = host_socket;
            } else if (host_socket.empty()) {
                for (const auto& device : watcher.snapshot())
                    if (device.claimed) {
                        host_socket = host_socket_path(
                            DeviceWatcher::device_key(device.device));
                        break;
                    }
            }
            ipc::Response response = daemon_handle(
                message, watcher, dongle ? &*dongle : nullptr, host_socket);
            if (!write_exact(conn, ipc::encode(response))) break;
            ++answered;
        }
        ::close(conn);
    }

    supervisor.stop_all();
    sigaction(SIGINT, &old_int, nullptr);
    sigaction(SIGTERM, &old_term, nullptr);
    ::close(listener);
    fs::remove(socket_path, ec);
    if (log && error.empty()) log("longened stopped");
    return error;
}

}  // namespace longene
