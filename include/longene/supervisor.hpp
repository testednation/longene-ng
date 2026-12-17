#pragma once
// Host supervision: one sandboxed driver-host process per claimed
// device, kept alive by the daemon. Plug in -> start host; host
// crashes -> restart with backoff (a few times, then plain-language
// give-up); unplug -> stop host. Vendor code never runs in the
// daemon itself.
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace longene {

struct HostSpec {
    std::string device_key;              // DeviceWatcher::device_key
    std::vector<std::string> command;    // argv, command[0] = program
    int max_restarts = 3;
};

struct HostStatus {
    std::string device_key;
    bool running = false;
    int pid = -1;
    int restarts = 0;
    std::string last_exit;               // plain language
};

class HostSupervisor {
  public:
    using Log = std::function<void(const std::string&)>;
    explicit HostSupervisor(Log log = nullptr);
    ~HostSupervisor();
    HostSupervisor(const HostSupervisor&) = delete;
    HostSupervisor& operator=(const HostSupervisor&) = delete;

    // Start (or replace) the host for a device. Plain error or "".
    std::string start(const HostSpec& spec);
    // Stop one device's host (unplug). SIGTERM, then SIGKILL.
    void stop(const std::string& device_key);
    void stop_all();
    // Reap exits, restart crashed hosts whose backoff elapsed.
    // Call from the daemon loop; returns events in plain language.
    std::vector<std::string> poll();
    std::vector<HostStatus> status() const;
    size_t running() const;

  private:
    struct Host {
        HostSpec spec;
        int pid = -1;
        int restarts = 0;
        std::chrono::steady_clock::time_point restart_at{};
        bool waiting_restart = false;
        std::string last_exit;
    };
    std::string spawn(Host& host);
    void log_line(const std::string& line);
    Log log_;
    std::map<std::string, Host> hosts_;
};

}  // namespace longene
