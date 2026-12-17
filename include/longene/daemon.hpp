#pragma once
// longened, the long-running broker daemon. Until now the broker only
// answered once (`longened --once`) or through one-off helpers
// (`longenectl software-dongle`). The daemon is the piece that stays
// running: it watches USB devices come and go, says in plain language
// what will happen with each one, claims devices that have an
// installed vendor driver so nothing else grabs them, heartbeats
// those claims, and serves the Wine-client IPC socket that
// `longenectl run` hands to Wine.
//
// Honest scope: watching, planning, claiming, and IPC serving are
// real. Starting a hosted vendor driver process per claimed device
// (host supervision) is the next step; until then an IPC open for a
// real device gets a plain-language "not answering yet" instead of
// silence. With --software-dongle the synthetic dongle answers, so
// the whole beginner path can be tried with no hardware.
#include "longene/broker.hpp"
#include "longene/ipc.hpp"
#include "longene/software_dongle.hpp"
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace longene {

// Watches a set of USB devices over time. Feed it each enumeration;
// it diffs against the last one and reports plug/unplug events with
// the broker's plan for each device. Pure logic, no I/O, so tests
// can drive it with fake device lists.
class DeviceWatcher {
  public:
    using Log = std::function<void(const std::string&)>;

    DeviceWatcher(std::vector<StoredDriver> installed, Policy policy,
                  const DriverStore* store_for_verify = nullptr,
                  Log log = nullptr);

    struct Event {
        bool added = true;          // false = unplugged
        DeviceInfo device;
        DevicePlan plan;            // plan at plug-in (or last known)
        bool claimed = false;       // daemon holds the device claim
        std::string held_by;        // who holds it, if not us
    };

    // One look at the world. Returns only what changed.
    std::vector<Event> poll(const std::vector<DeviceInfo>& devices);

    size_t present() const { return present_.size(); }
    size_t claimed() { return claims_.active_claims(); }
    // Devices currently plugged in, with their plans.
    std::vector<Event> snapshot() const;

    // Stable identity for one physical device: its sysfs path when
    // known (two identical dongles stay distinct), else VID:PID+name.
    static std::string device_key(const DeviceInfo& device);

  private:
    std::vector<StoredDriver> installed_;
    Policy policy_;
    const DriverStore* store_ = nullptr;
    Log log_;
    ClaimManager claims_;
    struct Present {
        DeviceInfo device;
        DevicePlan plan;
        std::optional<ClaimManager::Claim> claim;
    };
    std::map<std::string, Present> present_;
};

struct DaemonOptions {
    std::filesystem::path socket_path;  // default_broker_socket() if empty
    std::string usb_root = "/sys/bus/usb/devices";
    int poll_ms = 1000;        // how often to look for plug/unplug
    int max_polls = 0;         // 0 = run until Ctrl-C (tests set this)
    int max_messages = 0;      // 0 = unlimited IPC requests (tests)
    bool software_dongle = false;  // synthetic dongle answers IPC
    std::string host_program = "longene-host";  // supervised per device
};

// The daemon itself: watcher + IPC socket server in one loop.
// Blocks until max_polls/max_messages is reached or SIGINT/SIGTERM.
// Returns "" on clean stop, else a plain-language error.
std::string run_daemon(const DaemonOptions& options,
                       const std::vector<StoredDriver>& installed,
                       const Policy& policy,
                       const DriverStore* store_for_verify = nullptr,
                       DeviceWatcher::Log log = nullptr);

// One IPC request against daemon state, without the socket. Exposed
// so the routing rules are testable: software dongle answers when
// enabled; otherwise Ping succeeds and opens get plain guidance
// naming what the daemon can see.
ipc::Response daemon_handle(const ipc::Message& message,
                            const DeviceWatcher& watcher,
                            SoftwareDongle* software_dongle,
                            const std::filesystem::path& host_socket = {});

}  // namespace longene
