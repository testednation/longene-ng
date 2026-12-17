#pragma once
// M2: broker policy + device claiming. The broker is the traffic
// controller: for each device it decides, in plain language, what
// should happen (use Linux directly, use an installed vendor driver,
// install one first, use the micro-VM, or refuse) and it makes sure
// only one program/driver claims a device at a time.
//
// Beginner translation: plug something in, and this is the part that
// answers "what do we do with this?" -- safely, and out loud.
#include "longene/device.hpp"
#include "longene/store.hpp"
#include <chrono>
#include <filesystem>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace longene {

struct Policy {
    bool allow_hosted_driver = true;    // Tier 2
    bool allow_kernel_assisted = false; // Tier 3: opt-in, more privilege
    bool allow_micro_vm = false;        // Tier 4: opt-in, heavyweight
    bool require_hash_pinned = true;    // refuse tampered stored drivers
    // Devices never to touch, as (vendor_id, product_id).
    std::set<std::pair<uint16_t, uint16_t>> denied_devices;

    // key=value file; missing file = defaults. Unknown keys ignored.
    //   allow_tier2=true  allow_tier3=false  allow_tier4=false
    //   require_hash_pinned=true
    //   deny=0529:0001        (repeatable, hex VID:PID)
    static Policy load(const std::filesystem::path& path);
    static std::filesystem::path default_path();
};

enum class PlanAction {
    UseNative,          // Linux already handles it; just open the program
    UseApiShim,         // WinUSB/HID/serial shim, no vendor driver needed
    UseInstalledDriver, // claim device + start hosted vendor driver
    InstallDriverFirst, // no matching driver installed yet
    NeedsMicroVm,       // only a real Windows kernel will do
    Blocked,            // policy says no (with a plain-language reason)
    Unsupported,        // whole-machine filter etc.; honestly refused
};

struct DevicePlan {
    PlanAction action;
    Tier tier;
    std::optional<StoredDriver> driver;  // chosen driver, if any
    std::string explanation;             // plain language, beginner-safe
};

// Decide what to do with one device. `installed` is the driver store's
// contents; `verify` re-checks hash pinning for the chosen driver.
DevicePlan plan_for_device(const DeviceInfo& device,
                           const std::vector<StoredDriver>& installed,
                           const Policy& policy,
                           const DriverStore* store_for_verify = nullptr);

// Exclusive device claiming: one owner per device key at a time.
// Claims expire if the owner stops heartbeating (crashed host etc.),
// so a device never stays locked forever.
class ClaimManager {
  public:
    using Clock = std::chrono::steady_clock;
    explicit ClaimManager(std::chrono::seconds ttl = std::chrono::seconds(30))
        : ttl_(ttl) {}

    struct Claim {
        std::string device_key;
        std::string owner;
        bool valid = false;
    };
    // Returns a valid claim, or invalid + who holds it in `held_by`.
    Claim claim(const std::string& device_key, const std::string& owner,
                std::string& held_by);
    bool heartbeat(const Claim& claim);
    bool release(const Claim& claim);
    std::optional<std::string> holder(const std::string& device_key);
    size_t active_claims();

    static std::string usb_key(uint16_t vid, uint16_t pid,
                               const std::string& serial_or_path);

  private:
    void expire_locked(Clock::time_point now);
    std::chrono::seconds ttl_;
    std::mutex mutex_;
    struct Entry { std::string owner; Clock::time_point expires; };
    std::unordered_map<std::string, Entry> claims_;
};

}  // namespace longene
