#include "longene/broker.hpp"
#include "longene/classify.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <fstream>

namespace longene {
namespace {
std::string trim(std::string s) {
    auto not_space = [](unsigned char c) { return !std::isspace(c); };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
    s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
    return s;
}
bool parse_bool(const std::string& v, bool fallback) {
    std::string s = trim(v);
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    if (s == "true" || s == "yes" || s == "1" || s == "on") return true;
    if (s == "false" || s == "no" || s == "0" || s == "off") return false;
    return fallback;
}
// Version compare for "2.4.1.0" style strings; missing parts = 0.
int compare_versions(const std::string& a, const std::string& b) {
    auto parts = [](const std::string& v) {
        std::vector<long> out;
        size_t pos = 0;
        while (pos <= v.size()) {
            size_t dot = v.find('.', pos);
            std::string piece = v.substr(pos, dot == std::string::npos
                                                  ? std::string::npos : dot - pos);
            out.push_back(piece.empty() ? 0 : std::strtol(piece.c_str(), nullptr, 10));
            if (dot == std::string::npos) break;
            pos = dot + 1;
        }
        return out;
    };
    auto pa = parts(a), pb = parts(b);
    for (size_t i = 0; i < std::max(pa.size(), pb.size()); ++i) {
        long x = i < pa.size() ? pa[i] : 0;
        long y = i < pb.size() ? pb[i] : 0;
        if (x != y) return x < y ? -1 : 1;
    }
    return 0;
}
bool driver_matches(const StoredDriver& d, uint16_t vid, uint16_t pid) {
    for (const auto& model : d.info.models)
        for (const auto& hwid : model.hardware_ids)
            if (auto parsed = parse_usb_hardware_id(hwid);
                parsed && parsed->first == vid && parsed->second == pid)
                return true;
    return false;
}
}  // namespace

std::filesystem::path Policy::default_path() {
    if (const char* home = std::getenv("LONGENE_HOME"); home && *home)
        return std::filesystem::path(home) / "policy.conf";
    const char* home = std::getenv("HOME");
    return std::filesystem::path(home ? home : ".") / ".config" / "longene-ng" /
           "policy.conf";
}

Policy Policy::load(const std::filesystem::path& path) {
    Policy policy;
    std::ifstream in(path);
    if (!in) return policy;
    std::string line;
    while (std::getline(in, line)) {
        std::string s = trim(line);
        if (s.empty() || s[0] == '#' || s[0] == ';') continue;
        size_t eq = s.find('=');
        if (eq == std::string::npos) continue;
        std::string key = trim(s.substr(0, eq));
        std::string value = trim(s.substr(eq + 1));
        if (key == "allow_tier2")
            policy.allow_hosted_driver = parse_bool(value, policy.allow_hosted_driver);
        else if (key == "allow_tier3")
            policy.allow_kernel_assisted = parse_bool(value, policy.allow_kernel_assisted);
        else if (key == "allow_tier4")
            policy.allow_micro_vm = parse_bool(value, policy.allow_micro_vm);
        else if (key == "require_hash_pinned")
            policy.require_hash_pinned = parse_bool(value, policy.require_hash_pinned);
        else if (key == "deny") {
            unsigned vid = 0, pid = 0;
            if (std::sscanf(value.c_str(), "%x:%x", &vid, &pid) == 2)
                policy.denied_devices.insert(
                    {static_cast<uint16_t>(vid), static_cast<uint16_t>(pid)});
        }
    }
    return policy;
}

DevicePlan plan_for_device(const DeviceInfo& device,
                           const std::vector<StoredDriver>& installed,
                           const Policy& policy,
                           const DriverStore* store_for_verify) {
    DevicePlan plan;
    plan.action = PlanAction::Unsupported;
    plan.tier = Tier::Unsupported;

    if (policy.denied_devices.count({device.vendor_id, device.product_id})) {
        plan.action = PlanAction::Blocked;
        plan.explanation = "This device is on your deny list, so Longene-ng "
                           "will not touch it.";
        return plan;
    }

    // Enrich classification with the best matching installed driver.
    std::vector<const StoredDriver*> matches;
    for (const auto& d : installed)
        if (driver_matches(d, device.vendor_id, device.product_id))
            matches.push_back(&d);
    std::sort(matches.begin(), matches.end(),
              [](const StoredDriver* a, const StoredDriver* b) {
                  return compare_versions(a->info.driver_version,
                                          b->info.driver_version) > 0;
              });

    DeviceInfo enriched = device;
    if (!matches.empty()) {
        enriched.has_vendor_sys = true;
        enriched.is_kmdf = enriched.is_kmdf || matches[0]->info.is_kmdf;
        // A co-installer runs arbitrary code at install time on Windows;
        // treat it as needing a real Windows kernel (Tier 4).
        if (matches[0]->info.has_coinstaller) enriched.anti_tamper = true;
    }
    Classification c = classify(enriched);
    plan.tier = c.tier;

    switch (c.tier) {
        case Tier::Native:
            plan.action = PlanAction::UseNative;
            plan.explanation = "Linux already knows this device. Just open "
                               "your program -- no driver needed.";
            return plan;
        case Tier::ApiShim:
            plan.action = PlanAction::UseApiShim;
            plan.explanation = "Your program can talk to this device through "
                               "the built-in shim. No vendor driver needed.";
            return plan;
        case Tier::Unsupported:
            plan.action = PlanAction::Unsupported;
            plan.explanation = "This kind of driver controls the whole "
                               "machine (for example anti-cheat or security "
                               "filters), so Longene-ng honestly cannot run "
                               "it. " + c.reason;
            return plan;
        case Tier::MicroVm:
            if (!policy.allow_micro_vm) {
                plan.action = PlanAction::Blocked;
                plan.explanation = "This device needs a real Windows kernel "
                                   "in a small virtual machine (Tier 4), "
                                   "which is turned off in your policy. "
                                   "Set allow_tier4=true to enable it.";
                return plan;
            }
            plan.action = PlanAction::NeedsMicroVm;
            if (!matches.empty()) plan.driver = *matches[0];
            plan.explanation = "This device will run in the Windows "
                               "micro-VM with the device passed through.";
            return plan;
        case Tier::KernelAssisted:
            if (!policy.allow_kernel_assisted) {
                plan.action = PlanAction::Blocked;
                plan.explanation = "This device needs kernel assistance "
                                   "(Tier 3: DMA/interrupts), which is "
                                   "turned off in your policy. Set "
                                   "allow_tier3=true to enable it.";
                return plan;
            }
            [[fallthrough]];
        case Tier::HostedDriver:
            if (!policy.allow_hosted_driver) {
                plan.action = PlanAction::Blocked;
                plan.explanation = "Running vendor drivers (Tier 2) is "
                                   "turned off in your policy. Set "
                                   "allow_tier2=true to enable it.";
                return plan;
            }
            if (matches.empty()) {
                plan.action = PlanAction::InstallDriverFirst;
                plan.explanation = "This device needs its vendor driver, "
                                   "and none is installed yet. Install it "
                                   "with: longenectl install <driver folder>";
                return plan;
            }
            plan.driver = *matches[0];
            if (policy.require_hash_pinned && store_for_verify) {
                std::string problem;
                if (!store_for_verify->verify(*matches[0], problem)) {
                    plan.action = PlanAction::Blocked;
                    plan.explanation = "The installed driver files have "
                                       "changed since install (" + problem +
                                       "), so it will not be started. "
                                       "Reinstall it from the vendor folder "
                                       "if you trust it.";
                    return plan;
                }
            }
            plan.action = PlanAction::UseInstalledDriver;
            plan.explanation = "Ready: the " + matches[0]->info.provider +
                               " " + matches[0]->info.driver_version +
                               " driver is installed and will be started "
                               "for this device.";
            if (matches[0]->info.is_kmdf)
                plan.explanation += " (KMDF driver: full support lands in M4.)";
            return plan;
    }
    return plan;
}

// ---- claiming ----
std::string ClaimManager::usb_key(uint16_t vid, uint16_t pid,
                                  const std::string& serial_or_path) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "usb:%04x:%04x:", vid, pid);
    return std::string(buf) + serial_or_path;
}
void ClaimManager::expire_locked(Clock::time_point now) {
    for (auto it = claims_.begin(); it != claims_.end();)
        it = it->second.expires <= now ? claims_.erase(it) : std::next(it);
}
ClaimManager::Claim ClaimManager::claim(const std::string& device_key,
                                        const std::string& owner,
                                        std::string& held_by) {
    std::lock_guard<std::mutex> lock(mutex_);
    auto now = Clock::now();
    expire_locked(now);
    auto it = claims_.find(device_key);
    if (it != claims_.end() && it->second.owner != owner) {
        held_by = it->second.owner;
        return Claim{device_key, owner, false};
    }
    claims_[device_key] = Entry{owner, now + ttl_};
    held_by.clear();
    return Claim{device_key, owner, true};
}
bool ClaimManager::heartbeat(const Claim& claim) {
    if (!claim.valid) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    auto now = Clock::now();
    expire_locked(now);
    auto it = claims_.find(claim.device_key);
    if (it == claims_.end() || it->second.owner != claim.owner) return false;
    it->second.expires = now + ttl_;
    return true;
}
bool ClaimManager::release(const Claim& claim) {
    if (!claim.valid) return false;
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = claims_.find(claim.device_key);
    if (it == claims_.end() || it->second.owner != claim.owner) return false;
    claims_.erase(it);
    return true;
}
std::optional<std::string> ClaimManager::holder(const std::string& device_key) {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked(Clock::now());
    auto it = claims_.find(device_key);
    if (it == claims_.end()) return std::nullopt;
    return it->second.owner;
}
size_t ClaimManager::active_claims() {
    std::lock_guard<std::mutex> lock(mutex_);
    expire_locked(Clock::now());
    return claims_.size();
}

}  // namespace longene
