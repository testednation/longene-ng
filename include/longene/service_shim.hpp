#pragma once
// Service shim: the plumbing a Windows licence service needs on
// Linux, without pretending to be the vendor's service.
//
// Sentinel (hasplms, TCP 1947), CodeMeter (TCP 22350) and friends
// are not just drivers: applications talk to a licence *service*.
// This layer provides what Longene-ng can honestly provide:
//   - an SCM-like registry (register/start/stop/query services),
//   - a localhost TCP endpoint per service,
//   - stream forwarding to a handler (hosted driver / Wine service
//     binary / Tier 4 micro-VM),
//   - plain-language status for beginners.
//
// It does NOT implement vendor licence protocols or synthesise
// licence responses. A real vendor service still has to answer for
// itself, with the real dongle present.
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace longene {

struct ServiceProfile {
    std::string name;        // "Sentinel LDK License Manager"
    std::string service;     // "hasplms"
    uint16_t tcp_port = 0;   // 1947
    std::string note;
};

// Known licence-service shapes (ports are the vendors' documented
// defaults). Profiles describe plumbing only, not protocols.
std::vector<ServiceProfile> known_service_profiles();

using ServiceHandler =
    std::function<std::vector<uint8_t>(const std::vector<uint8_t>& request)>;

class ServiceShim {
public:
    ServiceShim(ServiceProfile profile, ServiceHandler handler);
    ~ServiceShim();
    ServiceShim(const ServiceShim&) = delete;
    ServiceShim& operator=(const ServiceShim&) = delete;

    // Bind 127.0.0.1:port (0 = pick a free port, for tests).
    // Returns plain-language error, empty on success.
    std::string start(uint16_t port_override = 0);
    void stop();
    bool running() const { return running_.load(); }
    uint16_t port() const { return port_; }
    const ServiceProfile& profile() const { return profile_; }
    uint64_t requests_seen() const { return requests_.load(); }

private:
    void serve_loop();
    ServiceProfile profile_;
    ServiceHandler handler_;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> requests_{0};
    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::thread thread_;
};

}  // namespace longene
