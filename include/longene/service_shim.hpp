#pragma once
// Service shim: the plumbing a Windows licence service needs on
// Linux, without pretending to be the vendor's service.
//
// Sentinel (hasplms, TCP 1947), CodeMeter (TCP 22350) and friends
// are not just drivers: applications talk to a licence *service*.
// This layer provides what Longene-ng can honestly provide:
//   - an SCM-like registry (register/start/stop/query services),
//   - a localhost TCP endpoint per service supporting persistent
//     multi-request connections and concurrent clients,
//   - bidirectional TCP stream proxy forwarding to a Wine-hosted
//     vendor service or Tier 4 micro-VM,
//   - Wine service process supervision (start/stop/restart + TCP probe),
//   - plain-language status for beginners.
//
// It does NOT implement vendor licence protocols or synthesise
// licence responses. A real vendor service still has to answer for
// itself, with the real dongle (or legitimate software licence) present.
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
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

// Probe whether a localhost TCP port is accepting connections.
bool tcp_port_ready(const std::string& host, uint16_t port,
                    int timeout_ms = 250);

using ServiceHandler =
    std::function<std::vector<uint8_t>(const std::vector<uint8_t>& request)>;

class ServiceShim {
public:
    ServiceShim(ServiceProfile profile, ServiceHandler handler);
    // Bidirectional persistent TCP proxy mode: forwards localhost TCP
    // sessions verbatim to target_host:target_port (e.g. a Wine-hosted
    // vendor licence service or Tier 4 micro-VM).
    static std::unique_ptr<ServiceShim> tcp_proxy(
        ServiceProfile profile, std::string target_host, uint16_t target_port);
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
    uint64_t sessions_seen() const { return sessions_.load(); }

private:
    ServiceShim(ServiceProfile profile, std::string target_host,
                uint16_t target_port);
    void serve_loop();
    void handle_client(int client_fd);
    void handle_proxy_client(int client_fd);

    ServiceProfile profile_;
    ServiceHandler handler_;
    bool proxy_mode_ = false;
    std::string target_host_;
    uint16_t target_port_ = 0;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> requests_{0};
    std::atomic<uint64_t> sessions_{0};
    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::thread thread_;
};

// SCM-style supervisor for running a Windows vendor licence service
// binary under Wine (e.g., CodeMeter.exe / hasplms.exe) with clean
// start, stop, crash detection, and TCP port health check.
class WineServiceSupervisor {
public:
    WineServiceSupervisor(ServiceProfile profile,
                          std::vector<std::string> command);
    ~WineServiceSupervisor();
    WineServiceSupervisor(const WineServiceSupervisor&) = delete;
    WineServiceSupervisor& operator=(const WineServiceSupervisor&) = delete;

    std::string start();
    void stop();
    bool alive();
    int pid() const { return pid_; }
    uint32_t restarts() const { return restarts_; }
    // Poll child state; restart if it crashed and restarts < max_restarts.
    bool poll_and_supervise(uint32_t max_restarts = 3);
    const ServiceProfile& profile() const { return profile_; }

private:
    ServiceProfile profile_;
    std::vector<std::string> command_;
    int pid_ = -1;
    uint32_t restarts_ = 0;
};

}  // namespace longene
