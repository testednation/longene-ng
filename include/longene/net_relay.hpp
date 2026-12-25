#pragma once
// PlugWine LAN licence-server discovery, remote TCP dongle broker relay
// (`plugwine share` / `plugwine connect`), and Wine32 / VC++ runtime health helper.
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

namespace longene {

// ---- 1. LAN Licence Server Discovery ----
struct DiscoveredLicenceServer {
    std::string host;
    std::string service;
    std::string name;
    uint16_t port = 0;
    bool local = false;
};

// Probe localhost and optional extra target IPs/hostnames (fast non-blocking TCP)
// for known commercial licence servers (Sentinel 1947, CodeMeter 22350,
// Guardant 3189, WibuKey 22347, MARX CBIOS 8765).
std::vector<DiscoveredLicenceServer> discover_licence_servers(
    const std::vector<std::string>& extra_hosts = {},
    int timeout_ms = 80);

// ---- 2. Remote Dongle Broker Relay (`plugwine share` / `plugwine connect`) ----
class RemoteBrokerServer {
  public:
    RemoteBrokerServer() = default;
    ~RemoteBrokerServer();
    RemoteBrokerServer(const RemoteBrokerServer&) = delete;
    RemoteBrokerServer& operator=(const RemoteBrokerServer&) = delete;

    // Expose local Unix broker socket over TCP (optionally protected by a token).
    std::string start(const std::string& bind_ip, uint16_t port,
                      std::filesystem::path broker_unix_socket,
                      std::string auth_token = "");
    void stop();
    bool running() const { return running_.load(); }
    uint16_t port() const { return port_; }

  private:
    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::filesystem::path unix_sock_;
    std::string token_;
    std::atomic<bool> running_{false};
    std::thread thread_;
    void accept_loop();
};

class RemoteBrokerClient {
  public:
    RemoteBrokerClient() = default;
    ~RemoteBrokerClient();
    RemoteBrokerClient(const RemoteBrokerClient&) = delete;
    RemoteBrokerClient& operator=(const RemoteBrokerClient&) = delete;

    // Bind a local Unix socket that transparently relays IPC to a remote
    // RemoteBrokerServer (`remote_host:remote_port`).
    std::string start(const std::filesystem::path& local_unix_socket,
                      const std::string& remote_host, uint16_t remote_port,
                      std::string auth_token = "");
    void stop();
    bool running() const { return running_.load(); }

  private:
    int listen_fd_ = -1;
    std::filesystem::path unix_sock_;
    std::string host_;
    uint16_t port_ = 0;
    std::string token_;
    std::atomic<bool> running_{false};
    std::thread thread_;
    void accept_loop();
};

// ---- 3. Wine 32-bit (WoW64/wine32) & VC++ Runtime Health Helper ----
struct WineRuntimeHealth {
    bool wine_found = false;
    bool wine32_ready = false;
    bool winetricks_found = false;
    bool vcrun_present = false;
    std::string wine_path;
    std::string summary;
    std::string fix_hint;
};

WineRuntimeHealth inspect_wine_runtime_health(
    const std::filesystem::path& prefix_override = {});

}  // namespace longene
