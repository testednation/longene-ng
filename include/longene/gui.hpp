#pragma once
// Built-in 1-click beginner GUI server for Longene-ng.
// Serves a zero-dependency local web UI strictly on 127.0.0.1 so non-technical
// users can check readiness, toggle the practice software dongle, safely unpack
// & install vendor drivers, bridge licence services, and launch Windows apps
// with single clicks -- no terminal required.
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>

namespace longene {

struct GuiOptions {
    uint16_t port = 8787;   // 0 = ephemeral port (for tests)
    bool open_browser = true;
};

// Lightweight localhost-only HTTP server backing `longenectl gui`.
class GuiServer {
  public:
    GuiServer();
    ~GuiServer();
    GuiServer(const GuiServer&) = delete;
    GuiServer& operator=(const GuiServer&) = delete;

    // Bind 127.0.0.1:port and start serving requests in a background thread.
    // Returns "" on success or a plain-language error string.
    std::string start(uint16_t port = 8787);
    void stop();
    bool running() const { return running_.load(); }
    uint16_t port() const { return port_; }
    std::string url() const {
        return "http://127.0.0.1:" + std::to_string(port_);
    }

  private:
    struct State;
    void serve_loop();
    void handle_client(int fd);

    std::unique_ptr<State> state_;
    std::atomic<bool> running_{false};
    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::thread thread_;
};

// Blocking entry point used by `longenectl gui`.
int run_gui_server(const GuiOptions& opts);

}  // namespace longene
