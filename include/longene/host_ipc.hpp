#pragma once
// IPC between longened and a supervised driver host. The daemon
// forwards Wine-client Open/Ioctl requests to the host process
// that owns the claimed device; the host answers. Same framed
// protocol as the Wine client (ipc.hpp), one request per frame.
#include "longene/ipc.hpp"
#include <filesystem>
#include <functional>
#include <optional>
#include <string>

namespace longene {

// Bind and listen on a Unix socket (0600) before entering a sandbox.
// Returns fd >= 0 on success, or -1 and sets error.
int open_ipc_listener(const std::filesystem::path& socket_path,
                      std::string& error);

// Serve IPC requests on an already-bound listener fd (closed on return).
std::string serve_ipc_listener(
    int listener_fd, const std::filesystem::path& socket_path,
    const std::function<ipc::Response(const ipc::Message&)>& handler,
    int max_messages = 0);

// Serve IPC requests on a Unix socket (0600) until max_messages
// (0 = forever; tests set a bound). Returns "" or plain error.
std::string serve_ipc_socket(
    const std::filesystem::path& socket_path,
    const std::function<ipc::Response(const ipc::Message&)>& handler,
    int max_messages = 0);

// Forward one request to a host socket; nullopt if unreachable.
std::optional<ipc::Response> forward_ipc(
    const std::filesystem::path& socket_path, const ipc::Message& message);

// Stable per-device host socket path under the temp directory.
std::filesystem::path host_socket_path(const std::string& device_key);

}  // namespace longene
