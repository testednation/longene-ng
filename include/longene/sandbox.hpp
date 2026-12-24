#pragma once
// M2 hardening: run vendor driver code in a sandboxed child process,
// never in the broker/CLI process. The child gets resource limits,
// no_new_privs, and a seccomp filter (no exec, no sockets, no ptrace,
// no mount, no module loading). The parent enforces a timeout and
// reports the result in plain language -- a crashing or hanging
// driver takes down only its sandbox, never your session.
#include <cstdint>
#include <filesystem>
#include <string>

namespace longene {

struct SandboxResult {
    bool started = false;       // child process launched
    bool driver_loaded = false; // PE mapped + imports resolved
    bool entry_called = false;  // DriverEntry ran
    int32_t entry_status = 0;   // NTSTATUS from DriverEntry
    bool timed_out = false;
    bool crashed = false;       // signalled (segfault etc.)
    int exit_code = -1;
    std::string message;        // plain language
};

// Load a .sys and call DriverEntry inside the sandbox.
SandboxResult run_driver_sandboxed(const std::filesystem::path& sys_path,
                                   uint32_t timeout_ms = 10000);

// Apply resource limits + seccomp filter to the current process.
// Call after opening already-needed sockets/device fds and before
// mapping or executing any vendor driver code (used by longene-host serve).
bool enter_host_sandbox(uint32_t cpu_seconds = 0);

}  // namespace longene
