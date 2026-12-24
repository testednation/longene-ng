// longene-host -- driver host. inspect: PE report. load: map a real
// .sys, resolve its imports against shims, optionally call DriverEntry.
#include "longene/loader.hpp"
#include "longene/pe.hpp"
#include "longene/dispatch.hpp"
#include "longene/host_ipc.hpp"
#include "longene/sandbox.hpp"
#include "longene/usbfs.hpp"
#include "longene/wine_gaps.hpp"
#include "longene/version.hpp"
#include "../headers/longene/driver_abi.h"
#include <fstream>
#include <iostream>
#include <string>
#include <csignal>
#include <unistd.h>

static std::vector<uint8_t> read_file(const char* path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

static int cmd_inspect(const char* path) {
    auto bytes = read_file(path);
    if (bytes.empty()) { std::cerr << "cannot open " << path << "\n"; return 2; }
    auto r = longene::parse_pe(bytes);
    if (!r.ok) { std::cerr << "PE parse failed: " << r.error << "\n"; return 1; }
    const auto& i = r.info;
    std::cout << path << "\n"
              << "  machine:    " << longene::machine_name(i.machine)
              << (i.is_pe32_plus ? " (PE32+)" : " (PE32)") << "\n"
              << "  subsystem:  " << i.subsystem
              << (i.subsystem == 1 ? " (native/kernel)" : " (not native -- user-mode image?)")
              << "\n"
              << "  dll:        " << (i.is_dll ? "yes" : "no") << "\n"
              << "  entry RVA:  0x" << std::hex << i.entry_point_rva << std::dec << "\n"
              << "  sections:   ";
    for (const auto& s : i.section_names) std::cout << s << " ";
    std::cout << "\n";
    if (i.machine == 0x014c)
        std::cout << "  note: 32-bit driver -- needs the 32-bit host process.\n";
    return 0;
}

static int cmd_load(const char* path, bool call_entry) {
    auto bytes = read_file(path);
    if (bytes.empty()) { std::cerr << "cannot open " << path << "\n"; return 2; }
    auto shims = longene::ShimRegistry::with_builtins();
    std::string error;
    auto driver = longene::LoadedDriver::load(bytes, shims, error);
    if (!driver) {
        std::cout << "Could not load that driver: " << error << "\n";
        return 1;
    }
    std::cout << "Loaded " << path << " into memory (no driver code has run yet).\n"
              << "It asks for " << driver->imports().size()
              << " Windows kernel functions:\n";
    for (const auto& import : driver->imports())
        std::cout << "  " << (import.resolved ? "[ok]      " : "[missing] ")
                  << import.dll << "!" << import.name << "\n";
    auto missing = driver->unresolved();
    if (!missing.empty())
        std::cout << missing.size()
                  << " function(s) do not have a Linux equivalent yet; calls to\n"
                  << "them safely return 'not supported' instead of crashing.\n";
    if (!call_entry) {
        std::cout << "Add --call-entry to actually start the driver (DriverEntry).\n";
        return 0;
    }
    std::cout << "Starting the driver inside its sandbox (separate process,\n"
              << "restricted permissions, time limit)...\n";
    auto sandboxed = longene::run_driver_sandboxed(path);
    std::cout << "Sandbox result: " << sandboxed.message << "\n";
    if (sandboxed.entry_called)
        std::cout << "DriverEntry returned status 0x" << std::hex
                  << static_cast<uint32_t>(sandboxed.entry_status) << std::dec
                  << (sandboxed.entry_status == 0 ? " (success)" : "") << "\n";
    return sandboxed.entry_called && sandboxed.entry_status == 0 ? 0 : 1;
}

static int cmd_serve(const char* path, const char* socket_path,
                     const char* usb_node) {
    // Supervised mode: read .sys bytes, open IPC listener and optional
    // usbfs fd, THEN drop into the seccomp/rlimit sandbox before mapping
    // or executing any vendor driver code.
    auto bytes = read_file(path);
    if (bytes.empty()) {
        std::cerr << "cannot open " << path << "\n";
        return 2;
    }
    int listener_fd = -1;
    if (socket_path) {
        std::string bind_err;
        listener_fd = longene::open_ipc_listener(socket_path, bind_err);
        if (listener_fd < 0) {
            std::cerr << bind_err << "\n";
            return 1;
        }
    }
    std::string usb_err;
    std::optional<longene::UsbfsBackend> usb_backend =
        (usb_node && *usb_node)
            ? longene::UsbfsBackend::open_node(usb_node, usb_err)
            : std::nullopt;
    if (usb_node && *usb_node && !usb_backend)
        std::cerr << "warning: could not open USB node " << usb_node
                  << ": " << usb_err << "\n";
    // Enter sandbox permanently for this host process before running driver code.
    if (!longene::enter_host_sandbox(0)) {
        std::cerr << "warning: could not install seccomp filter\n";
    }
    std::string session_error;
    auto session = longene::DriverSession::start(
        bytes, session_error, usb_backend ? &*usb_backend : nullptr);
    if (!session) {
        std::cerr << "Could not start the driver session: "
                  << session_error << "\n";
        if (listener_fd >= 0) ::close(listener_fd);
        return 1;
    }
    if (!socket_path) {
        std::cout << "Driver host ready (sandboxed); waiting "
                     "(Ctrl-C / SIGTERM to stop).\n" << std::flush;
        for (;;) ::pause();
    }
    std::cout << "Driver host ready (sandboxed); answering IPC on "
              << socket_path
              << (session->has_dispatch()
                      ? " (dispatch routine registered)"
                      : " (no dispatch routine)")
              << "\n" << std::flush;
    std::string error = longene::serve_ipc_listener(
        listener_fd, socket_path, [&](const longene::ipc::Message& message) {
            longene::ipc::Response response;
            response.request_id = message.request_id;
            if (message.type == longene::ipc::MessageType::OpenDevice) {
                auto r = session->create();
                response.status = r.status;
                response.message = r.message;
            } else if (message.type == longene::ipc::MessageType::CloseDevice) {
                auto r = session->close();
                response.status = r.status;
                response.message = r.message;
            } else if (message.type == longene::ipc::MessageType::Ioctl) {
                if (usb_backend &&
                    longene::wine::dispatch_winusb_hid_ioctl(
                        *usb_backend, message.ioctl_code, message.payload,
                        response.payload, response.status)) {
                    if (response.status != longene::NtStatus::Success)
                        response.message = longene::status_explain(response.status);
                } else {
                    auto result = session->ioctl(message.ioctl_code,
                                                 message.payload);
                    response.status = result.status;
                    response.payload = result.output;
                    response.message = result.message;
                }
            } else {
                response.status = longene::NtStatus::Success;
            }
            return response;
        });
    if (!error.empty()) std::cerr << error << "\n";
    return error.empty() ? 0 : 1;
}

int main(int argc, char** argv) {
    if (argc >= 2 && std::string(argv[1]) == "--version") {
        std::cout << "longene-host " << longene::kVersion << "\n";
        return 0;
    }
    if (argc >= 3 && std::string(argv[1]) == "inspect") return cmd_inspect(argv[2]);
    if (argc >= 3 && std::string(argv[1]) == "serve") {
        const char* sock = nullptr;
        const char* usb_node = nullptr;
        for (int i = 3; i + 1 < argc; i += 2) {
            std::string opt = argv[i];
            if (opt == "--socket") sock = argv[i + 1];
            else if (opt == "--usb-node") usb_node = argv[i + 1];
        }
        return cmd_serve(argv[2], sock, usb_node);
    }
    if (argc >= 3 && std::string(argv[1]) == "load") {
        bool call_entry = argc >= 4 && std::string(argv[3]) == "--call-entry";
        return cmd_load(argv[2], call_entry);
    }
    std::cout << "Usage: longene-host inspect <driver.sys>\n"
              << "       longene-host load <driver.sys> [--call-entry]\n"
              << "       longene-host serve <driver.sys> [--socket <path>] [--usb-node <dev>]\n"
              << "       longene-host --version\n";
    return 2;
}
