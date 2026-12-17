#include "longene/host_ipc.hpp"
#include "longene/software_dongle.hpp"
#include <cassert>
#include <filesystem>
#include <iostream>
#include <thread>
using namespace longene;

void test_host_ipc() {
    auto path = host_socket_path("usb:0529:0001:test");
    assert(path == host_socket_path("usb:0529:0001:test"));
    assert(path != host_socket_path("usb:0529:0002:test"));

    SoftwareDongle dongle("SOFT-HOST");
    dongle.plug_in();
    std::string error;
    std::thread server([&] {
        error = serve_ipc_socket(
            path, [&](const ipc::Message& m) { return dongle.handle(m); }, 2);
    });
    // Wait for the socket to appear, then forward open + serial.
    std::optional<ipc::Response> open;
    for (int i = 0; i < 100 && !open; ++i) {
        ipc::Message message{ipc::MessageType::OpenDevice, 1, 0, {}};
        std::string name = R"(\\.\SyntheticDongle)";
        message.payload.assign(name.begin(), name.end());
        open = forward_ipc(path, message);
        if (!open)
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    assert(open && open->status == NtStatus::Success);
    ipc::Message ioctl{ipc::MessageType::Ioctl, 2,
                       synthetic::kIoctlGetSerial, {}};
    auto serial = forward_ipc(path, ioctl);
    assert(serial && serial->status == NtStatus::Success);
    assert(std::string(serial->payload.begin(), serial->payload.end()) ==
           "SOFT-HOST");
    server.join();
    assert(error.empty());
    // Gone after serving: forwarding fails cleanly, no hang/crash.
    assert(!forward_ipc(path, ioctl).has_value());
    std::cout << "host-ipc: ok\n";
}
