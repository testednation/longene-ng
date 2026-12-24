#include "longene/software_dongle.hpp"
#include "../wine-client/device_client.h"
#include <cassert>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <thread>
using namespace longene;
namespace fs = std::filesystem;

// The full no-hardware path: C Wine client -> Unix socket ->
// software dongle -> IRP engine -> synthetic driver.
void test_software_dongle() {
    // Direct handle() behaviour first.
    SoftwareDongle dongle("SOFT-TEST");
    ipc::Message open;
    open.type = ipc::MessageType::OpenDevice;
    std::string name = R"(\\.\SyntheticDongle)";
    open.payload.assign(name.begin(), name.end());
    assert(dongle.handle(open).status == NtStatus::DeviceNotConnected);
    assert(dongle.plug_in() == NtStatus::Success);
    assert(dongle.handle(open).status == NtStatus::Success);

    ipc::Message serial;
    serial.type = ipc::MessageType::Ioctl;
    serial.ioctl_code = synthetic::kIoctlGetSerial;
    auto reply = dongle.handle(serial);
    assert(reply.status == NtStatus::Success);
    assert(std::string(reply.payload.begin(), reply.payload.end()) ==
           "SOFT-TEST");

    ipc::Message wrong_name = open;
    wrong_name.payload = {'N', 'o', 'p', 'e'};
    assert(dongle.handle(wrong_name).status ==
           NtStatus::ObjectNameNotFound);
    assert(dongle.unplug() == NtStatus::Success);
    assert(dongle.handle(serial).status == NtStatus::DeviceRemoved);

    // Then over a real socket, spoken by the Wine-side C client.
    auto dir = fs::temp_directory_path() / "longene-test-softdongle";
    fs::create_directories(dir);
    std::string path = (dir / "broker.sock").string();
    SoftwareDongle served("SOFT-SOCK");
    assert(served.plug_in() == NtStatus::Success);
    std::string serve_error;
    std::thread server([&] {
        serve_error = serve_software_dongle(path, served, 3);
    });
    // Wait for the socket to appear.
    for (int i = 0; i < 200 && !fs::exists(path); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    assert(fs::exists(path));
    assert(longene_client_connect(path.c_str()) == 0);
    int handle = longene_client_open_device(R"(\\.\SyntheticDongle)");
    assert(handle > 0);
    uint8_t out[64] = {};
    unsigned long returned = 0;
    int status = longene_client_ioctl(handle, synthetic::kIoctlGetSerial,
                                      nullptr, 0, out, sizeof(out),
                                      &returned);
    assert(status == 0);
    assert(std::string(reinterpret_cast<char*>(out), returned) == "SOFT-SOCK");
    const char check[] = "hello-dongle";
    status = longene_client_ioctl(handle, synthetic::kIoctlEcho, check,
                                  sizeof(check) - 1, out, sizeof(out),
                                  &returned);
    assert(status == 0 && returned == sizeof(check) - 1 &&
           std::memcmp(out, check, returned) == 0);
    server.join();
    assert(serve_error.empty());
    assert(served.ioctls_seen() == 2);

    // Synthetic WinUSB/HID Wine-shim endpoints on SoftwareDongle.
    {
        SoftwareDongle hd("HID-0001");
        assert(hd.plug_in() == NtStatus::Success);
        ipc::Message o{ipc::MessageType::OpenDevice, 1, 0, {}};
        std::string dev = R"(\\.\SyntheticDongle)";
        o.payload.assign(dev.begin(), dev.end());
        assert(hd.handle(o).status == NtStatus::Success);

        auto attr = hd.handle({ipc::MessageType::Ioctl, 2, 0x0022B000u, {}});
        assert(attr.status == NtStatus::Success && attr.payload.size() == 6);
        assert(attr.payload[0] == 0x09 && attr.payload[1] == 0x12);

        auto mfg = hd.handle({ipc::MessageType::Ioctl, 3, 0x0022B014u, {1}});
        assert(mfg.status == NtStatus::Success &&
               std::string(mfg.payload.begin(), mfg.payload.end()) == "Longene-ng");

        assert(hd.handle({ipc::MessageType::Ioctl, 4, 0x0022B008u, {0x07, 'H', 'I', 'D'}}).status ==
               NtStatus::Success);
        auto feat = hd.handle({ipc::MessageType::Ioctl, 5, 0x0022B004u, {0x07}});
        assert(feat.status == NtStatus::Success && feat.payload.size() == 4 &&
               feat.payload[1] == 'H');

        assert(hd.handle({ipc::MessageType::Ioctl, 6, 0x0022A008u, {0x01, 'P', 'I', 'P', 'E'}}).status ==
               NtStatus::Success);
        auto pr = hd.handle({ipc::MessageType::Ioctl, 7, 0x0022A004u, {0x81, 16, 0, 0, 0}});
        assert(pr.status == NtStatus::Success &&
               std::string(pr.payload.begin(), pr.payload.end()) == "PIPE");

        assert(hd.handle({ipc::MessageType::Ioctl, 8, 0x0022A00Cu, {0x81}}).status ==
               NtStatus::Success);
    }

    fs::remove_all(dir);
    std::cout << "software-dongle: ok\n";
}
