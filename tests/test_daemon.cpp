#include "longene/daemon.hpp"
#include "longene/synthetic.hpp"
#include "longene/usb.hpp"
#include "../wine-client/device_client.h"
#include <cassert>
#include <filesystem>
#include <cstring>
#include <fstream>
#include <iostream>
#include <thread>
using namespace longene;
namespace fs = std::filesystem;

static DeviceInfo dongle(const std::string& path) {
    DeviceInfo d;
    d.vendor_id = 0x0529;
    d.product_id = 0x0001;
    d.product = "Test Dongle";
    d.serial = "ABC123";
    d.sysfs_path = path;
    return d;
}

static StoredDriver installed_driver() {
    StoredDriver driver;
    driver.id = "test-dongle";
    driver.info.provider = "TestCo";
    driver.info.driver_version = "1.0";
    InfModel model;
    model.hardware_ids = {R"(USB\VID_0529&PID_0001)"};
    driver.info.models = {model};
    return driver;
}

void test_daemon() {
    // Watcher: plug, no-change, unplug -- with claim lifecycle.
    std::vector<std::string> lines;
    DeviceWatcher watcher({installed_driver()}, Policy{}, nullptr,
                          [&](const std::string& line) {
                              lines.push_back(line);
                          });
    auto events = watcher.poll({dongle("/sys/bus/usb/devices/1-2")});
    assert(events.size() == 1 && events[0].added);
    assert(events[0].plan.action == PlanAction::UseInstalledDriver);
    assert(events[0].claimed);
    assert(watcher.present() == 1 && watcher.claimed() == 1);
    assert(watcher.poll({dongle("/sys/bus/usb/devices/1-2")}).empty());
    // A second identical dongle on another port is a distinct device.
    events = watcher.poll({dongle("/sys/bus/usb/devices/1-2"),
                           dongle("/sys/bus/usb/devices/1-3")});
    assert(events.size() == 1 && events[0].added && watcher.present() == 2);
    events = watcher.poll({});
    assert(events.size() == 2 && !events[0].added && !events[1].added);
    assert(watcher.present() == 0 && watcher.claimed() == 0);
    assert(lines.size() == 4);  // 2 plugged in + 2 unplugged, out loud

    // No driver installed: plan says install first, nothing claimed.
    DeviceWatcher bare({}, Policy{});
    DeviceInfo vendor_class = dongle("/sys/bus/usb/devices/1-2");
    vendor_class.usb_class = 0xff;  // vendor-specific: needs its driver
    events = bare.poll({vendor_class});
    assert(events.size() == 1 && !events[0].claimed);
    assert(events[0].plan.action == PlanAction::InstallDriverFirst);

    // IPC routing without a dongle: Ping ok, open gets plain guidance
    // naming what the daemon sees.
    ipc::Message ping{ipc::MessageType::Ping, 1, 0, {}};
    assert(daemon_handle(ping, bare, nullptr).status == NtStatus::Success);
    ipc::Message open{ipc::MessageType::OpenDevice, 2, 0, {}};
    auto refused = daemon_handle(open, bare, nullptr);
    assert(refused.status == NtStatus::DeviceNotConnected);
    assert(refused.message.find("0529:0001") != std::string::npos);

    // Full daemon over a real socket + fake sysfs, software dongle
    // answering: the beginner path end to end, no hardware.
    fs::path root = fs::temp_directory_path() / "longene-daemon-test";
    fs::remove_all(root);
    fs::create_directories(root / "usb" / "1-2");
    auto write = [&](const fs::path& p, const std::string& text) {
        std::ofstream(p) << text << "\n";
    };
    write(root / "usb" / "1-2" / "idVendor", "0529");
    write(root / "usb" / "1-2" / "idProduct", "0001");
    write(root / "usb" / "1-2" / "product", "Test Dongle");
    write(root / "usb" / "1-2" / "serial", "ABC123");
    auto seen = enumerate_usb_sysfs((root / "usb").string());
    assert(seen.size() == 1 && seen[0].serial == "ABC123");
    assert(seen[0].sysfs_path.find("1-2") != std::string::npos);

    DaemonOptions options;
    options.socket_path = root / "broker.sock";
    options.usb_root = (root / "usb").string();
    options.poll_ms = 50;
    options.max_messages = 3;  // open + serial + echo, then stop
    options.software_dongle = true;
    std::vector<std::string> daemon_lines;
    std::string error;
    std::thread daemon([&] {
        error = run_daemon(options, {installed_driver()}, Policy{}, nullptr,
                           [&](const std::string& line) {
                               daemon_lines.push_back(line);
                           });
    });
    // Talk to it through the exact Wine C client.
    for (int i = 0; i < 200 && !fs::exists(options.socket_path); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    assert(fs::exists(options.socket_path));
    assert(longene_client_connect(options.socket_path.c_str()) == 0);
    int handle = longene_client_open_device(R"(\\.\SyntheticDongle)");
    assert(handle > 0);
    uint8_t out[64] = {};
    unsigned long returned = 0;
    assert(longene_client_ioctl(handle, synthetic::kIoctlGetSerial, nullptr,
                                0, out, sizeof(out), &returned) == 0);
    assert(std::string(reinterpret_cast<char*>(out), returned) ==
           "SOFT-0001");
    const char check[] = "hello-daemon";
    assert(longene_client_ioctl(handle, synthetic::kIoctlEcho, check,
                                sizeof(check) - 1, out, sizeof(out),
                                &returned) == 0);
    assert(returned == sizeof(check) - 1 &&
           std::memcmp(out, check, returned) == 0);
    daemon.join();  // stops itself after max_messages
    assert(error.empty());
    bool saw_plug = false;
    for (const auto& line : daemon_lines)
        if (line.find("plugged in: 0529:0001") != std::string::npos)
            saw_plug = true;
    assert(saw_plug);
    fs::remove_all(root);
    std::cout << "daemon: ok\n";
}
