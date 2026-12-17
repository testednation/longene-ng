#include "longene/serial.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <linux/serial.h>
using namespace longene;
namespace fs = std::filesystem;

void test_serial() {
    fs::path root = fs::temp_directory_path() / "longene-serial-test";
    fs::remove_all(root);
    // Fake sysfs: ttyUSB0 -> device (interface) -> USB device dir.
    fs::path usb = root / "usb1";
    fs::create_directories(usb / "interface" / "ttyUSB0");
    fs::create_directories(root / "class" / "ttyUSB0");
    fs::create_directories(root / "class" / "ttyACM0");
    fs::create_directories(root / "class" / "ttyS0");  // ignored
    auto write = [](const fs::path& p, const std::string& v) {
        std::ofstream(p) << v << "\n";
    };
    write(usb / "idVendor", "0403");
    write(usb / "idProduct", "6001");
    write(usb / "serial", "FT12345");
    fs::create_directory_symlink(usb / "interface",
                                 root / "class" / "ttyUSB0" / "device");

    auto devices = enumerate_serial((root / "class").string());
    assert(devices.size() == 2);
    assert(devices[0].tty == "ttyACM0" || devices[1].tty == "ttyUSB0");
    const SerialDevice* ftdi = nullptr;
    for (const auto& d : devices)
        if (d.tty == "ttyUSB0") ftdi = &d;
    assert(ftdi && ftdi->vendor_id == 0x0403);
    assert(ftdi->identity == "0403:6001:FT12345");

    // Stable naming: same identity, same COM, across map reloads;
    // a second adapter gets the next number, never a renumber.
    fs::path map_file = root / "com-ports.txt";
    {
        ComPortMap map(map_file);
        assert(map.com_name(*ftdi) == "COM3");
        SerialDevice other{"ttyUSB1", "0403:6001:FT99999", 0x0403, 0x6001};
        assert(map.com_name(other) == "COM4");
        assert(map.com_name(*ftdi) == "COM3");
    }
    {
        ComPortMap map(map_file);
        assert(map.com_name(*ftdi) == "COM3");
        assert(map.assignments().size() == 2);
    }

    Rs485Config config;
    config.delay_rts_before_send_ms = 2;
    auto flags = rs485_flags(config);
    assert(flags.flags & SER_RS485_ENABLED);
    assert(flags.flags & SER_RS485_RTS_ON_SEND);
    assert(!(flags.flags & SER_RS485_RX_DURING_TX));
    assert(flags.delay_rts_before_send == 2);
    // Applying to a non-tty fd fails plainly, never crashes.
    assert(!apply_rs485(-1, config).empty());

    fs::remove_all(root);
    std::cout << "serial: ok\n";
}
