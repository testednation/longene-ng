#include "longene/dispatch.hpp"
#include "longene/synthetic.hpp"
#include <cassert>
#include <cstdlib>
#include <fstream>
#include <iostream>
using namespace longene;

void test_dispatch() {
    const char* path = std::getenv("LONGENE_TEST_SYS");
    if (!path) {
        std::cout << "dispatch: skipped (no LONGENE_TEST_SYS)\n";
        return;
    }
    std::ifstream in(path, std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                               std::istreambuf_iterator<char>());
    assert(!bytes.empty());
    std::string error;
    auto session = DriverSession::start(bytes, error);
    assert(session && session->has_dispatch());
    assert(session->genuine_layout());  // genuine NT IRP path

    assert(session->device_object() != nullptr);
    assert(session->create().status == NtStatus::Success);

    auto serial = session->ioctl(synthetic::kIoctlGetSerial, {});
    assert(serial.status == NtStatus::Success);
    assert(std::string(serial.output.begin(), serial.output.end()) ==
           "SYNTH-0001");

    std::vector<uint8_t> payload = {'h', 0x00, 'l', 'l', 'o'};
    auto echo = session->ioctl(synthetic::kIoctlEcho, payload);
    assert(echo.status == NtStatus::Success && echo.output == payload);

    auto unknown = session->ioctl(0xdeadbeef, {});
    assert(unknown.status != NtStatus::Success);
    assert(session->close().status == NtStatus::Success);
    std::cout << "dispatch: ok\n";
}
