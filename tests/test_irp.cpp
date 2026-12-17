#include "longene/irp.hpp"
#include "longene/synthetic.hpp"
#include <cassert>
#include <iostream>
#include <thread>
using namespace longene;

namespace {
class SlowDriver final : public Driver {
  public:
    std::string name() const override { return "slow"; }
    NtStatus dispatch(Irp& irp) override {
        if (irp.major == IrpMajor::Pnp) return NtStatus::Success;
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        return NtStatus::Success;
    }
};
}  // namespace

void test_irp() {
    IrpEngine engine;
    auto driver = std::make_shared<synthetic::DongleDriver>("TEST-1234");
    engine.attach(synthetic::kDevicePath, driver);

    // Before PnP start, requests fail cleanly -- no crash.
    std::vector<uint8_t> out;
    assert(engine.device_io_control(synthetic::kDevicePath,
                                    synthetic::kIoctlGetSerial, {}, out, 64) ==
           NtStatus::DeviceRemoved);

    // Plug in -> start -> serial + echo round-trip.
    assert(engine.pnp(synthetic::kDevicePath, PnpMinor::StartDevice) ==
           NtStatus::Success);
    assert(engine.state(synthetic::kDevicePath) == DeviceState::Started);
    assert(engine.device_io_control(synthetic::kDevicePath,
                                    synthetic::kIoctlGetSerial, {}, out, 64) ==
           NtStatus::Success);
    assert(std::string(out.begin(), out.end()) == "TEST-1234");

    std::vector<uint8_t> payload = {1, 2, 3, 4};
    assert(engine.device_io_control(synthetic::kDevicePath,
                                    synthetic::kIoctlEcho, payload, out, 64) ==
           NtStatus::Success);
    assert(out == payload);

    // Direct-method IOCTL: input travels as an MDL over a copy.
    assert(engine.device_io_control_direct(synthetic::kDevicePath,
                                           synthetic::kIoctlEchoDirect,
                                           payload, out, 64) ==
           NtStatus::Success);
    assert(out == payload);

    // Unknown IOCTL and too-small buffer get precise statuses.
    assert(engine.device_io_control(synthetic::kDevicePath, 0xdeadbeef, {},
                                    out, 64) ==
           NtStatus::InvalidDeviceRequest);
    assert(engine.device_io_control(synthetic::kDevicePath,
                                    synthetic::kIoctlGetSerial, {}, out, 4) ==
           NtStatus::BufferTooSmall);

    // Surprise removal (yanked cable): later requests fail cleanly.
    assert(engine.pnp(synthetic::kDevicePath, PnpMinor::SurpriseRemoval) ==
           NtStatus::Success);
    assert(engine.device_io_control(synthetic::kDevicePath,
                                    synthetic::kIoctlGetSerial, {}, out, 64) ==
           NtStatus::DeviceRemoved);

    // A hung driver yields Timeout, not a hung application.
    IrpEngine slow_engine;
    slow_engine.attach(R"(\Device\Slow0)", std::make_shared<SlowDriver>());
    slow_engine.pnp(R"(\Device\Slow0)", PnpMinor::StartDevice);
    assert(slow_engine.device_io_control(R"(\Device\Slow0)", 0x80002004, {},
                                         out, 64,
                                         std::chrono::milliseconds(50)) ==
           NtStatus::Timeout);

    std::cout << "irp: ok\n";
}
