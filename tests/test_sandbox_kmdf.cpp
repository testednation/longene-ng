#include "longene/kmdf.hpp"
#include "longene/sandbox.hpp"
#include <cassert>
#include <cstdlib>
#include <iostream>
using namespace longene;

void test_sandbox_kmdf() {
    // KMDF model: EvtDeviceAdd creates a default queue; IOCTLs dispatch.
    KmdfDriver driver;
    driver.name = "SynthKmdf";
    driver.on_device_add = [](KmdfDriver&, KmdfDevice& device) {
        auto* queue = device.create_queue(true, false);
        queue->on_ioctl = [](KmdfQueue&, KmdfRequest& request) {
            if (request.ioctl_code == 0x222000) {
                request.output = {0x4c, 0x4f, 0x4e, 0x47};  // "LONG"
                request.complete(NtStatus::Success, request.output.size());
            } else {
                request.complete(NtStatus::InvalidDeviceRequest);
            }
        };
        return NtStatus::Success;
    };
    assert(driver.add_device("SynthDongle") == NtStatus::Success);
    assert(driver.devices.size() == 1);
    auto* queue = driver.devices[0]->default_queue;
    assert(queue != nullptr);
    auto request = std::make_unique<KmdfRequest>();
    request->ioctl_code = 0x222000;
    assert(queue->deliver(std::move(request)) == NtStatus::Success);
    auto unknown = std::make_unique<KmdfRequest>();
    unknown->ioctl_code = 0x999999;
    assert(queue->deliver(std::move(unknown)) ==
           NtStatus::InvalidDeviceRequest);

    // Sandbox: synthetic .sys runs isolated; garbage fails cleanly.
    if (const char* fixture = std::getenv("LONGENE_TEST_SYS")) {
        auto result = run_driver_sandboxed(fixture);
        assert(result.started && result.driver_loaded && result.entry_called);
        assert(result.entry_status == 0);
        assert(!result.crashed && !result.timed_out);
    }
    auto bad = run_driver_sandboxed("/nonexistent/driver.sys");
    assert(bad.started && !bad.driver_loaded && !bad.message.empty());

    std::cout << "sandbox/kmdf: ok\n";
}
