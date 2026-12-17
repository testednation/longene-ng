#include "longene/ipc.hpp"
#include <cassert>
#include <iostream>
using namespace longene;

void test_ipc() {
    ipc::Message message;
    message.type = ipc::MessageType::Ioctl;
    message.request_id = 42;
    message.ioctl_code = 0x222000;
    message.payload = {1, 2, 3, 4};
    auto wire = ipc::encode(message);
    ipc::Message decoded;
    size_t consumed = 0;
    assert(ipc::decode_message(wire, decoded, consumed));
    assert(consumed == wire.size());
    assert(decoded.request_id == 42 && decoded.ioctl_code == 0x222000);
    assert(decoded.payload == message.payload);

    // Garbage and truncation are rejected, never crash.
    assert(!ipc::decode_message({0x00, 0x01}, decoded, consumed));
    auto truncated = wire;
    truncated.resize(wire.size() - 2);
    assert(!ipc::decode_message(truncated, decoded, consumed));

    // Response round-trip with plain-language message.
    ipc::Response response;
    response.request_id = 42;
    response.status = NtStatus::DeviceNotConnected;
    response.message = "plug it in";
    wire = ipc::encode(response);
    ipc::Response decoded_response;
    assert(ipc::decode_response(wire, decoded_response, consumed));
    assert(decoded_response.status == NtStatus::DeviceNotConnected);
    assert(decoded_response.message == "plug it in");

    // Dispatch: ping works without a device; IOCTL needs a handler.
    ipc::Message ping;
    ping.type = ipc::MessageType::Ping;
    assert(ipc::dispatch(ping, nullptr).status == NtStatus::Success);
    auto no_device = ipc::dispatch(message, nullptr);
    assert(no_device.status == NtStatus::DeviceNotConnected);
    assert(!no_device.message.empty());
    auto handled = ipc::dispatch(message, [](const ipc::Message& m) {
        ipc::Response r;
        r.status = NtStatus::Success;
        r.payload = {0x4c, 0x4f, 0x4e, 0x47};
        (void)m;
        return r;
    });
    assert(handled.status == NtStatus::Success && handled.payload.size() == 4);
    assert(handled.request_id == 42);

    std::cout << "ipc: ok\n";
}
