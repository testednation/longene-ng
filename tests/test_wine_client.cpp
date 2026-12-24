#include "longene/ipc.hpp"
#include "../wine-client/device_client.h"
#include <cassert>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
using namespace longene;

// End-to-end: C Wine client -> Unix socket -> IPC dispatch -> reply.
void test_wine_client() {
    auto dir = std::filesystem::temp_directory_path() / "longene-test-ipc";
    std::filesystem::create_directories(dir);
    std::string path = (dir / "broker.sock").string();
    std::filesystem::remove(path);

    int listener = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(listener >= 0);
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, path.c_str(), sizeof(addr.sun_path) - 1);
    assert(bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(listen(listener, 1) == 0);

    std::thread server([&] {
        int conn = accept(listener, nullptr, nullptr);
        assert(conn >= 0);
        for (int i = 0; i < 4; ++i) {  // open + ioctl + binary ioctl + close
            uint8_t header[20];
            size_t got = 0;
            while (got < sizeof(header)) {
                ssize_t n = read(conn, header + got, sizeof(header) - got);
                assert(n > 0);
                got += static_cast<size_t>(n);
            }
            uint32_t payload_len = 0;
            std::memcpy(&payload_len, header + 16, 4);
            std::vector<uint8_t> frame(header, header + 20);
            frame.resize(20 + payload_len);
            got = 0;
            while (got < payload_len) {
                ssize_t n = read(conn, frame.data() + 20 + got, payload_len - got);
                assert(n > 0);
                got += static_cast<size_t>(n);
            }
            ipc::Message message;
            size_t consumed = 0;
            assert(ipc::decode_message(frame, message, consumed));
            ipc::Response response = ipc::dispatch(
                message, [](const ipc::Message& m) {
                    ipc::Response r;
                    r.status = NtStatus::Success;
                    if (m.type == ipc::MessageType::Ioctl) {
                        if (m.ioctl_code == 0x222000)
                            r.payload = {0x4c, 0x4f, 0x4e, 0x47};  // "LONG"
                        else
                            r.payload = {0x00, 0xde, 0xad, 0x00, 0xbe, 0xef};
                    }
                    return r;
                });
            auto wire = ipc::encode(response);
            ssize_t written = write(conn, wire.data(), wire.size());
            assert(written == static_cast<ssize_t>(wire.size()));
        }
        close(conn);
    });

    assert(longene_client_connect(path.c_str()) == 0);
    int handle = longene_client_open_device("\\\\.\\SynthDongle");
    assert(handle > 0);
    uint8_t out[16] = {};
    unsigned long returned = 0;
    int status = longene_client_ioctl(handle, 0x222000, nullptr, 0,
                                      out, sizeof(out), &returned);
    assert(status == 0);
    assert(returned == 4 && std::memcmp(out, "LONG", 4) == 0);

    // Binary response with leading/embedded NUL bytes must not be truncated.
    uint8_t bin_out[16] = {};
    returned = 0;
    status = longene_client_ioctl(handle, 0x222004, nullptr, 0,
                                  bin_out, sizeof(bin_out), &returned);
    const uint8_t expected[6] = {0x00, 0xde, 0xad, 0x00, 0xbe, 0xef};
    assert(status == 0 && returned == 6 &&
           std::memcmp(bin_out, expected, 6) == 0);
    assert(longene_client_close_device(handle) == 0);
    longene_client_disconnect();

    server.join();
    close(listener);
    std::filesystem::remove_all(dir);
    std::cout << "wine-client: ok\n";
}
