#include "longene/service_shim.hpp"
#include "longene/software_dongle.hpp"
#include "longene/synthetic.hpp"
#include <arpa/inet.h>
#include <cassert>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
using namespace longene;

static std::string tcp_roundtrip(uint16_t port, const std::string& request) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(::send(fd, request.data(), request.size(), 0) ==
           static_cast<ssize_t>(request.size()));
    ::shutdown(fd, SHUT_WR);
    std::string reply;
    char buffer[4096];
    ssize_t n;
    while ((n = ::recv(fd, buffer, sizeof(buffer), 0)) > 0)
        reply.append(buffer, static_cast<size_t>(n));
    ::close(fd);
    return reply;
}

void test_service_shim() {
    auto profiles = known_service_profiles();
    assert(profiles.size() == 4);
    assert(profiles[0].service == "hasplms" && profiles[0].tcp_port == 1947);
    assert(profiles[1].tcp_port == 22350);

    // Synthetic licence service backed by the software dongle:
    // "SERIAL" -> dongle serial, anything else -> plain error.
    SoftwareDongle dongle("SOFT-SVC");
    dongle.plug_in();
    ServiceShim shim(
        {"Synthetic License Service", "synthsvc", 0, "test profile"},
        [&](const std::vector<uint8_t>& request) {
            std::string text(request.begin(), request.end());
            if (text != "SERIAL")
                return std::vector<uint8_t>{'E', 'R', 'R'};
            ipc::Message open{ipc::MessageType::OpenDevice, 1, 0, {}};
            std::string name = R"(\\.\SyntheticDongle)";
            open.payload.assign(name.begin(), name.end());
            dongle.handle(open);
            ipc::Message ioctl{ipc::MessageType::Ioctl, 2,
                               synthetic::kIoctlGetSerial, {}};
            auto response = dongle.handle(ioctl);
            return response.payload;
        });
    std::string error = shim.start(0);
    assert(error.empty());
    assert(shim.running() && shim.port() != 0);
    assert(tcp_roundtrip(shim.port(), "SERIAL") == "SOFT-SVC");
    assert(tcp_roundtrip(shim.port(), "bogus") == "ERR");
    assert(shim.requests_seen() == 2);
    shim.stop();
    assert(!shim.running());
    std::cout << "service-shim: ok\n";
}
