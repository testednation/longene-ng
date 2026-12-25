#include "longene/compat.hpp"
#include "longene/hw_backends.hpp"
#include "longene/ipc.hpp"
#include "longene/net_relay.hpp"
#include "longene/registry.hpp"
#include "longene/software_dongle.hpp"
#include "longene/synthetic.hpp"

#include <atomic>
#include <cassert>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace fs = std::filesystem;
using namespace longene;

static bool unix_ipc_call(const fs::path& sock, const ipc::Message& msg,
                          ipc::Response& out) {
    int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return false;
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, sock.c_str(), sizeof(addr.sun_path) - 1);
    if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return false;
    }
    auto enc = ipc::encode(msg);
    size_t sent = 0;
    while (sent < enc.size()) {
        ssize_t n = ::write(fd, enc.data() + sent, enc.size() - sent);
        if (n <= 0) { ::close(fd); return false; }
        sent += static_cast<size_t>(n);
    }
    uint8_t hdr[20];
    size_t got = 0;
    while (got < sizeof(hdr)) {
        ssize_t n = ::read(fd, hdr + got, sizeof(hdr) - got);
        if (n <= 0) { ::close(fd); return false; }
        got += static_cast<size_t>(n);
    }
    uint32_t plen = 0;
    std::memcpy(&plen, hdr + 16, 4);
    std::vector<uint8_t> frame(hdr, hdr + 20);
    frame.resize(20 + plen);
    size_t pgot = 0;
    while (pgot < plen) {
        ssize_t n = ::read(fd, frame.data() + 20 + pgot, plen - pgot);
        if (n <= 0) { ::close(fd); return false; }
        pgot += static_cast<size_t>(n);
    }
    ::close(fd);
    size_t consumed = 0;
    return ipc::decode_response(frame, out, consumed);
}

void test_v41_gaps() {
    // 1. SoftwareDongle: ReadFile / WriteFile + SmartCard (WinSCard) IPC
    {
        SoftwareDongle d("SOFT-4100");
        d.plug_in();
        ipc::Message om{ipc::MessageType::OpenDevice, 1, 0, {}};
        std::string p = R"(\\.\SyntheticDongle)";
        om.payload.assign(p.begin(), p.end());
        assert(d.handle(om).status == NtStatus::Success);

        auto wr = d.handle({ipc::MessageType::WriteFile, 2, 0, {'H', 'I', '4', '1'}});
        assert(wr.status == NtStatus::Success);
        auto rd = d.handle({ipc::MessageType::ReadFile, 3, 16, {}});
        assert(rd.status == NtStatus::Success);
        assert(std::string(rd.payload.begin(), rd.payload.end()) == "HI41");

        auto sc_list = d.handle({ipc::MessageType::SmartCard, 4, 1 /* ListReaders */, {}});
        assert(sc_list.status == NtStatus::Success && !sc_list.payload.empty());
        std::string readers(sc_list.payload.begin(), sc_list.payload.end());
        assert(readers.find("PlugWine") != std::string::npos);

        auto sc_conn = d.handle({ipc::MessageType::SmartCard, 5, 2 /* Connect */, {}});
        assert(sc_conn.status == NtStatus::Success && sc_conn.payload.size() >= 2);
        assert(sc_conn.payload[0] == 0x3B);  // ISO 7816 direct convention ATR

        auto sc_tx = d.handle({ipc::MessageType::SmartCard, 6, 3 /* Transmit */,
                               {0x00, 0xA4, 0x04, 0x00}});
        assert(sc_tx.status == NtStatus::Success && sc_tx.payload.size() >= 2);
        assert(sc_tx.payload[sc_tx.payload.size() - 2] == 0x90);
        assert(sc_tx.payload[sc_tx.payload.size() - 1] == 0x00);

        auto sc_disc = d.handle({ipc::MessageType::SmartCard, 7, 4 /* Disconnect */, {}});
        assert(sc_disc.status == NtStatus::Success);
    }

    // 2. Persistent DriverRegistry + INF AddReg parser + active_driver_registry()
    {
        fs::path reg_file = fs::temp_directory_path() / "plugwine-test-reg.ini";
        std::error_code ec;
        fs::remove(reg_file, ec);

        DriverRegistry reg(reg_file);
        reg.set_dword(R"(HKLM\System\CurrentControlSet\Services\DemoDrv\Parameters)",
                      "TimeoutMs", 2500);
        reg.set_sz(R"(HKLM\System\CurrentControlSet\Services\DemoDrv\Parameters)",
                   "PortName", "USB001");
        reg.set_binary(R"(HKLM\System\CurrentControlSet\Services\DemoDrv\Parameters)",
                       "KeyMask", {0xDE, 0xAD, 0xBE, 0xEF});

        const std::string inf = R"(
[Demo.AddReg]
HKR,Parameters,PollInterval,0x00010001,125
HKR,Parameters,VendorTag,0x00000000,"AcmeKey"
HKR,Parameters,RawSeed,0x00000001,01,02,0A,FF
)";
        size_t imported = reg.import_inf_addreg(inf, "DemoDrv");
        assert(imported == 3);
        assert(reg.save());

        DriverRegistry loaded(reg_file);
        assert(loaded.load());
        assert(loaded.has_key(R"(\Registry\Machine\System\CurrentControlSet\Services\DemoDrv\Parameters)"));
        auto v_to = loaded.query(R"(HKLM\System\CurrentControlSet\Services\DemoDrv\Parameters)", "TimeoutMs");
        assert(v_to && v_to->type == RegValueType::Dword && v_to->data.size() == 4);
        uint32_t to_val = 0;
        std::memcpy(&to_val, v_to->data.data(), 4);
        assert(to_val == 2500);

        auto v_poll = loaded.query(R"(HKLM\System\CurrentControlSet\Services\DemoDrv\Parameters)", "PollInterval");
        assert(v_poll && v_poll->type == RegValueType::Dword);
        uint32_t poll_val = 0;
        std::memcpy(&poll_val, v_poll->data.data(), 4);
        assert(poll_val == 125);

        auto v_bin = loaded.query(R"(HKLM\System\CurrentControlSet\Services\DemoDrv\Parameters)", "RawSeed");
        assert(v_bin && v_bin->type == RegValueType::Binary && v_bin->data.size() == 4);
        assert(v_bin->data[0] == 0x01 && v_bin->data[3] == 0xFF);

        active_driver_registry().set_dword(
            R"(HKLM\System\CurrentControlSet\Services\PlugWineTest\Parameters)", "Active", 1);
        assert(active_driver_registry()
                   .query(R"(HKLM\System\CurrentControlSet\Services\PlugWineTest\Parameters)", "Active")
                   .has_value());
        fs::remove(reg_file, ec);
    }

    // 3. ReplayUsbBackend: standard dongle descriptors + bulk echo
    {
        ReplayUsbBackend rb;
        rb.add_standard_dongle_descriptors(0x0529, 0x0001, "ReplayKey");

        Urb u_dev;
        u_dev.function = UrbFunction::ControlTransfer;
        u_dev.setup = {0x80, 0x06, 0x0100, 0x0000, 18};
        u_dev.buffer.resize(18, 0);
        auto r_dev = rb.submit(u_dev);
        assert(r_dev.status == NtStatus::Success && r_dev.actual_length == 18);
        assert(u_dev.buffer[8] == 0x29 && u_dev.buffer[9] == 0x05);

        Urb u_out;
        u_out.function = UrbFunction::BulkOrInterruptTransfer;
        u_out.endpoint = 0x01;
        u_out.buffer = {'P', 'I', 'N', 'G'};
        assert(rb.submit(u_out).status == NtStatus::Success);

        Urb u_in;
        u_in.function = UrbFunction::BulkOrInterruptTransfer;
        u_in.endpoint = 0x81;
        u_in.buffer.resize(16, 0);
        auto r_in = rb.submit(u_in);
        assert(r_in.status == NtStatus::Success && r_in.actual_length == 4);
        assert(std::string(u_in.buffer.begin(), u_in.buffer.begin() + 4) == "PING");
        assert(rb.submitted_count() == 3);
    }

    // 4. RemoteBrokerServer + RemoteBrokerClient TCP relay with auth token
    {
        fs::path orig_sock = fs::temp_directory_path() / "plugwine-v41-orig.sock";
        fs::path client_sock = fs::temp_directory_path() / "plugwine-v41-client.sock";
        std::error_code ec;
        fs::remove(orig_sock, ec);
        fs::remove(client_sock, ec);

        SoftwareDongle dongle("REMOTE-41");
        dongle.plug_in();

        int lfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        assert(lfd >= 0);
        sockaddr_un addr{};
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, orig_sock.c_str(), sizeof(addr.sun_path) - 1);
        assert(::bind(lfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        assert(::listen(lfd, 8) == 0);

        std::atomic<bool> stop_broker{false};
        std::thread broker_th([&]() {
            while (!stop_broker.load()) {
                pollfd pfd{lfd, POLLIN, 0};
                if (::poll(&pfd, 1, 50) <= 0) continue;
                int cfd = ::accept(lfd, nullptr, nullptr);
                if (cfd < 0) break;
                while (!stop_broker.load()) {
                    uint8_t hdr[20];
                    size_t got = 0;
                    while (got < 20) {
                        ssize_t n = ::read(cfd, hdr + got, 20 - got);
                        if (n <= 0) { got = 0; break; }
                        got += static_cast<size_t>(n);
                    }
                    if (got != 20) break;
                    uint32_t plen = 0;
                    std::memcpy(&plen, hdr + 16, 4);
                    std::vector<uint8_t> frame(hdr, hdr + 20);
                    frame.resize(20 + plen);
                    size_t pgot = 0;
                    while (pgot < plen) {
                        ssize_t n = ::read(cfd, frame.data() + 20 + pgot, plen - pgot);
                        if (n <= 0) { pgot = plen + 1; break; }
                        pgot += static_cast<size_t>(n);
                    }
                    if (pgot != plen) break;
                    ipc::Message m;
                    size_t c = 0;
                    if (!ipc::decode_message(frame, m, c)) break;
                    auto enc = ipc::encode(dongle.handle(m));
                    size_t sent = 0;
                    while (sent < enc.size()) {
                        ssize_t n = ::write(cfd, enc.data() + sent, enc.size() - sent);
                        if (n <= 0) break;
                        sent += static_cast<size_t>(n);
                    }
                }
                ::close(cfd);
            }
        });

        RemoteBrokerServer srv;
        std::string serr = srv.start("127.0.0.1", 0, orig_sock, "tok-41");
        assert(serr.empty() && srv.running() && srv.port() > 0);

        RemoteBrokerClient cli;
        std::string cerr = cli.start(client_sock, "127.0.0.1", srv.port(), "tok-41");
        assert(cerr.empty() && cli.running());

        ipc::Response r_ping;
        assert(unix_ipc_call(client_sock, {ipc::MessageType::Ping, 1, 0, {}}, r_ping));
        assert(r_ping.status == NtStatus::Success);

        ipc::Message om{ipc::MessageType::OpenDevice, 2, 0, {}};
        std::string dev = R"(\\.\SyntheticDongle)";
        om.payload.assign(dev.begin(), dev.end());
        ipc::Response r_open;
        assert(unix_ipc_call(client_sock, om, r_open));
        assert(r_open.status == NtStatus::Success);

        ipc::Response r_ser;
        assert(unix_ipc_call(client_sock,
                             {ipc::MessageType::Ioctl, 3, synthetic::kIoctlGetSerial, {}},
                             r_ser));
        assert(r_ser.status == NtStatus::Success);
        assert(std::string(r_ser.payload.begin(), r_ser.payload.end()) == "REMOTE-41");

        cli.stop();
        srv.stop();
        stop_broker.store(true);
        ::shutdown(lfd, SHUT_RDWR);
        ::close(lfd);
        broker_th.join();
        fs::remove(orig_sock, ec);
        fs::remove(client_sock, ec);
    }

    // 5. Expanded Compat DB + LAN discovery + Wine runtime health + hidraw/parport
    {
        auto db = builtin_compat_db();
        assert(db.size() >= 25);
        assert(lookup_compat(db, 0x0529, 0x0001).has_value());  // Sentinel
        assert(lookup_compat(db, 0x064f, 0x03e9).has_value());  // CodeMeter
        assert(lookup_compat(db, 0x0a89, 0x0006).has_value());  // Guardant
        assert(lookup_compat(db, 0x0403, 0x6001).has_value());  // FTDI

        (void)discover_licence_servers({}, 20);
        auto wh = inspect_wine_runtime_health();
        assert(!wh.summary.empty());
        (void)enumerate_hidraw();
        (void)enumerate_parports();
    }

    std::cout << "v41_gaps: ok\n";
}
