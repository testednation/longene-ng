#include "longene/gui.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

using namespace longene;

static std::string http_request(uint16_t port, const std::string& method,
                                const std::string& path) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    std::string req = method + " " + path +
                      " HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    assert(::send(fd, req.data(), req.size(), 0) == static_cast<ssize_t>(req.size()));
    std::string resp;
    char buf[4096];
    ssize_t n;
    while ((n = ::recv(fd, buf, sizeof(buf), 0)) > 0)
        resp.append(buf, static_cast<size_t>(n));
    ::close(fd);
    return resp;
}

void test_gui() {
    GuiServer server;
    std::string err = server.start(0);
    assert(err.empty() && server.running() && server.port() > 0);

    std::string html = http_request(server.port(), "GET", "/");
    assert(html.find("200 OK") != std::string::npos);
    assert(html.find("PlugWine") != std::string::npos);

    std::string status = http_request(server.port(), "GET", "/api/status");
    assert(status.find("200 OK") != std::string::npos);
    assert(status.find("\"services\":[") != std::string::npos);
    assert(status.find("\"brand\":\"PlugWine\"") != std::string::npos);

    std::string quick = http_request(server.port(), "POST", "/api/software-dongle/test");
    assert(quick.find("\"ok\":true") != std::string::npos);
    assert(quick.find("SOFT-0001") != std::string::npos);

    std::string demo = http_request(server.port(), "POST", "/api/demo");
    assert(demo.find("\"ok\":true") != std::string::npos);
    assert(demo.find("DEMO-0001") != std::string::npos);

    std::string toggle_on = http_request(server.port(), "POST", "/api/software-dongle/toggle");
    assert(toggle_on.find("\"running\":true") != std::string::npos);
    std::string toggle_off = http_request(server.port(), "POST", "/api/software-dongle/toggle");
    assert(toggle_off.find("\"running\":false") != std::string::npos);

    std::string wplan = http_request(server.port(), "GET", "/api/wine/plan");
    assert(wplan.find("200 OK") != std::string::npos);
    assert(wplan.find("\"portable_url\":\"https://") != std::string::npos);

    std::string wdry = http_request(server.port(), "POST", "/api/wine/install?mode=dry-run");
    assert(wdry.find("\"ok\":true") != std::string::npos);
    assert(wdry.find("\"dry_run\":true") != std::string::npos);

    std::string wst = http_request(server.port(), "GET", "/api/wine/install-status");
    assert(wst.find("\"installing\":false") != std::string::npos);

    std::string fsb = http_request(server.port(), "GET", "/api/fs/browse?dir=/tmp");
    assert(fsb.find("200 OK") != std::string::npos);
    assert(fsb.find("\"entries\":[") != std::string::npos);

    std::string tr = http_request(server.port(), "GET", "/api/trace");
    assert(tr.find("200 OK") != std::string::npos);
    assert(tr.find("PlugWine") != std::string::npos);

    std::string usbdry = http_request(server.port(), "POST", "/api/usb/fix-permissions?dry_run=1");
    assert(usbdry.find("\"ok\":true") != std::string::npos);

    std::string rdp = http_request(server.port(), "POST", "/api/vm/rdp?app=C%3A%5CApp%5CTest.exe");
    assert(rdp.find("\"ok\":true") != std::string::npos);
    assert(rdp.find("remoteapplicationmode") != std::string::npos);

    std::string act = http_request(server.port(), "GET", "/api/activity");
    assert(act.find("200 OK") != std::string::npos);
    assert(act.find("\"events\":[") != std::string::npos);
    assert(act.find("1-Click Quick Test OK") != std::string::npos);

    std::string disc = http_request(server.port(), "GET", "/api/discover");
    assert(disc.find("200 OK") != std::string::npos);
    assert(disc.find("\"servers\":[") != std::string::npos);

    std::string bots = http_request(server.port(), "GET", "/api/bottles");
    assert(bots.find("200 OK") != std::string::npos);
    assert(bots.find("\"recipes\":[") != std::string::npos);
    assert(bots.find("finance-quicken") != std::string::npos);

    std::string wv2 = http_request(server.port(), "POST", "/api/webview2/setup?dry_run=1");
    assert(wv2.find("\"ok\":true") != std::string::npos);

    std::string vmq = http_request(server.port(), "POST", "/api/vm/quickstart?disk=%2Ftmp%2Fpw.qcow2&dry_run=1");
    assert(vmq.find("\"ok\":true") != std::string::npos);

    std::string vml = http_request(server.port(), "POST", "/api/vm/launch-app?app=C%3A%5CApp%5CTool.exe&dry_run=1");
    assert(vml.find("\"ok\":true") != std::string::npos);

    server.stop();
    assert(!server.running());
    std::cout << "gui: ok\n";
}
