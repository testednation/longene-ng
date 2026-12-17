#include "longene/supervisor.hpp"
#include <cassert>
#include <chrono>
#include <iostream>
#include <thread>
using namespace longene;
using namespace std::chrono_literals;

void test_supervisor() {
    HostSupervisor supervisor;
    // Long-running host: starts, reports running, stops on unplug.
    assert(supervisor.start({"usb:1", {"/bin/sleep", "30"}}).empty());
    assert(supervisor.running() == 1);
    auto status = supervisor.status();
    assert(status.size() == 1 && status[0].running && status[0].pid > 0);
    supervisor.stop("usb:1");
    assert(supervisor.running() == 0 && supervisor.status().empty());

    // Crashing host: exit is reaped, restart scheduled, then given
    // up on after max_restarts with a plain-language event.
    assert(supervisor.start({"usb:2", {"/bin/true"}, 0}).empty());
    std::vector<std::string> events;
    for (int i = 0; i < 100 && events.empty(); ++i) {
        std::this_thread::sleep_for(20ms);
        events = supervisor.poll();
    }
    assert(events.size() == 1);
    assert(events[0].find("used up its restarts") != std::string::npos);
    assert(supervisor.running() == 0);
    supervisor.stop_all();

    // Bad command: fork succeeds, exec fails as exit 127, handled.
    assert(supervisor.start({"usb:3", {"/nonexistent/host"}, 0}).empty());
    events.clear();
    for (int i = 0; i < 100 && events.empty(); ++i) {
        std::this_thread::sleep_for(20ms);
        events = supervisor.poll();
    }
    assert(events.size() == 1);
    supervisor.stop_all();
    std::cout << "supervisor: ok\n";
}
