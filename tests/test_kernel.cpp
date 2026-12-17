#include "longene/kernel.hpp"
#include <atomic>
#include <cassert>
#include <iostream>
#include <thread>
using namespace longene;
using namespace longene::kernel;
using namespace std::chrono_literals;

void test_kernel() {
    // Object manager: create/open/close, duplicate + missing names.
    ObjectManager om;
    Handle dev, again, missing;
    auto payload = std::make_shared<int>(42);
    assert(om.create(R"(\Device\Dongle0)", ObjectType::Device, dev, payload) ==
           NtStatus::Success);
    assert(om.create(R"(\Device\Dongle0)", ObjectType::Device, again) ==
           NtStatus::ObjectNameCollision);
    assert(om.open(R"(\Device\Nope0)", missing) == NtStatus::ObjectNameNotFound);
    assert(om.payload<int>(dev) && *om.payload<int>(dev) == 42);
    assert(om.info(dev)->references == 1);

    // Symbolic link \DosDevices\DNG0 -> \Device\Dongle0, like a COM port name.
    assert(om.create_symbolic_link(R"(\DosDevices\DNG0)", R"(\Device\Dongle0)") ==
           NtStatus::Success);
    Handle via_link;
    assert(om.open(R"(\DosDevices\DNG0)", via_link) == NtStatus::Success);
    assert(via_link.id == dev.id);
    assert(om.info(dev)->references == 2);

    // Link loop is reported, never hangs.
    assert(om.create_symbolic_link(R"(\DosDevices\LOOP1)", R"(\DosDevices\LOOP2)") ==
           NtStatus::Success);
    assert(om.create_symbolic_link(R"(\DosDevices\LOOP2)", R"(\DosDevices\LOOP1)") ==
           NtStatus::Success);
    std::string final_name;
    assert(om.resolve(R"(\DosDevices\LOOP1)", final_name) ==
           NtStatus::InvalidParameter);

    // Remove the name: existing handles keep working, new opens fail,
    // and the object dies with its last handle.
    assert(om.remove(R"(\Device\Dongle0)") == NtStatus::Success);
    assert(om.open(R"(\DosDevices\DNG0)", again) == NtStatus::ObjectNameNotFound);
    assert(om.info(dev).has_value());
    assert(om.close(dev) == NtStatus::Success);
    assert(om.close(via_link) == NtStatus::Success);
    assert(!om.info(dev).has_value());                 // gone
    assert(om.close(dev) == NtStatus::InvalidHandle);  // stale handle, no crash

    // Events: auto-reset wakes one waiter; manual-reset wakes all.
    KernelEvent auto_event(false), manual_event(true);
    assert(auto_event.wait(10ms) == NtStatus::Timeout);
    std::atomic<int> woke{0};
    std::thread t1([&] { if (manual_event.wait(2s) == NtStatus::Success) ++woke; });
    std::thread t2([&] { if (manual_event.wait(2s) == NtStatus::Success) ++woke; });
    std::this_thread::sleep_for(50ms);
    manual_event.set();
    t1.join(); t2.join();
    assert(woke == 2);
    auto_event.set();
    assert(auto_event.wait(10ms) == NtStatus::Success);
    assert(auto_event.wait(10ms) == NtStatus::Timeout);  // consumed

    // Mutex: recursive for the owner, timeout for everyone else,
    // release by a non-owner fails.
    KernelMutex mutex;
    assert(mutex.wait(10ms) == NtStatus::Success);
    assert(mutex.wait(10ms) == NtStatus::Success);  // recursion
    std::atomic<bool> other_got{true};
    std::thread t3([&] {
        other_got = (mutex.wait(50ms) == NtStatus::Success);
        assert(!mutex.release());  // not the owner
    });
    t3.join();
    assert(!other_got);
    assert(mutex.release() && mutex.release());
    assert(!mutex.release());  // already free

    // Semaphore: bounded count, overflow release refused.
    KernelSemaphore sem(1, 2);
    assert(sem.wait(10ms) == NtStatus::Success);
    assert(sem.wait(10ms) == NtStatus::Timeout);
    assert(sem.release(2));
    assert(!sem.release(1));  // would exceed max
    assert(sem.count() == 2);

    // DPCs: coalescing, cancel, Dispatch IRQL while running.
    DpcQueue dpcs;
    std::atomic<int> runs{0};
    assert(dpcs.queue(7, [&] {
        ++runs;
        assert(current_irql() == Irql::Dispatch);
    }));
    assert(!dpcs.queue(7, [&] { runs += 100; }));  // coalesced
    assert(dpcs.queue(8, [&] { runs += 100; }));
    assert(dpcs.cancel(8));
    assert(dpcs.pending() == 1);
    assert(dpcs.pump() == 1);
    assert(runs == 1);
    assert(current_irql() == Irql::Passive);

    // Timers expire into the DPC queue; cancel stops a pending one.
    TimerService timers(dpcs);
    std::atomic<int> ticks{0};
    timers.set(20ms, 0ms, [&] { ++ticks; });
    uint64_t cancelled = timers.set(20ms, 0ms, [&] { ticks += 100; });
    bool did_cancel = timers.cancel(cancelled);
    assert(did_cancel);
    (void)did_cancel;
    std::this_thread::sleep_for(120ms);
    dpcs.pump();
    assert(ticks == 1);
    assert(timers.active() == 0);

    // Periodic timer re-arms until cancelled.
    uint64_t periodic = timers.set(10ms, 30ms, [&] { ++ticks; });
    for (int i = 0; i < 20 && ticks < 3; ++i) {
        std::this_thread::sleep_for(20ms);
        dpcs.pump();
    }
    assert(ticks >= 3);
    did_cancel = timers.cancel(periodic);
    assert(did_cancel);

    std::cout << "kernel: ok\n";
}
