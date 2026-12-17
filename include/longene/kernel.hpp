#pragma once
// M1 kernel core: the object manager, synchronisation primitives,
// DPC queue and timers a hosted Windows driver expects from ntoskrnl.
//
// Beginner translation: drivers do not just answer requests. They also
// create named things other code can find (objects), wait for each
// other safely (events/mutexes/semaphores), defer urgent work to a
// moment later (DPCs), and wake up on a schedule (timers). This file
// models those contracts in plain C++23 so the M2 driver host can
// expose them to a real .sys. Nothing here loads vendor code yet.
#include "longene/irp.hpp"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace longene::kernel {

// ---- IRQL ------------------------------------------------------------
// Windows drivers run at priority levels; DPCs run at Dispatch level
// and must not block. We model the level per-thread so shim code can
// refuse operations that would be illegal at that level.
enum class Irql : uint8_t { Passive = 0, Apc = 1, Dispatch = 2 };
Irql current_irql();
// RAII raise: restores the previous level on destruction, like
// KeRaiseIrql/KeLowerIrql but impossible to forget.
class IrqlGuard {
  public:
    explicit IrqlGuard(Irql level);
    ~IrqlGuard();
    IrqlGuard(const IrqlGuard&) = delete;
    IrqlGuard& operator=(const IrqlGuard&) = delete;
  private:
    Irql previous_;
};

// ---- Object manager --------------------------------------------------
enum class ObjectType { Device, Driver, Event, Mutex, Semaphore, Timer, SymbolicLink, File };
const char* object_type_name(ObjectType type);

// A handle is an id plus a generation. If an object is deleted and a
// new one reuses the id, old handles stay invalid instead of silently
// pointing at the wrong thing (the classic stale-handle bug).
struct Handle {
    uint64_t id = 0;
    uint32_t generation = 0;
    bool valid() const { return id != 0; }
    bool operator==(const Handle&) const = default;
};

struct ObjectInfo {
    std::string name;
    ObjectType type = ObjectType::Device;
    uint32_t references = 0;  // open handles
};

// Named objects with reference counting and symbolic links, modelled
// on \Device\..., \DosDevices\... and friends. A named object lives
// until remove() is called AND its last handle is closed; opening a
// name follows symbolic links (with loop detection).
class ObjectManager {
  public:
    // Create + open. Duplicate name -> ObjectNameCollision.
    NtStatus create(const std::string& name, ObjectType type, Handle& out,
                    std::shared_ptr<void> payload = nullptr);
    NtStatus create_symbolic_link(const std::string& link, const std::string& target);
    // Open an existing object by name (follows links).
    NtStatus open(const std::string& name, Handle& out);
    // Resolve a name through links to its final target name.
    NtStatus resolve(const std::string& name, std::string& final_name) const;
    NtStatus close(Handle handle);
    // Drop the name; the object dies when its last handle closes.
    NtStatus remove(const std::string& name);
    std::optional<ObjectInfo> info(Handle handle) const;
    template <typename T>
    std::shared_ptr<T> payload(Handle handle) const {
        auto p = payload_raw(handle);
        return p ? std::static_pointer_cast<T>(p) : nullptr;
    }
    size_t size() const;  // live named objects (for tests/doctor)

  private:
    struct Entry {
        std::string name;
        ObjectType type = ObjectType::Device;
        std::string link_target;  // SymbolicLink only
        std::shared_ptr<void> payload;
        uint32_t references = 0;
        uint32_t generation = 1;
        bool named = true;
    };
    std::shared_ptr<void> payload_raw(Handle handle) const;
    mutable std::mutex mutex_;
    std::unordered_map<uint64_t, Entry> objects_;
    std::unordered_map<std::string, uint64_t> by_name_;
    uint64_t next_id_ = 1;
};

// ---- Synchronisation -------------------------------------------------
// KeInitializeEvent / KeSetEvent / KeWaitForSingleObject.
class KernelEvent {
  public:
    explicit KernelEvent(bool manual_reset = false, bool initially_set = false)
        : manual_reset_(manual_reset), signalled_(initially_set) {}
    void set();    // wake waiters; auto-reset events wake exactly one
    void reset();
    bool signalled() const;
    // Success, or Timeout -- never hangs forever unless asked to.
    NtStatus wait(std::chrono::milliseconds timeout = std::chrono::milliseconds::max());
  private:
    bool manual_reset_;
    bool signalled_;
    mutable std::mutex mutex_;
    std::condition_variable cv_;
};

// KMUTEX: recursive for the owning thread, like the real thing.
class KernelMutex {
  public:
    NtStatus wait(std::chrono::milliseconds timeout = std::chrono::milliseconds::max());
    // False if released by a thread that does not own it.
    bool release();
    bool owned_by_current_thread() const;
  private:
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::thread::id owner_{};
    uint32_t recursion_ = 0;
};

// KSEMAPHORE: count/max, release past max fails instead of overflowing.
class KernelSemaphore {
  public:
    KernelSemaphore(int32_t initial, int32_t maximum);
    NtStatus wait(std::chrono::milliseconds timeout = std::chrono::milliseconds::max());
    bool release(int32_t count = 1);
    int32_t count() const;
  private:
    int32_t count_;
    int32_t maximum_;
    mutable std::mutex mutex_;
    std::condition_variable cv_;
};

// ---- DPC queue -------------------------------------------------------
// Deferred Procedure Calls: "finish this a moment later, at Dispatch
// level". Queueing the same DPC twice coalesces into one run, exactly
// like KeInsertQueueDpc. pump() runs queued DPCs on the calling
// thread (deterministic, for tests); start() spawns a worker thread.
class DpcQueue {
  public:
    using Routine = std::function<void()>;
    ~DpcQueue();
    // False if this id was already queued (coalesced, not duplicated).
    bool queue(uint64_t id, Routine routine);
    bool cancel(uint64_t id);
    size_t pending() const;
    size_t pump();  // run everything queued now; returns how many ran
    void start();
    void stop();
  private:
    void worker();
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<std::pair<uint64_t, Routine>> queue_;
    std::unordered_set<uint64_t> queued_ids_;
    std::thread thread_;
    bool running_ = false;
};

// ---- Timers ----------------------------------------------------------
// KTIMER: one-shot or periodic, expiring into a DPC (or setting an
// event). A single scheduler thread per TimerService; cancel() is
// safe to call from anywhere, including inside the callback.
class TimerService {
  public:
    explicit TimerService(DpcQueue& dpcs) : dpcs_(dpcs) {}
    ~TimerService();
    TimerService(const TimerService&) = delete;
    TimerService& operator=(const TimerService&) = delete;
    // Returns a timer id. period == 0 means one-shot.
    uint64_t set(std::chrono::milliseconds due, std::chrono::milliseconds period,
                 DpcQueue::Routine on_expire);
    bool cancel(uint64_t timer_id);  // false if already gone/fired
    size_t active() const;
  private:
    struct Timer {
        uint64_t id;
        std::chrono::steady_clock::time_point deadline;
        std::chrono::milliseconds period;
        DpcQueue::Routine on_expire;
    };
    void ensure_thread_locked();
    void scheduler();
    DpcQueue& dpcs_;
    mutable std::mutex mutex_;
    std::condition_variable cv_;
    std::vector<Timer> timers_;
    std::thread thread_;
    bool stopping_ = false;
    uint64_t next_id_ = 1;
};

}  // namespace longene::kernel
