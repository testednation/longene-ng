#include "longene/kernel.hpp"

#include <algorithm>

namespace longene::kernel {

// ---- IRQL ------------------------------------------------------------
namespace {
thread_local Irql tls_irql = Irql::Passive;
}
Irql current_irql() { return tls_irql; }
IrqlGuard::IrqlGuard(Irql level) : previous_(tls_irql) {
    if (level > tls_irql) tls_irql = level;  // raise only, never lower
}
IrqlGuard::~IrqlGuard() { tls_irql = previous_; }

// ---- Object manager --------------------------------------------------
const char* object_type_name(ObjectType type) {
    switch (type) {
        case ObjectType::Device: return "Device";
        case ObjectType::Driver: return "Driver";
        case ObjectType::Event: return "Event";
        case ObjectType::Mutex: return "Mutex";
        case ObjectType::Semaphore: return "Semaphore";
        case ObjectType::Timer: return "Timer";
        case ObjectType::SymbolicLink: return "SymbolicLink";
        case ObjectType::File: return "File";
    }
    return "Unknown";
}

NtStatus ObjectManager::create(const std::string& name, ObjectType type, Handle& out,
                               std::shared_ptr<void> payload) {
    if (name.empty()) return NtStatus::InvalidParameter;
    std::lock_guard lock(mutex_);
    if (by_name_.contains(name)) return NtStatus::ObjectNameCollision;
    const uint64_t id = next_id_++;
    Entry entry;
    entry.name = name;
    entry.type = type;
    entry.payload = std::move(payload);
    entry.references = 1;
    objects_.emplace(id, std::move(entry));
    by_name_.emplace(name, id);
    out = Handle{id, objects_.at(id).generation};
    return NtStatus::Success;
}

NtStatus ObjectManager::create_symbolic_link(const std::string& link,
                                             const std::string& target) {
    if (link.empty() || target.empty()) return NtStatus::InvalidParameter;
    std::lock_guard lock(mutex_);
    if (by_name_.contains(link)) return NtStatus::ObjectNameCollision;
    const uint64_t id = next_id_++;
    Entry entry;
    entry.name = link;
    entry.type = ObjectType::SymbolicLink;
    entry.link_target = target;
    objects_.emplace(id, std::move(entry));
    by_name_.emplace(link, id);
    return NtStatus::Success;
}

NtStatus ObjectManager::resolve(const std::string& name, std::string& final_name) const {
    std::lock_guard lock(mutex_);
    std::string current = name;
    std::unordered_set<std::string> seen;
    for (int depth = 0; depth < 32; ++depth) {
        auto it = by_name_.find(current);
        if (it == by_name_.end()) return NtStatus::ObjectNameNotFound;
        const Entry& entry = objects_.at(it->second);
        if (entry.type != ObjectType::SymbolicLink) {
            final_name = current;
            return NtStatus::Success;
        }
        if (!seen.insert(current).second) return NtStatus::InvalidParameter;  // link loop
        current = entry.link_target;
    }
    return NtStatus::InvalidParameter;  // chain too deep / loop
}

NtStatus ObjectManager::open(const std::string& name, Handle& out) {
    std::string final_name;
    if (NtStatus st = resolve(name, final_name); st != NtStatus::Success) return st;
    std::lock_guard lock(mutex_);
    auto it = by_name_.find(final_name);
    if (it == by_name_.end()) return NtStatus::ObjectNameNotFound;
    Entry& entry = objects_.at(it->second);
    ++entry.references;
    out = Handle{it->second, entry.generation};
    return NtStatus::Success;
}

NtStatus ObjectManager::close(Handle handle) {
    std::lock_guard lock(mutex_);
    auto it = objects_.find(handle.id);
    if (it == objects_.end() || it->second.generation != handle.generation ||
        it->second.references == 0)
        return NtStatus::InvalidHandle;
    if (--it->second.references == 0 && !it->second.named) objects_.erase(it);
    return NtStatus::Success;
}

NtStatus ObjectManager::remove(const std::string& name) {
    std::lock_guard lock(mutex_);
    auto it = by_name_.find(name);
    if (it == by_name_.end()) return NtStatus::ObjectNameNotFound;
    const uint64_t id = it->second;
    by_name_.erase(it);
    Entry& entry = objects_.at(id);
    entry.named = false;
    entry.name.clear();
    if (entry.references == 0) objects_.erase(id);
    return NtStatus::Success;
}

std::optional<ObjectInfo> ObjectManager::info(Handle handle) const {
    std::lock_guard lock(mutex_);
    auto it = objects_.find(handle.id);
    if (it == objects_.end() || it->second.generation != handle.generation)
        return std::nullopt;
    return ObjectInfo{it->second.name, it->second.type, it->second.references};
}

std::shared_ptr<void> ObjectManager::payload_raw(Handle handle) const {
    std::lock_guard lock(mutex_);
    auto it = objects_.find(handle.id);
    if (it == objects_.end() || it->second.generation != handle.generation) return nullptr;
    return it->second.payload;
}

size_t ObjectManager::size() const {
    std::lock_guard lock(mutex_);
    return by_name_.size();
}

// ---- Synchronisation -------------------------------------------------
void KernelEvent::set() {
    {
        std::lock_guard lock(mutex_);
        signalled_ = true;
    }
    if (manual_reset_) cv_.notify_all(); else cv_.notify_one();
}
void KernelEvent::reset() {
    std::lock_guard lock(mutex_);
    signalled_ = false;
}
bool KernelEvent::signalled() const {
    std::lock_guard lock(mutex_);
    return signalled_;
}
NtStatus KernelEvent::wait(std::chrono::milliseconds timeout) {
    std::unique_lock lock(mutex_);
    auto ready = [&] { return signalled_; };
    bool ok = (timeout == std::chrono::milliseconds::max())
                  ? (cv_.wait(lock, ready), true)
                  : cv_.wait_for(lock, timeout, ready);
    if (!ok) return NtStatus::Timeout;
    if (!manual_reset_) signalled_ = false;  // auto-reset: one waiter wins
    return NtStatus::Success;
}

NtStatus KernelMutex::wait(std::chrono::milliseconds timeout) {
    std::unique_lock lock(mutex_);
    const auto me = std::this_thread::get_id();
    auto free_or_mine = [&] { return recursion_ == 0 || owner_ == me; };
    bool ok = (timeout == std::chrono::milliseconds::max())
                  ? (cv_.wait(lock, free_or_mine), true)
                  : cv_.wait_for(lock, timeout, free_or_mine);
    if (!ok) return NtStatus::Timeout;
    owner_ = me;
    ++recursion_;
    return NtStatus::Success;
}
bool KernelMutex::release() {
    std::lock_guard lock(mutex_);
    if (recursion_ == 0 || owner_ != std::this_thread::get_id()) return false;
    if (--recursion_ == 0) {
        owner_ = {};
        cv_.notify_one();
    }
    return true;
}
bool KernelMutex::owned_by_current_thread() const {
    std::lock_guard lock(mutex_);
    return recursion_ > 0 && owner_ == std::this_thread::get_id();
}

KernelSemaphore::KernelSemaphore(int32_t initial, int32_t maximum)
    : count_(std::clamp(initial, 0, std::max(maximum, 0))),
      maximum_(std::max(maximum, 0)) {}
NtStatus KernelSemaphore::wait(std::chrono::milliseconds timeout) {
    std::unique_lock lock(mutex_);
    auto ready = [&] { return count_ > 0; };
    bool ok = (timeout == std::chrono::milliseconds::max())
                  ? (cv_.wait(lock, ready), true)
                  : cv_.wait_for(lock, timeout, ready);
    if (!ok) return NtStatus::Timeout;
    --count_;
    return NtStatus::Success;
}
bool KernelSemaphore::release(int32_t count) {
    if (count <= 0) return false;
    {
        std::lock_guard lock(mutex_);
        if (count_ + count > maximum_) return false;  // no silent overflow
        count_ += count;
    }
    cv_.notify_all();
    return true;
}
int32_t KernelSemaphore::count() const {
    std::lock_guard lock(mutex_);
    return count_;
}

// ---- DPC queue -------------------------------------------------------
DpcQueue::~DpcQueue() { stop(); }

bool DpcQueue::queue(uint64_t id, Routine routine) {
    {
        std::lock_guard lock(mutex_);
        if (!queued_ids_.insert(id).second) return false;  // coalesced
        queue_.emplace_back(id, std::move(routine));
    }
    cv_.notify_one();
    return true;
}
bool DpcQueue::cancel(uint64_t id) {
    std::lock_guard lock(mutex_);
    auto it = std::find_if(queue_.begin(), queue_.end(),
                           [&](const auto& p) { return p.first == id; });
    if (it == queue_.end()) return false;
    queue_.erase(it);
    queued_ids_.erase(id);
    return true;
}
size_t DpcQueue::pending() const {
    std::lock_guard lock(mutex_);
    return queue_.size();
}
size_t DpcQueue::pump() {
    size_t ran = 0;
    for (;;) {
        Routine routine;
        {
            std::lock_guard lock(mutex_);
            if (queue_.empty()) return ran;
            routine = std::move(queue_.front().second);
            queued_ids_.erase(queue_.front().first);
            queue_.erase(queue_.begin());
        }
        IrqlGuard guard(Irql::Dispatch);  // DPCs run at Dispatch level
        routine();
        ++ran;
    }
}
void DpcQueue::start() {
    std::lock_guard lock(mutex_);
    if (running_) return;
    running_ = true;
    thread_ = std::thread([this] { worker(); });
}
void DpcQueue::stop() {
    {
        std::lock_guard lock(mutex_);
        if (!running_) return;
        running_ = false;
    }
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
}
void DpcQueue::worker() {
    for (;;) {
        {
            std::unique_lock lock(mutex_);
            cv_.wait(lock, [&] { return !running_ || !queue_.empty(); });
            if (!running_) return;
        }
        pump();
    }
}

// ---- Timers ----------------------------------------------------------
TimerService::~TimerService() {
    {
        std::lock_guard lock(mutex_);
        stopping_ = true;
    }
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
}
uint64_t TimerService::set(std::chrono::milliseconds due,
                           std::chrono::milliseconds period,
                           DpcQueue::Routine on_expire) {
    std::lock_guard lock(mutex_);
    ensure_thread_locked();
    const uint64_t id = next_id_++;
    timers_.push_back(Timer{id, std::chrono::steady_clock::now() + due, period,
                            std::move(on_expire)});
    cv_.notify_all();
    return id;
}
bool TimerService::cancel(uint64_t timer_id) {
    std::lock_guard lock(mutex_);
    auto it = std::find_if(timers_.begin(), timers_.end(),
                           [&](const Timer& t) { return t.id == timer_id; });
    if (it == timers_.end()) return false;
    timers_.erase(it);
    cv_.notify_all();
    return true;
}
size_t TimerService::active() const {
    std::lock_guard lock(mutex_);
    return timers_.size();
}
void TimerService::ensure_thread_locked() {
    if (!thread_.joinable())
        thread_ = std::thread([this] { scheduler(); });
}
void TimerService::scheduler() {
    for (;;) {
        std::vector<Timer> expired;
        {
            std::unique_lock lock(mutex_);
            if (timers_.empty()) {
                cv_.wait(lock, [&] { return stopping_ || !timers_.empty(); });
            } else {
                auto next = std::min_element(
                    timers_.begin(), timers_.end(),
                    [](const Timer& a, const Timer& b) { return a.deadline < b.deadline; });
                cv_.wait_until(lock, next->deadline);
            }
            if (stopping_) return;
            const auto now = std::chrono::steady_clock::now();
            for (auto it = timers_.begin(); it != timers_.end();) {
                if (it->deadline <= now) {
                    expired.push_back(*it);
                    if (it->period.count() > 0) {
                        it->deadline = now + it->period;  // periodic: re-arm
                        ++it;
                    } else {
                        it = timers_.erase(it);
                    }
                } else {
                    ++it;
                }
            }
        }
        // Expire into the DPC queue, like KeSetTimer with a KDPC.
        for (auto& t : expired) dpcs_.queue(t.id, t.on_expire);
    }
}

}  // namespace longene::kernel
