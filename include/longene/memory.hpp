#pragma once
// M1 (final slice): pool allocation and MDLs -- the memory contracts a
// hosted Windows driver expects from ntoskrnl (ExAllocatePoolWithTag,
// IoAllocateMdl, MmProbeAndLockPages, MmMapLockedPagesSpecifyCache).
//
// Beginner translation: drivers constantly ask for scratch memory
// (pool) and describe buffers that hardware will read/write (MDLs --
// "memory descriptor lists", a map of which pages a buffer lives in).
// Getting these wrong is how drivers crash machines, so this layer is
// strict: double-frees, overflows, leaks and out-of-bounds MDL access
// are caught and reported, never silently tolerated. MDLs here only
// ever describe copies or explicitly registered buffers -- never
// arbitrary host memory (see docs/DESIGN.md section 6.4).
#include "longene/irp.hpp"
#include "longene/kernel.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <unordered_map>
#include <vector>

namespace longene {

// ---- Pool -------------------------------------------------------------
enum class PoolType {
    NonPaged,     // always resident; legal at any IRQL
    Paged,        // may page out; illegal to allocate at Dispatch IRQL
    NonPagedNx,   // non-paged, no-execute (modern default for data)
};

// Four-character pool tag, like 'Dong' in a Windows crash dump.
inline constexpr uint32_t make_pool_tag(char a, char b, char c, char d) {
    return static_cast<uint32_t>(static_cast<uint8_t>(a)) |
           (static_cast<uint32_t>(static_cast<uint8_t>(b)) << 8) |
           (static_cast<uint32_t>(static_cast<uint8_t>(c)) << 16) |
           (static_cast<uint32_t>(static_cast<uint8_t>(d)) << 24);
}
std::string pool_tag_string(uint32_t tag);

struct PoolTagStats {
    uint64_t allocations = 0;
    uint64_t frees = 0;
    uint64_t bytes_outstanding = 0;
    uint64_t bytes_peak = 0;
};

struct PoolLeak {
    uint32_t tag = 0;
    size_t size = 0;
    PoolType type = PoolType::NonPaged;
};

// ExAllocatePoolWithTag / ExFreePoolWithTag, with accounting.
// - 16-byte aligned, canary-guarded (overflow detected on free)
// - double-free and foreign-pointer free are rejected, not crashes
// - optional byte quota: allocation past it fails cleanly (nullptr),
//   exactly like a real driver must handle STATUS_INSUFFICIENT_RESOURCES
// - paged allocation at Dispatch IRQL fails, as it would bugcheck
//   on Windows; here it is a reported error instead
class Pool {
  public:
    explicit Pool(size_t quota_bytes = 0) : quota_bytes_(quota_bytes) {}
    ~Pool();
    Pool(const Pool&) = delete;
    Pool& operator=(const Pool&) = delete;

    // nullptr on failure (quota, IRQL rule, absurd size). Uninitialised,
    // like the real ExAllocatePool; use allocate_zeroed if you want zeros.
    void* allocate(PoolType type, size_t size, uint32_t tag);
    void* allocate_zeroed(PoolType type, size_t size, uint32_t tag);
    // False on double-free/foreign pointer/canary corruption.
    bool free(void* ptr);
    bool free(void* ptr, uint32_t expected_tag);

    size_t bytes_outstanding() const;
    size_t allocations_outstanding() const;
    PoolTagStats stats(uint32_t tag) const;
    std::vector<PoolLeak> leaks() const;  // everything still allocated
    NtStatus last_error() const { return last_error_; }

  private:
    struct Header {
        uint64_t magic;
        size_t size;
        uint32_t tag;
        PoolType type;
    };
    mutable std::mutex mutex_;
    std::unordered_map<void*, Header> live_;
    std::unordered_map<uint32_t, PoolTagStats> stats_;
    size_t quota_bytes_;
    size_t bytes_outstanding_ = 0;
    NtStatus last_error_ = NtStatus::Success;
};

// RAII pool allocation: frees on destruction, leak-proof by construction.
template <typename T>
class PoolPtr {
  public:
    PoolPtr() = default;
    PoolPtr(Pool& pool, T* ptr) : pool_(&pool), ptr_(ptr) {}
    ~PoolPtr() { reset(); }
    PoolPtr(const PoolPtr&) = delete;
    PoolPtr& operator=(const PoolPtr&) = delete;
    PoolPtr(PoolPtr&& other) noexcept : pool_(other.pool_), ptr_(other.ptr_) {
        other.ptr_ = nullptr;
    }
    void reset() {
        if (ptr_ && pool_) pool_->free(ptr_);
        ptr_ = nullptr;
    }
    T* get() const { return ptr_; }
    T* operator->() const { return ptr_; }
    T& operator*() const { return *ptr_; }
    explicit operator bool() const { return ptr_ != nullptr; }
  private:
    Pool* pool_ = nullptr;
    T* ptr_ = nullptr;
};

// ---- MDL --------------------------------------------------------------
inline constexpr size_t kPageSize = 4096;
inline constexpr size_t kMaxMdlBytes = 256u * 1024 * 1024;

struct SgElement {
    uint64_t address = 0;  // synthetic physical address (IOMMU-mapped in Tier 3)
    size_t length = 0;
};

// A Memory Descriptor List: describes a buffer as a set of pages so a
// driver (and later, DMA hardware) can use it safely.
// - Owned MDLs hold a copy; borrowed MDLs view a registered buffer and
//   must be probe-and-locked before mapping, like the real contract.
// - Partial MDLs describe a window into a parent MDL, sharing storage.
// - All access is bounds-checked; there is no raw-pointer escape hatch.
class Mdl {
  public:
    // Owned copy of `data` (the METHOD_IN/OUT_DIRECT path: the engine
    // copies the application's buffer, the driver sees only the MDL).
    static std::shared_ptr<Mdl> from_copy(const std::vector<uint8_t>& data);
    static std::shared_ptr<Mdl> allocate(size_t byte_count);  // zeroed, owned
    // Borrowed view over caller storage. Must lock() before map().
    static std::shared_ptr<Mdl> from_borrowed(std::span<uint8_t> storage);

    size_t byte_count() const { return length_; }
    size_t byte_offset() const { return offset_in_page_; }  // within first page
    size_t page_count() const;
    bool locked() const { return lock_count_ > 0; }
    bool owned() const { return owned_storage_ != nullptr; }

    // MmProbeAndLockPages: validates the range, pins it. Unlock pairs it.
    NtStatus lock();
    NtStatus unlock();

    // MmMapLockedPagesSpecifyCache: a checked view of the buffer.
    // Empty span + last_error if not locked (borrowed) or out of range.
    std::span<uint8_t> map();
    std::span<const uint8_t> map() const;

    // IoBuildPartialMdl: window [offset, offset+length) of this MDL.
    std::shared_ptr<Mdl> build_partial(size_t offset, size_t length) const;

    // Checked copies in/out; BufferTooSmall instead of overrunning.
    NtStatus copy_from(std::span<const uint8_t> src, size_t offset = 0);
    NtStatus copy_to(std::span<uint8_t> dst, size_t offset = 0) const;

    // Scatter/gather list for DMA: one element per page chunk.
    std::vector<SgElement> scatter_gather() const;

    NtStatus last_error() const { return last_error_; }

  private:
    Mdl() = default;
    uint8_t* base() const;
    std::shared_ptr<std::vector<uint8_t>> owned_storage_;
    std::span<uint8_t> borrowed_;
    size_t start_ = 0;           // offset into storage
    size_t length_ = 0;
    size_t offset_in_page_ = 0;  // synthetic: start_ % kPageSize for owned
    int lock_count_ = 0;
    mutable NtStatus last_error_ = NtStatus::Success;
};

}  // namespace longene
