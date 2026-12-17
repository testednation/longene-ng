#include "longene/memory.hpp"

#include <algorithm>
#include <cstring>

namespace longene {
namespace {
constexpr uint64_t kPoolMagic = 0x4c4f4e47454e4501ull;  // "LONGENE\x01"
constexpr uint8_t kCanary = 0xa5;
constexpr size_t kMaxPoolAlloc = 64u * 1024 * 1024;
}  // namespace

std::string pool_tag_string(uint32_t tag) {
    std::string s(4, '?');
    for (int i = 0; i < 4; ++i) {
        char c = static_cast<char>((tag >> (8 * i)) & 0xff);
        s[static_cast<size_t>(i)] = (c >= 32 && c < 127) ? c : '?';
    }
    return s;
}

Pool::~Pool() {
    // A pool dying with live allocations is a driver leak. Free the
    // memory so the host process stays clean; leaks() reported it first.
    std::lock_guard lock(mutex_);
    for (auto& [ptr, header] : live_) {
        (void)header;
        std::free(static_cast<char*>(ptr) - 16);
    }
}

void* Pool::allocate(PoolType type, size_t size, uint32_t tag) {
    std::lock_guard lock(mutex_);
    if (size == 0 || size > kMaxPoolAlloc) {
        last_error_ = NtStatus::InvalidParameter;
        return nullptr;
    }
    if (type == PoolType::Paged && kernel::current_irql() == kernel::Irql::Dispatch) {
        last_error_ = NtStatus::InvalidParameter;  // would bugcheck on Windows
        return nullptr;
    }
    if (quota_bytes_ > 0 && bytes_outstanding_ + size > quota_bytes_) {
        last_error_ = NtStatus::InsufficientResources;
        return nullptr;
    }
    // Layout: [16B headroom][user bytes][canary byte], 16B aligned user ptr.
    void* raw = std::aligned_alloc(16, ((size + 16 + 1 + 15) / 16) * 16);
    if (!raw) {
        last_error_ = NtStatus::InsufficientResources;
        return nullptr;
    }
    void* user = static_cast<char*>(raw) + 16;
    static_cast<char*>(user)[size] = static_cast<char>(kCanary);
    live_.emplace(user, Header{kPoolMagic, size, tag, type});
    bytes_outstanding_ += size;
    auto& st = stats_[tag];
    ++st.allocations;
    st.bytes_outstanding += size;
    st.bytes_peak = std::max(st.bytes_peak, st.bytes_outstanding);
    last_error_ = NtStatus::Success;
    return user;
}

void* Pool::allocate_zeroed(PoolType type, size_t size, uint32_t tag) {
    void* p = allocate(type, size, tag);
    if (p) std::memset(p, 0, size);
    return p;
}

bool Pool::free(void* ptr) { return free(ptr, 0); }

bool Pool::free(void* ptr, uint32_t expected_tag) {
    if (!ptr) return true;  // freeing nullptr is a no-op, like ExFreePool
    std::lock_guard lock(mutex_);
    auto it = live_.find(ptr);
    if (it == live_.end()) {
        last_error_ = NtStatus::InvalidParameter;  // double-free / foreign
        return false;
    }
    Header header = it->second;
    if (expected_tag != 0 && expected_tag != header.tag) {
        last_error_ = NtStatus::InvalidParameter;
        return false;
    }
    bool canary_ok =
        static_cast<const char*>(ptr)[header.size] == static_cast<char>(kCanary);
    live_.erase(it);
    bytes_outstanding_ -= header.size;
    auto& st = stats_[header.tag];
    ++st.frees;
    st.bytes_outstanding -= header.size;
    std::free(static_cast<char*>(ptr) - 16);
    if (!canary_ok) {
        last_error_ = NtStatus::AccessViolation;  // buffer overflow caught
        return false;
    }
    last_error_ = NtStatus::Success;
    return true;
}

size_t Pool::bytes_outstanding() const {
    std::lock_guard lock(mutex_);
    return bytes_outstanding_;
}
size_t Pool::allocations_outstanding() const {
    std::lock_guard lock(mutex_);
    return live_.size();
}
PoolTagStats Pool::stats(uint32_t tag) const {
    std::lock_guard lock(mutex_);
    auto it = stats_.find(tag);
    return it == stats_.end() ? PoolTagStats{} : it->second;
}
std::vector<PoolLeak> Pool::leaks() const {
    std::lock_guard lock(mutex_);
    std::vector<PoolLeak> out;
    for (const auto& [ptr, h] : live_) {
        (void)ptr;
        out.push_back(PoolLeak{h.tag, h.size, h.type});
    }
    return out;
}

// ---- MDL ---------------------------------------------------------------
std::shared_ptr<Mdl> Mdl::from_copy(const std::vector<uint8_t>& data) {
    if (data.size() > kMaxMdlBytes) return nullptr;
    auto mdl = std::shared_ptr<Mdl>(new Mdl());
    mdl->owned_storage_ = std::make_shared<std::vector<uint8_t>>(data);
    mdl->length_ = data.size();
    mdl->lock_count_ = 1;  // owned copies are born locked
    return mdl;
}

std::shared_ptr<Mdl> Mdl::allocate(size_t byte_count) {
    if (byte_count > kMaxMdlBytes) return nullptr;
    return from_copy(std::vector<uint8_t>(byte_count, 0));
}

std::shared_ptr<Mdl> Mdl::from_borrowed(std::span<uint8_t> storage) {
    if (storage.size() > kMaxMdlBytes) return nullptr;
    auto mdl = std::shared_ptr<Mdl>(new Mdl());
    mdl->borrowed_ = storage;
    mdl->length_ = storage.size();
    mdl->offset_in_page_ =
        static_cast<size_t>(reinterpret_cast<uintptr_t>(storage.data()) % kPageSize);
    return mdl;
}

uint8_t* Mdl::base() const {
    if (owned_storage_) return owned_storage_->data() + start_;
    return borrowed_.data() + start_;
}

size_t Mdl::page_count() const {
    if (length_ == 0) return 0;
    return (offset_in_page_ + length_ + kPageSize - 1) / kPageSize;
}

NtStatus Mdl::lock() {
    if (length_ > kMaxMdlBytes) return last_error_ = NtStatus::InvalidParameter;
    ++lock_count_;
    return last_error_ = NtStatus::Success;
}

NtStatus Mdl::unlock() {
    if (lock_count_ <= 0) return last_error_ = NtStatus::InvalidParameter;
    --lock_count_;
    return last_error_ = NtStatus::Success;
}

std::span<uint8_t> Mdl::map() {
    if (!locked()) {
        last_error_ = NtStatus::AccessViolation;  // map before probe-and-lock
        return {};
    }
    last_error_ = NtStatus::Success;
    return {base(), length_};
}

std::span<const uint8_t> Mdl::map() const {
    if (!locked()) {
        last_error_ = NtStatus::AccessViolation;
        return {};
    }
    last_error_ = NtStatus::Success;
    return {base(), length_};
}

std::shared_ptr<Mdl> Mdl::build_partial(size_t offset, size_t length) const {
    if (offset > length_ || length > length_ - offset) {
        last_error_ = NtStatus::InvalidParameter;
        return nullptr;
    }
    auto mdl = std::shared_ptr<Mdl>(new Mdl());
    mdl->owned_storage_ = owned_storage_;   // shares storage with parent
    mdl->borrowed_ = borrowed_;
    mdl->start_ = start_ + offset;
    mdl->length_ = length;
    mdl->offset_in_page_ = (offset_in_page_ + offset) % kPageSize;
    mdl->lock_count_ = lock_count_ > 0 ? 1 : 0;
    return mdl;
}

NtStatus Mdl::copy_from(std::span<const uint8_t> src, size_t offset) {
    if (!locked()) return last_error_ = NtStatus::AccessViolation;
    if (offset > length_ || src.size() > length_ - offset)
        return last_error_ = NtStatus::BufferTooSmall;
    std::memcpy(base() + offset, src.data(), src.size());
    return last_error_ = NtStatus::Success;
}

NtStatus Mdl::copy_to(std::span<uint8_t> dst, size_t offset) const {
    if (!locked()) return last_error_ = NtStatus::AccessViolation;
    if (offset > length_ || dst.size() > length_ - offset)
        return last_error_ = NtStatus::BufferTooSmall;
    std::memcpy(dst.data(), base() + offset, dst.size());
    return last_error_ = NtStatus::Success;
}

std::vector<SgElement> Mdl::scatter_gather() const {
    std::vector<SgElement> out;
    size_t remaining = length_;
    size_t done = 0;
    // Synthetic physical addresses: page-aligned base + offset. Tier 3
    // replaces these with real IOMMU-mapped addresses.
    uint64_t phys = 0x100000000ull + start_;
    while (remaining > 0) {
        size_t in_page = (offset_in_page_ + done) % kPageSize;
        size_t chunk = std::min(remaining, kPageSize - in_page);
        out.push_back(SgElement{phys + done, chunk});
        done += chunk;
        remaining -= chunk;
    }
    return out;
}

}  // namespace longene
