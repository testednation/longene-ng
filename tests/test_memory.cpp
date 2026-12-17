#include "longene/memory.hpp"
#include <cassert>
#include <cstring>
#include <iostream>
using namespace longene;

void test_memory() {
    constexpr uint32_t kTag = make_pool_tag('D', 'o', 'n', 'g');
    assert(pool_tag_string(kTag) == "Dong");

    // Pool: allocate/free, alignment, accounting, leak report.
    {
        Pool pool;
        void* a = pool.allocate(PoolType::NonPaged, 100, kTag);
        void* b = pool.allocate_zeroed(PoolType::Paged, 4096, kTag);
        assert(a && b);
        assert(reinterpret_cast<uintptr_t>(a) % 16 == 0);
        assert(static_cast<char*>(b)[0] == 0 && static_cast<char*>(b)[4095] == 0);
        std::memset(a, 0x5a, 100);
        assert(pool.bytes_outstanding() == 4196);
        assert(pool.stats(kTag).allocations == 2);
        assert(pool.leaks().size() == 2);
        assert(pool.free(a, kTag));
        assert(!pool.free(a));  // double-free rejected, not a crash
        assert(pool.free(b));
        assert(pool.bytes_outstanding() == 0);
        assert(pool.leaks().empty());
        assert(pool.free(nullptr));
        int stack_var = 0;
        assert(!pool.free(&stack_var));  // foreign pointer rejected
    }

    // Pool: quota and overflow canary.
    {
        Pool pool(1024);
        assert(pool.allocate(PoolType::NonPaged, 2048, kTag) == nullptr);
        assert(pool.last_error() == NtStatus::InsufficientResources);
        char* p = static_cast<char*>(pool.allocate(PoolType::NonPaged, 16, kTag));
        assert(p);
        p[16] = 0x00;  // stomp the canary: one byte past the end
        assert(!pool.free(p));
        assert(pool.last_error() == NtStatus::AccessViolation);
    }

    // Pool: paged allocation at Dispatch IRQL fails cleanly.
    {
        Pool pool;
        kernel::IrqlGuard guard(kernel::Irql::Dispatch);
        assert(pool.allocate(PoolType::Paged, 64, kTag) == nullptr);
        void* ok = pool.allocate(PoolType::NonPaged, 64, kTag);
        assert(ok && pool.free(ok));
    }

    // PoolPtr RAII.
    {
        Pool pool;
        {
            PoolPtr<uint32_t> p(pool, static_cast<uint32_t*>(
                pool.allocate_zeroed(PoolType::NonPagedNx, sizeof(uint32_t), kTag)));
            assert(p && *p == 0);
            *p = 42;
        }
        assert(pool.allocations_outstanding() == 0);
    }

    // MDL: owned copy, map, partial window sharing storage.
    {
        auto mdl = Mdl::from_copy({'h', 'e', 'l', 'l', 'o'});
        assert(mdl && mdl->byte_count() == 5 && mdl->page_count() == 1);
        auto view = mdl->map();
        assert(view.size() == 5 && view[0] == 'h');
        auto partial = mdl->build_partial(1, 3);
        assert(partial && partial->byte_count() == 3);
        assert(partial->map()[0] == 'e');
        partial->map()[0] = 'E';               // shares parent storage
        assert(mdl->map()[1] == 'E');
        assert(mdl->build_partial(4, 2) == nullptr);  // out of range
        std::vector<uint8_t> dst(5);
        assert(mdl->copy_to(dst) == NtStatus::Success);
        assert(dst[1] == 'E');
        std::vector<uint8_t> too_big(6);
        assert(mdl->copy_to(too_big) == NtStatus::BufferTooSmall);
    }

    // MDL: borrowed must be probe-and-locked before mapping.
    {
        std::vector<uint8_t> storage(8192, 0xab);
        auto mdl = Mdl::from_borrowed(storage);
        assert(mdl && !mdl->locked());
        assert(mdl->map().empty());
        assert(mdl->last_error() == NtStatus::AccessViolation);
        assert(mdl->lock() == NtStatus::Success);
        assert(mdl->map().size() == 8192);
        assert(mdl->page_count() >= 2);
        auto sg = mdl->scatter_gather();
        size_t total = 0;
        for (auto& e : sg) total += e.length;
        assert(total == 8192);
        assert(mdl->unlock() == NtStatus::Success);
        assert(mdl->unlock() == NtStatus::InvalidParameter);
    }

    // MDL: multi-page owned buffer SG covers every byte exactly once.
    {
        auto mdl = Mdl::allocate(10000);
        assert(mdl && mdl->page_count() == 3);
        size_t total = 0;
        for (auto& e : mdl->scatter_gather()) {
            assert(e.length <= kPageSize);
            total += e.length;
        }
        assert(total == 10000);
    }
    std::cout << "memory: ok\n";
}
