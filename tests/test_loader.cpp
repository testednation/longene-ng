#include "longene/loader.hpp"
#include "../headers/longene/driver_abi.h"
#include <cassert>
#include <cstdlib>
#include <fstream>
#include <iostream>
using namespace longene;

static std::vector<uint8_t> read_file(const char* path) {
    std::ifstream in(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

void test_loader() {
    auto shims = ShimRegistry::with_builtins();
    assert(shims.find("NTOSKRNL.EXE", "exallocatepoolwithtag") != nullptr);
    assert(shims.find("ntoskrnl.exe", "NoSuchFunction") == nullptr);

    // Garbage is rejected in plain language, never a crash.
    std::string error;
    assert(!LoadedDriver::load({'n', 'o', 't', ' ', 'a', ' ', 'p', 'e'}, shims, error));
    assert(!error.empty());
    assert(!LoadedDriver::load({}, shims, error));

    // Real synthetic .sys (built by tests/synthetic-drivers/build.sh);
    // CI sets LONGENE_TEST_SYS. Without it, loader basics above stand.
    const char* fixture = std::getenv("LONGENE_TEST_SYS");
    if (!fixture) {
        std::cout << "loader: ok (no fixture; set LONGENE_TEST_SYS for full test)\n";
        return;
    }
    auto bytes = read_file(fixture);
    assert(!bytes.empty());
    auto driver = LoadedDriver::load(bytes, shims, error);
    assert(driver && error.empty());
    assert(driver->machine() == 0x8664);
    assert(driver->imports().size() >= 2);
    assert(driver->unresolved().empty());

    LONGENE_DRIVER_OBJECT object{};
    auto status = driver->call_driver_entry(&object, u"\\Registry\\Machine\\Synth");
    assert(status && *status == 0);
    assert(object.magic_out == LONGENE_DRIVER_MAGIC);
    assert(object.MajorFunction[LONGENE_IRP_MJ_DEVICE_CONTROL] != nullptr);

    // Unknown imports become reported stubs, not load failures.
    ShimRegistry empty;
    auto stubbed = LoadedDriver::load(bytes, empty, error);
    assert(stubbed);
    assert(stubbed->unresolved().size() == stubbed->imports().size());

    // WDFLDR binding: table populated, known indices callable.
    {
        void* bind = shims.find("wdfldr.sys", "WdfVersionBind");
        assert(bind);
        alignas(8) uint8_t info[56] = {};
        *reinterpret_cast<uint32_t*>(info) = sizeof(info);
        *reinterpret_cast<uint32_t*>(info + 16) = 1;   // major
        *reinterpret_cast<uint32_t*>(info + 20) = 33;  // minor
        *reinterpret_cast<uint32_t*>(info + 32) = 458; // func count
        void* table_ptr = nullptr;
        *reinterpret_cast<void**>(info + 40) = &table_ptr;
        void* globals = nullptr;
        using Bind = __attribute__((ms_abi)) int32_t (*)(void*, void*,
                                                         void*, void*);
        int32_t rc = reinterpret_cast<Bind>(bind)(nullptr, nullptr,
                                                  info, &globals);
        assert(rc == 0 && table_ptr && globals);
        auto** table = static_cast<void**>(table_ptr);
        for (int i = 0; i < 458; ++i) assert(table[i]);
        using DriverCreate = __attribute__((ms_abi)) int32_t (*)(
            void*, void*, void*, void*, void*, void**);
        void* driver_handle = nullptr;
        rc = reinterpret_cast<DriverCreate>(table[116])(
            globals, nullptr, nullptr, nullptr, nullptr, &driver_handle);
        assert(rc == 0 && driver_handle);
        using Retrieve = __attribute__((ms_abi)) int32_t (*)(
            void*, void*, size_t, void**, size_t*);
        void* buffer = nullptr;
        size_t length = 0;
        rc = reinterpret_cast<Retrieve>(table[269])(
            globals, nullptr, 64, &buffer, &length);
        assert(rc == 0 && buffer && length == 64);
    }
    std::cout << "loader: ok (real .sys mapped, imports resolved, DriverEntry ran)\n";
}
