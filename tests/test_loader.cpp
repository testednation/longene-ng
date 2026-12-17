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
    std::cout << "loader: ok (real .sys mapped, imports resolved, DriverEntry ran)\n";
}
