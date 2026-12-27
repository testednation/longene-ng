#include "longene/pe.hpp"
#include <cassert>
#include <cstring>
#include <iostream>
using namespace longene;

void test_classify();  // from test_classify.cpp
void test_irp();       // from test_irp.cpp
void test_memory();    // from test_memory.cpp
void test_inf();       // from test_inf.cpp
void test_loader();    // from test_loader.cpp
void test_broker();    // from test_broker.cpp
void test_urb();       // from test_urb.cpp
void test_sandbox_kmdf();  // from test_sandbox_kmdf.cpp
void test_ipc();       // from test_ipc.cpp
void test_wine_client();  // from test_wine_client.cpp
void test_fuzz();      // from test_fuzz.cpp
void test_tiers();     // from test_tiers.cpp
void test_vfio();      // from test_vfio.cpp
void test_compat();    // from test_compat.cpp
void test_software_dongle();  // from test_software_dongle.cpp
void test_installer();  // from test_installer.cpp
void test_extract();    // from test_extract.cpp
void test_service_shim();  // from test_service_shim.cpp
void test_daemon();
void test_supervisor();  // from test_supervisor.cpp
void test_host_ipc();  // from test_host_ipc.cpp
void test_dispatch();  // from test_dispatch.cpp
void test_serial();  // from test_serial.cpp
void test_packaging();  // from test_packaging.cpp
void test_vm();  // from test_vm.cpp
void test_gui();  // from test_gui.cpp
void test_wine_installer();  // from test_wine_installer.cpp
void test_plugwine_features();  // from test_plugwine_features.cpp
void test_v41_gaps();  // from test_v41_gaps.cpp
void test_v42_crossover_gaps();  // from test_v42_crossover_gaps.cpp
void test_subsystems();          // from test_subsystems.cpp
void test_kernel();    // from test_kernel.cpp

static std::vector<uint8_t> make_pe(uint16_t machine, uint16_t magic) {
    std::vector<uint8_t> b(512, 0);
    b[0] = 'M'; b[1] = 'Z';
    auto put32 = [&](size_t off, uint32_t v) { std::memcpy(b.data() + off, &v, 4); };
    auto put16 = [&](size_t off, uint16_t v) { std::memcpy(b.data() + off, &v, 2); };
    put32(0x3c, 0x80);                 // e_lfanew
    std::memcpy(b.data() + 0x80, "PE\0\0", 4);
    size_t coff = 0x84;
    put16(coff + 0, machine);
    put16(coff + 2, 2);                // sections
    put16(coff + 16, 240);             // optional header size
    put16(coff + 18, 0x2000);          // DLL characteristic
    size_t opt = coff + 20;
    put16(opt, magic);
    put32(opt + 16, 0x1000);           // entry RVA
    put16(opt + 68, 1);                // native subsystem
    size_t sec = opt + 240;
    std::memcpy(b.data() + sec, ".text\0\0\0", 8);
    std::memcpy(b.data() + sec + 40, ".data\0\0\0", 8);
    return b;
}

static void test_pe() {
    auto r = parse_pe(make_pe(0x8664, 0x20b));
    assert(r.ok && r.info.machine == 0x8664 && r.info.is_pe32_plus);
    assert(r.info.subsystem == 1 && r.info.is_dll);
    assert(r.info.section_names.size() == 2);
    assert(r.info.section_names[0] == ".text");

    auto r32 = parse_pe(make_pe(0x014c, 0x10b));
    assert(r32.ok && !r32.info.is_pe32_plus);

    assert(!parse_pe({}).ok);
    assert(!parse_pe({'M', 'Z'}).ok);
    auto bad = make_pe(0x8664, 0x20b);
    bad[0x80] = 'X';
    assert(!parse_pe(bad).ok);
    std::cout << "pe: ok\n";
}

int main() {
    test_classify();
    test_pe();
    test_irp();
    test_memory();
    test_inf();
    test_loader();
    test_broker();
    test_urb();
    test_sandbox_kmdf();
    test_ipc();
    test_wine_client();
    test_fuzz();
    test_tiers();
    test_vfio();
    test_compat();
    test_software_dongle();
    test_installer();
    test_extract();
    test_service_shim();
    test_daemon();
    test_supervisor();
    test_host_ipc();
    test_dispatch();
    test_serial();
    test_packaging();
    test_vm();
    test_gui();
    test_wine_installer();
    test_plugwine_features();
    test_v41_gaps();
    test_v42_crossover_gaps();
    test_subsystems();
    test_kernel();
    std::cout << "all tests passed\n";
    return 0;
}
