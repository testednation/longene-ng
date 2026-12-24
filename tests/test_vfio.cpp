#include "longene/vfio.hpp"

#include <cassert>
#include <iostream>
#include <sys/eventfd.h>
#include <unistd.h>

using namespace longene;

void test_vfio() {
    FakeVfioBackend vfio("0000:03:00.0");
    assert(vfio.pci_address() == "0000:03:00.0");

    // PCI config space (index 7) and BAR0 (index 0).
    std::vector<uint8_t> cfg(256, 0);
    cfg[0] = 0x93; cfg[1] = 0x10;  // NI VID 0x1093
    cfg[2] = 0xb8; cfg[3] = 0x70;  // DID 0x70b8
    vfio.add_region(7, cfg, 0x1 /* read-only */);
    vfio.add_region(0, std::vector<uint8_t>(4096, 0), 0x7 /* RW+MMAP */);
    vfio.set_irq_info(1 /* MSI */, 1, 1);

    auto cfg_info = vfio.region_info(7);
    assert(cfg_info && cfg_info->readable() && !cfg_info->writable());

    std::vector<uint8_t> out;
    assert(vfio.read_region(7, 0, out, 4) == NtStatus::Success);
    assert(out.size() == 4 && out[0] == 0x93 && out[1] == 0x10);
    // Writing read-only config space is rejected.
    assert(vfio.write_region(7, 0, {0x00}) == NtStatus::NotSupported);

    // BAR0 MMIO read/write round-trip + bounds check.
    assert(vfio.write_region(0, 0x100, {0xde, 0xad, 0xbe, 0xef}) == NtStatus::Success);
    assert(vfio.read_region(0, 0x100, out, 4) == NtStatus::Success);
    assert(out == (std::vector<uint8_t>{0xde, 0xad, 0xbe, 0xef}));
    assert(vfio.read_region(0, 4094, out, 4) == NtStatus::InvalidParameter);

    // DMA mapping: page-aligned, overlap detection, unmap.
    assert(vfio.map_dma({0x10000, 0x7f000000, 4096, true, true}) == NtStatus::Success);
    assert(vfio.map_dma({0x10000, 0x7f001000, 4096, true, true}) == NtStatus::InvalidParameter);
    assert(vfio.map_dma({0x20000, 0x7f002000, 123, true, true}) == NtStatus::InvalidParameter);
    assert(vfio.dma_mappings().size() == 1);
    assert(vfio.unmap_dma(0x10000, 4096) == NtStatus::Success);
    assert(vfio.dma_mappings().empty());

    // IRQ eventfd delivery.
    int efd = ::eventfd(0, EFD_NONBLOCK);
    assert(efd >= 0);
    assert(vfio.enable_irq_eventfd(1, efd) == NtStatus::Success);
    assert(vfio.trigger_irq(1));
    uint64_t count = 0;
    assert(::read(efd, &count, sizeof(count)) == sizeof(count) && count == 1);
    ::close(efd);

    assert(vfio.reset_device() == NtStatus::Success && vfio.reset_count() == 1);

    // Real LinuxVfioBackend cleanly returns an error when /dev/vfio is absent.
    std::string err;
    auto real = LinuxVfioBackend::open_device("0000:00:00.0", "99", err);
    assert(!real && !err.empty());

    std::cout << "vfio: ok\n";
}
