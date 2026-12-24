#pragma once
// Tier 3 VFIO user-space data path for PCI / DMA / IRQ industrial cards.
// Safe by design: vendor driver code never enters ring 0; all MMIO/DMA/IRQ
// access goes through the Linux kernel VFIO + IOMMU isolation boundary.
#include "longene/irp.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace longene {

struct VfioRegionInfo {
    uint32_t index = 0;      // 0..5 = BAR0..BAR5, 7 = PCI config space
    uint64_t size = 0;
    uint64_t offset = 0;
    uint32_t flags = 0;      // bit 0: READ, bit 1: WRITE, bit 2: MMAP
    bool readable() const { return (flags & 1u) != 0; }
    bool writable() const { return (flags & 2u) != 0; }
    bool mappable() const { return (flags & 4u) != 0; }
};

struct VfioDmaMapping {
    uint64_t iova = 0;
    uint64_t vaddr = 0;
    uint64_t size = 0;
    bool readable = true;
    bool writable = true;
};

struct VfioIrqInfo {
    uint32_t index = 0;      // 0=INTX, 1=MSI, 2=MSIX
    uint32_t count = 0;
    uint32_t flags = 0;
};

class IVfioBackend {
  public:
    virtual ~IVfioBackend() = default;
    virtual std::string pci_address() const = 0;
    virtual std::optional<VfioRegionInfo> region_info(uint32_t index) const = 0;
    virtual NtStatus read_region(uint32_t region, uint64_t offset,
                                 std::vector<uint8_t>& out, size_t len) = 0;
    virtual NtStatus write_region(uint32_t region, uint64_t offset,
                                  const std::vector<uint8_t>& data) = 0;
    virtual NtStatus map_dma(const VfioDmaMapping& mapping) = 0;
    virtual NtStatus unmap_dma(uint64_t iova, uint64_t size) = 0;
    virtual std::optional<VfioIrqInfo> irq_info(uint32_t index) const = 0;
    virtual NtStatus enable_irq_eventfd(uint32_t index, int event_fd) = 0;
    virtual NtStatus reset_device() = 0;
};

// Real Linux VFIO backend (/dev/vfio/vfio + /dev/vfio/<iommu_group>).
class LinuxVfioBackend final : public IVfioBackend {
  public:
    static std::unique_ptr<LinuxVfioBackend> open_device(
        const std::string& pci_address, const std::string& iommu_group,
        std::string& error);
    ~LinuxVfioBackend() override;

    LinuxVfioBackend(const LinuxVfioBackend&) = delete;
    LinuxVfioBackend& operator=(const LinuxVfioBackend&) = delete;

    std::string pci_address() const override { return pci_address_; }
    std::optional<VfioRegionInfo> region_info(uint32_t index) const override;
    NtStatus read_region(uint32_t region, uint64_t offset,
                         std::vector<uint8_t>& out, size_t len) override;
    NtStatus write_region(uint32_t region, uint64_t offset,
                          const std::vector<uint8_t>& data) override;
    NtStatus map_dma(const VfioDmaMapping& mapping) override;
    NtStatus unmap_dma(uint64_t iova, uint64_t size) override;
    std::optional<VfioIrqInfo> irq_info(uint32_t index) const override;
    NtStatus enable_irq_eventfd(uint32_t index, int event_fd) override;
    NtStatus reset_device() override;

  private:
    LinuxVfioBackend(std::string pci_address, int container_fd, int group_fd,
                     int device_fd);
    std::string pci_address_;
    int container_fd_ = -1;
    int group_fd_ = -1;
    int device_fd_ = -1;
};

// Deterministic no-hardware VFIO backend for unit tests and CI.
class FakeVfioBackend final : public IVfioBackend {
  public:
    explicit FakeVfioBackend(std::string pci_address = "0000:03:00.0");

    void add_region(uint32_t index, std::vector<uint8_t> backing,
                    uint32_t flags = 0x7);
    void set_irq_info(uint32_t index, uint32_t count, uint32_t flags = 1);
    // Simulate a hardware interrupt by writing 1 to the registered eventfd.
    bool trigger_irq(uint32_t index);
    const std::vector<VfioDmaMapping>& dma_mappings() const { return dmas_; }
    uint32_t reset_count() const { return resets_; }

    std::string pci_address() const override { return pci_address_; }
    std::optional<VfioRegionInfo> region_info(uint32_t index) const override;
    NtStatus read_region(uint32_t region, uint64_t offset,
                         std::vector<uint8_t>& out, size_t len) override;
    NtStatus write_region(uint32_t region, uint64_t offset,
                          const std::vector<uint8_t>& data) override;
    NtStatus map_dma(const VfioDmaMapping& mapping) override;
    NtStatus unmap_dma(uint64_t iova, uint64_t size) override;
    std::optional<VfioIrqInfo> irq_info(uint32_t index) const override;
    NtStatus enable_irq_eventfd(uint32_t index, int event_fd) override;
    NtStatus reset_device() override;

  private:
    struct FakeRegion {
        VfioRegionInfo info;
        std::vector<uint8_t> data;
    };
    std::string pci_address_;
    std::map<uint32_t, FakeRegion> regions_;
    std::map<uint32_t, VfioIrqInfo> irqs_;
    std::map<uint32_t, int> irq_fds_;
    std::vector<VfioDmaMapping> dmas_;
    uint32_t resets_ = 0;
};

}  // namespace longene
