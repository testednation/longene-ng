#include "longene/vfio.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/vfio.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace longene {

LinuxVfioBackend::LinuxVfioBackend(std::string pci_address, int container_fd,
                                   int group_fd, int device_fd)
    : pci_address_(std::move(pci_address)),
      container_fd_(container_fd),
      group_fd_(group_fd),
      device_fd_(device_fd) {}

LinuxVfioBackend::~LinuxVfioBackend() {
    if (device_fd_ >= 0) ::close(device_fd_);
    if (group_fd_ >= 0) ::close(group_fd_);
    if (container_fd_ >= 0) ::close(container_fd_);
}

std::unique_ptr<LinuxVfioBackend> LinuxVfioBackend::open_device(
    const std::string& pci_address, const std::string& iommu_group,
    std::string& error) {
    if (pci_address.empty() || iommu_group.empty()) {
        error = "PCI address and IOMMU group are required for Tier 3 VFIO";
        return nullptr;
    }
    int container = ::open("/dev/vfio/vfio", O_RDWR);
    if (container < 0) {
        error = std::string("could not open /dev/vfio/vfio: ") +
                std::strerror(errno);
        return nullptr;
    }
    if (::ioctl(container, VFIO_GET_API_VERSION) != VFIO_API_VERSION) {
        error = "unexpected Linux VFIO API version";
        ::close(container);
        return nullptr;
    }
    if (!::ioctl(container, VFIO_CHECK_EXTENSION, VFIO_TYPE1_IOMMU)) {
        error = "kernel VFIO Type1 IOMMU extension is unavailable";
        ::close(container);
        return nullptr;
    }
    std::string group_path = "/dev/vfio/" + iommu_group;
    int group = ::open(group_path.c_str(), O_RDWR);
    if (group < 0) {
        error = "could not open " + group_path + ": " + std::strerror(errno);
        ::close(container);
        return nullptr;
    }
    vfio_group_status gs{};
    gs.argsz = sizeof(gs);
    if (::ioctl(group, VFIO_GROUP_GET_STATUS, &gs) < 0 ||
        !(gs.flags & VFIO_GROUP_FLAGS_VIABLE)) {
        error = "VFIO IOMMU group " + iommu_group +
                " is not viable (all devices in group must bind to vfio-pci)";
        ::close(group);
        ::close(container);
        return nullptr;
    }
    if (::ioctl(group, VFIO_GROUP_SET_CONTAINER, &container) < 0) {
        error = std::string("VFIO_GROUP_SET_CONTAINER failed: ") +
                std::strerror(errno);
        ::close(group);
        ::close(container);
        return nullptr;
    }
    if (::ioctl(container, VFIO_SET_IOMMU, VFIO_TYPE1_IOMMU) < 0) {
        error = std::string("VFIO_SET_IOMMU failed: ") + std::strerror(errno);
        ::close(group);
        ::close(container);
        return nullptr;
    }
    int dev = ::ioctl(group, VFIO_GROUP_GET_DEVICE_FD, pci_address.c_str());
    if (dev < 0) {
        error = "VFIO_GROUP_GET_DEVICE_FD(" + pci_address +
                ") failed: " + std::strerror(errno);
        ::close(group);
        ::close(container);
        return nullptr;
    }
    return std::unique_ptr<LinuxVfioBackend>(
        new LinuxVfioBackend(pci_address, container, group, dev));
}

std::optional<VfioRegionInfo> LinuxVfioBackend::region_info(
    uint32_t index) const {
    vfio_region_info ri{};
    ri.argsz = sizeof(ri);
    ri.index = index;
    if (::ioctl(device_fd_, VFIO_DEVICE_GET_REGION_INFO, &ri) < 0)
        return std::nullopt;
    VfioRegionInfo out;
    out.index = ri.index;
    out.size = ri.size;
    out.offset = ri.offset;
    out.flags = ri.flags;
    return out;
}

NtStatus LinuxVfioBackend::read_region(uint32_t region, uint64_t offset,
                                       std::vector<uint8_t>& out, size_t len) {
    auto info = region_info(region);
    if (!info || !info->readable()) return NtStatus::NotSupported;
    if (offset > info->size || len > info->size - offset)
        return NtStatus::InvalidParameter;
    out.resize(len);
    if (len == 0) return NtStatus::Success;
    ssize_t n = ::pread(device_fd_, out.data(), len,
                        static_cast<off_t>(info->offset + offset));
    if (n < 0 || static_cast<size_t>(n) != len) return NtStatus::DeviceNotConnected;
    return NtStatus::Success;
}

NtStatus LinuxVfioBackend::write_region(uint32_t region, uint64_t offset,
                                        const std::vector<uint8_t>& data) {
    auto info = region_info(region);
    if (!info || !info->writable()) return NtStatus::NotSupported;
    if (offset > info->size || data.size() > info->size - offset)
        return NtStatus::InvalidParameter;
    if (data.empty()) return NtStatus::Success;
    ssize_t n = ::pwrite(device_fd_, data.data(), data.size(),
                         static_cast<off_t>(info->offset + offset));
    if (n < 0 || static_cast<size_t>(n) != data.size())
        return NtStatus::DeviceNotConnected;
    return NtStatus::Success;
}

NtStatus LinuxVfioBackend::map_dma(const VfioDmaMapping& mapping) {
    if (mapping.size == 0 || (mapping.size & 0xfff) != 0)
        return NtStatus::InvalidParameter;
    vfio_iommu_type1_dma_map map{};
    map.argsz = sizeof(map);
    map.vaddr = mapping.vaddr;
    map.iova = mapping.iova;
    map.size = mapping.size;
    map.flags = (mapping.readable ? VFIO_DMA_MAP_FLAG_READ : 0u) |
                (mapping.writable ? VFIO_DMA_MAP_FLAG_WRITE : 0u);
    if (::ioctl(container_fd_, VFIO_IOMMU_MAP_DMA, &map) < 0)
        return NtStatus::InsufficientResources;
    return NtStatus::Success;
}

NtStatus LinuxVfioBackend::unmap_dma(uint64_t iova, uint64_t size) {
    if (size == 0) return NtStatus::InvalidParameter;
    vfio_iommu_type1_dma_unmap unmap{};
    unmap.argsz = sizeof(unmap);
    unmap.iova = iova;
    unmap.size = size;
    if (::ioctl(container_fd_, VFIO_IOMMU_UNMAP_DMA, &unmap) < 0)
        return NtStatus::InvalidParameter;
    return NtStatus::Success;
}

std::optional<VfioIrqInfo> LinuxVfioBackend::irq_info(uint32_t index) const {
    vfio_irq_info ii{};
    ii.argsz = sizeof(ii);
    ii.index = index;
    if (::ioctl(device_fd_, VFIO_DEVICE_GET_IRQ_INFO, &ii) < 0)
        return std::nullopt;
    VfioIrqInfo out;
    out.index = ii.index;
    out.count = ii.count;
    out.flags = ii.flags;
    return out;
}

NtStatus LinuxVfioBackend::enable_irq_eventfd(uint32_t index, int event_fd) {
    if (event_fd < 0) return NtStatus::InvalidParameter;
    std::vector<uint8_t> buf(sizeof(vfio_irq_set) + sizeof(int32_t), 0);
    auto* set = reinterpret_cast<vfio_irq_set*>(buf.data());
    set->argsz = static_cast<uint32_t>(buf.size());
    set->flags = VFIO_IRQ_SET_DATA_EVENTFD | VFIO_IRQ_SET_ACTION_TRIGGER;
    set->index = index;
    set->start = 0;
    set->count = 1;
    int32_t fd32 = event_fd;
    std::memcpy(set->data, &fd32, sizeof(fd32));
    if (::ioctl(device_fd_, VFIO_DEVICE_SET_IRQS, set) < 0)
        return NtStatus::NotSupported;
    return NtStatus::Success;
}

NtStatus LinuxVfioBackend::reset_device() {
    if (::ioctl(device_fd_, VFIO_DEVICE_RESET) < 0)
        return NtStatus::NotSupported;
    return NtStatus::Success;
}

// ---- FakeVfioBackend ----

FakeVfioBackend::FakeVfioBackend(std::string pci_address)
    : pci_address_(std::move(pci_address)) {}

void FakeVfioBackend::add_region(uint32_t index, std::vector<uint8_t> backing,
                                 uint32_t flags) {
    FakeRegion r;
    r.info.index = index;
    r.info.size = backing.size();
    r.info.offset = static_cast<uint64_t>(index) << 40;
    r.info.flags = flags;
    r.data = std::move(backing);
    regions_[index] = std::move(r);
}

void FakeVfioBackend::set_irq_info(uint32_t index, uint32_t count,
                                   uint32_t flags) {
    irqs_[index] = VfioIrqInfo{index, count, flags};
}

bool FakeVfioBackend::trigger_irq(uint32_t index) {
    auto it = irq_fds_.find(index);
    if (it == irq_fds_.end() || it->second < 0) return false;
    uint64_t val = 1;
    return ::write(it->second, &val, sizeof(val)) == sizeof(val);
}

std::optional<VfioRegionInfo> FakeVfioBackend::region_info(
    uint32_t index) const {
    auto it = regions_.find(index);
    if (it == regions_.end()) return std::nullopt;
    return it->second.info;
}

NtStatus FakeVfioBackend::read_region(uint32_t region, uint64_t offset,
                                      std::vector<uint8_t>& out, size_t len) {
    auto it = regions_.find(region);
    if (it == regions_.end() || !it->second.info.readable())
        return NtStatus::NotSupported;
    const auto& data = it->second.data;
    if (offset > data.size() || len > data.size() - offset)
        return NtStatus::InvalidParameter;
    out.assign(data.begin() + static_cast<std::ptrdiff_t>(offset),
               data.begin() + static_cast<std::ptrdiff_t>(offset + len));
    return NtStatus::Success;
}

NtStatus FakeVfioBackend::write_region(uint32_t region, uint64_t offset,
                                       const std::vector<uint8_t>& data) {
    auto it = regions_.find(region);
    if (it == regions_.end() || !it->second.info.writable())
        return NtStatus::NotSupported;
    auto& buf = it->second.data;
    if (offset > buf.size() || data.size() > buf.size() - offset)
        return NtStatus::InvalidParameter;
    if (!data.empty())
        std::memcpy(buf.data() + offset, data.data(), data.size());
    return NtStatus::Success;
}

NtStatus FakeVfioBackend::map_dma(const VfioDmaMapping& mapping) {
    if (mapping.size == 0 || (mapping.size & 0xfff) != 0)
        return NtStatus::InvalidParameter;
    for (const auto& m : dmas_) {
        bool overlap = !(mapping.iova + mapping.size <= m.iova ||
                         m.iova + m.size <= mapping.iova);
        if (overlap) return NtStatus::InvalidParameter;
    }
    dmas_.push_back(mapping);
    return NtStatus::Success;
}

NtStatus FakeVfioBackend::unmap_dma(uint64_t iova, uint64_t size) {
    auto it = std::find_if(dmas_.begin(), dmas_.end(), [&](const VfioDmaMapping& m) {
        return m.iova == iova && m.size == size;
    });
    if (it == dmas_.end()) return NtStatus::InvalidParameter;
    dmas_.erase(it);
    return NtStatus::Success;
}

std::optional<VfioIrqInfo> FakeVfioBackend::irq_info(uint32_t index) const {
    auto it = irqs_.find(index);
    if (it == irqs_.end()) return std::nullopt;
    return it->second;
}

NtStatus FakeVfioBackend::enable_irq_eventfd(uint32_t index, int event_fd) {
    if (event_fd < 0) return NtStatus::InvalidParameter;
    auto it = irqs_.find(index);
    if (it == irqs_.end() || it->second.count == 0)
        return NtStatus::NotSupported;
    irq_fds_[index] = event_fd;
    return NtStatus::Success;
}

NtStatus FakeVfioBackend::reset_device() {
    ++resets_;
    return NtStatus::Success;
}

}  // namespace longene
