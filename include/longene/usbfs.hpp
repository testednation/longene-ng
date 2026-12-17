#pragma once
// Real-hardware USB backend via Linux usbfs ioctls directly
// (/dev/bus/usb/BBB/DDD) -- no libusb dependency. Claims the
// interface exclusively, which pairs with broker device claiming:
// one owner, plain-language errors, clean release on destruction.
#include "longene/urb.hpp"
#include <filesystem>
#include <optional>
#include <string>

namespace longene {

class UsbfsBackend : public IUsbBackend {
  public:
    // Open by vendor/product (first match in sysfs) or explicit node.
    static std::optional<UsbfsBackend> open(uint16_t vendor_id,
                                            uint16_t product_id,
                                            std::string& error);
    static std::optional<UsbfsBackend> open_node(
        const std::filesystem::path& node, std::string& error);
    ~UsbfsBackend() override;
    UsbfsBackend(const UsbfsBackend&) = delete;
    UsbfsBackend& operator=(const UsbfsBackend&) = delete;
    UsbfsBackend(UsbfsBackend&& other) noexcept;
    UsbfsBackend& operator=(UsbfsBackend&&) = delete;

    // Claim an interface before bulk/interrupt transfers.
    bool claim_interface(int interface_number, std::string& error);
    UrbResult submit(Urb& urb) override;
    std::string describe() const override { return description_; }

  private:
    UsbfsBackend() = default;
    int fd_ = -1;
    int claimed_interface_ = -1;
    std::string description_;
};

}  // namespace longene
