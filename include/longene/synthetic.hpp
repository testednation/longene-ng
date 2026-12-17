#pragma once
// A fake dongle + fake vendor driver, for tests and the beginner demo.
// It proves transport/lifecycle only; it does not emulate any real
// licence product.
#include "longene/irp.hpp"
#include <string>

namespace longene::synthetic {

inline constexpr const char* kDevicePath = R"(\Device\SyntheticDongle0)";
inline constexpr uint32_t kIoctlGetSerial = make_ioctl(0x8000, 0x801, 0);
inline constexpr uint32_t kIoctlEcho = make_ioctl(0x8000, 0x802, 0);
// METHOD_IN_DIRECT: input arrives as an MDL, not a buffered copy.
inline constexpr uint32_t kIoctlEchoDirect = make_ioctl(0x8000, 0x803, 1);

class DongleDriver final : public Driver {
  public:
    explicit DongleDriver(std::string serial = "SYNTH-0001")
        : serial_(std::move(serial)) {}
    std::string name() const override { return "synthetic-dongle"; }
    NtStatus dispatch(Irp& irp) override;
    bool started() const { return started_; }
    int ioctls_seen() const { return ioctls_seen_; }

  private:
    std::string serial_;
    bool started_ = false;
    int ioctls_seen_ = 0;
};

}  // namespace longene::synthetic
