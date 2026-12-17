#pragma once
// M1: IRP engine core. Models the Windows driver dispatch contract --
// major/minor function, IOCTL buffering, pending/cancel/timeout, PnP
// lifecycle -- without yet loading real .sys code (that is M2).
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace longene {

enum class IrpMajor : uint8_t {
    Create = 0x00, Close = 0x02, Read = 0x03, Write = 0x04,
    DeviceControl = 0x0e, InternalDeviceControl = 0x0f,
    Cleanup = 0x12, Power = 0x16, Pnp = 0x1b,
};

enum class PnpMinor : uint8_t {
    StartDevice = 0x00, QueryRemove = 0x01, RemoveDevice = 0x02,
    SurpriseRemoval = 0x17, QueryCapabilities = 0x09,
};

enum class NtStatus : int32_t {
    Success = 0x00000000,
    Pending = static_cast<int32_t>(0x00000103),
    Cancelled = static_cast<int32_t>(0xC0000120),
    DeviceRemoved = static_cast<int32_t>(0xC00002B6),
    InvalidParameter = static_cast<int32_t>(0xC000000D),
    InvalidDeviceRequest = static_cast<int32_t>(0xC0000010),
    NotSupported = static_cast<int32_t>(0xC00000BB),
    Timeout = static_cast<int32_t>(0xC00000B5),
    BufferTooSmall = static_cast<int32_t>(0xC0000023),
    InvalidHandle = static_cast<int32_t>(0xC0000008),
    ObjectNameNotFound = static_cast<int32_t>(0xC0000034),
    ObjectNameCollision = static_cast<int32_t>(0xC0000035),
    InsufficientResources = static_cast<int32_t>(0xC000009A),
    AccessViolation = static_cast<int32_t>(0xC0000005),
    DeviceNotConnected = static_cast<int32_t>(0xC000009D),
};

const char* status_name(NtStatus status);
// Plain-language version for beginners; never show a raw hex code alone.
std::string status_explain(NtStatus status);

class Mdl;  // memory.hpp; METHOD_IN/OUT_DIRECT buffers travel as MDLs

struct Irp {
    Irp();
    ~Irp();  // out-of-line: Mdl is incomplete here
    IrpMajor major = IrpMajor::DeviceControl;
    uint8_t minor = 0;                 // PnpMinor when major == Pnp
    uint32_t ioctl_code = 0;
    std::vector<uint8_t> input;        // METHOD_BUFFERED semantics: copies
    std::vector<uint8_t> output;
    size_t output_capacity = 0;
    NtStatus status = NtStatus::Pending;
    size_t bytes_returned = 0;
    bool cancelled = false;
    std::shared_ptr<Mdl> mdl;  // direct-method IOCTLs only
};

// Buffering method is the low two bits of the IOCTL code.
inline constexpr uint32_t ioctl_method(uint32_t code) { return code & 0x3; }
inline constexpr uint32_t make_ioctl(uint32_t device_type, uint32_t function, uint32_t method) {
    return (device_type << 16) | (function << 2) | method;
}

class Driver {
  public:
    virtual ~Driver() = default;
    virtual std::string name() const = 0;
    // Return Pending only if the IRP will be completed asynchronously;
    // the engine enforces the caller's timeout either way.
    virtual NtStatus dispatch(Irp& irp) = 0;
    virtual void on_pnp(PnpMinor /*minor*/) {}
};

enum class DeviceState { Absent, Started, Removing, Removed };

class IrpEngine {
  public:
    // Attach a driver to a device path like \\Device\\VendorDongle0.
    void attach(const std::string& device_path, std::shared_ptr<Driver> driver);
    DeviceState state(const std::string& device_path) const;

    // PnP lifecycle. Surprise removal fails later IRPs cleanly with
    // DeviceRemoved instead of crashing -- the unplug-mid-transfer case.
    NtStatus pnp(const std::string& device_path, PnpMinor minor);

    // Synchronous dispatch with a deadline. A hung driver yields Timeout,
    // never a hung application.
    NtStatus dispatch(const std::string& device_path, Irp& irp,
                      std::chrono::milliseconds timeout = std::chrono::seconds(5));

    // METHOD_IN/OUT_DIRECT: input reaches the driver as an MDL over a
    // copy -- never as a raw application pointer.
    NtStatus device_io_control_direct(const std::string& device_path, uint32_t code,
                                      const std::vector<uint8_t>& input,
                                      std::vector<uint8_t>& output,
                                      size_t output_capacity,
                                      std::chrono::milliseconds timeout =
                                          std::chrono::seconds(5));

    // Convenience wrapper modelling DeviceIoControl (buffered).
    NtStatus device_io_control(const std::string& device_path, uint32_t code,
                               const std::vector<uint8_t>& input,
                               std::vector<uint8_t>& output, size_t output_capacity,
                               std::chrono::milliseconds timeout = std::chrono::seconds(5));

  private:
    struct Entry {
        std::shared_ptr<Driver> driver;
        DeviceState state = DeviceState::Absent;
    };
    std::vector<std::pair<std::string, Entry>> devices_;
    Entry* find(const std::string& path);
    const Entry* find(const std::string& path) const;
};

}  // namespace longene
