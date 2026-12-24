#pragma once
// Driver dispatch routing: after DriverEntry fills MajorFunction,
// route IOCTLs into the driver's device-control routine.
// Genuine Windows DRIVER_OBJECT/IRP/IO_STACK_LOCATION layouts
// are used when the driver registers at the genuine offset;
// Longene's simplified ABI remains as a synthetic fallback.
// Runs vendor code: only call this inside the supervised host
// process (or tests with the synthetic driver), never in longened.
#include "longene/irp.hpp"
#include "longene/loader.hpp"
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace longene {

struct DispatchResult {
    NtStatus status = NtStatus::NotSupported;
    std::vector<uint8_t> output;
    std::string message;  // plain language when not success
};

class DriverSession {
  public:
    // Load + DriverEntry (+ AddDevice if registered). Plain error on failure.
    static std::optional<DriverSession> start(
        const std::vector<uint8_t>& sys_bytes, std::string& error,
        IUsbBackend* usb_backend = nullptr);
    DriverSession(DriverSession&&) noexcept;
    DriverSession& operator=(DriverSession&&) = delete;
    DriverSession(const DriverSession&) = delete;
    DriverSession& operator=(const DriverSession&) = delete;
    ~DriverSession();

    bool has_dispatch() const {
        return dispatch_ != nullptr || kmdf_ioctl_ != nullptr;
    }
    bool genuine_layout() const { return genuine_; }
    void* device_object() const { return device_object_; }
    void attach_usb_backend(IUsbBackend* backend);

    DispatchResult create();
    DispatchResult close();
    DispatchResult read(size_t max_bytes);
    DispatchResult write(const std::vector<uint8_t>& data);
    DispatchResult pnp_start();
    DispatchResult ioctl(uint32_t code,
                         const std::vector<uint8_t>& input);

  private:
    DriverSession() = default;
    DispatchResult dispatch_simple_major(uint8_t major, uint8_t minor = 0,
                                         const std::vector<uint8_t>& input = {},
                                         size_t max_out = 4096);
    std::optional<LoadedDriver> driver_;
    void* object_ = nullptr;            // genuine DRIVER_OBJECT (owned)
    void* driver_extension_ = nullptr;  // genuine DRIVER_EXTENSION (owned)
    void* device_object_ = nullptr;     // active DEVICE_OBJECT
    bool owns_device_object_ = false;
    void* dispatch_ = nullptr;          // MajorFunction[DEVICE_CONTROL]
    void* major_functions_[28] = {};
    void* kmdf_ioctl_ = nullptr;        // KMDF EvtIoDeviceControl callback
    void* kmdf_queue_ = nullptr;        // KMDF WDFQUEUE handle
    IUsbBackend* usb_backend_ = nullptr;
    bool genuine_ = false;              // genuine NT layouts in use
};

}  // namespace longene
