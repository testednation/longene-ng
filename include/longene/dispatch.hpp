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
    // Load + DriverEntry. Plain error on failure.
    static std::optional<DriverSession> start(
        const std::vector<uint8_t>& sys_bytes, std::string& error);
    DriverSession(DriverSession&&) noexcept;
    DriverSession& operator=(DriverSession&&) = delete;
    DriverSession(const DriverSession&) = delete;
    DriverSession& operator=(const DriverSession&) = delete;
    ~DriverSession();

    bool has_dispatch() const { return dispatch_ != nullptr; }
    DispatchResult ioctl(uint32_t code,
                         const std::vector<uint8_t>& input);

  private:
    DriverSession() = default;
    std::optional<LoadedDriver> driver_;
    void* object_ = nullptr;    // LONGENE_DRIVER_OBJECT (owned)
    void* dispatch_ = nullptr;  // MajorFunction[DEVICE_CONTROL]
    bool genuine_ = false;      // genuine NT layouts in use
    public:
    bool genuine_layout() const { return genuine_; }
    private:
};

}  // namespace longene
