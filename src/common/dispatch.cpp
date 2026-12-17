#include "longene/dispatch.hpp"
#include "../../headers/longene/driver_abi.h"
#include <cstring>

namespace longene {

DriverSession::DriverSession(DriverSession&& other) noexcept
    : driver_(std::move(other.driver_)),
      object_(other.object_),
      dispatch_(other.dispatch_) {
    other.object_ = nullptr;
    other.dispatch_ = nullptr;
}

DriverSession::~DriverSession() {
    delete static_cast<LONGENE_DRIVER_OBJECT*>(object_);
}

std::optional<DriverSession> DriverSession::start(
    const std::vector<uint8_t>& sys_bytes, std::string& error) {
    DriverSession session;
    auto shims = ShimRegistry::with_builtins();
    auto loaded = LoadedDriver::load(sys_bytes, shims, error);
    if (!loaded) return std::nullopt;
    session.driver_.emplace(std::move(*loaded));
    auto* object = new LONGENE_DRIVER_OBJECT{};
    session.object_ = object;
    auto status = session.driver_->call_driver_entry(
        object, u"\\Registry\\Machine\\Longene");
    if (!status) {
        error = "this driver cannot be started on this computer "
                "(wrong architecture?)";
        return std::nullopt;
    }
    if (*status != 0) {
        error = "the driver refused to start";
        return std::nullopt;
    }
    session.dispatch_ =
        object->MajorFunction[LONGENE_IRP_MJ_DEVICE_CONTROL];
    return session;
}

DispatchResult DriverSession::ioctl(uint32_t code,
                                    const std::vector<uint8_t>& input) {
    DispatchResult result;
    if (!dispatch_) {
        result.message =
            "the driver started but did not register a request "
            "handler, so it cannot answer device requests yet";
        return result;
    }
#if defined(__x86_64__)
    // Buffered IOCTL: one buffer carries input in, output out.
    std::vector<uint8_t> buffer(std::max<size_t>(input.size(), 4096));
    if (!input.empty())
        std::memcpy(buffer.data(), input.data(), input.size());
    LONGENE_IRP irp{};
    irp.ioctl_code = code;
    irp.input_length = static_cast<uint32_t>(input.size());
    irp.output_length = static_cast<uint32_t>(buffer.size());
    irp.buffer = buffer.data();
    using Dispatch = __attribute__((ms_abi)) int32_t (*)(void*, void*);
    auto dispatch = reinterpret_cast<Dispatch>(dispatch_);
    int32_t status = dispatch(nullptr, &irp);
    result.status = static_cast<NtStatus>(status);
    if (status == 0) {
        size_t bytes = std::min<size_t>(irp.information, buffer.size());
        result.output.assign(buffer.begin(), buffer.begin() + bytes);
    } else {
        result.message = "the driver answered with an error";
    }
#else
    (void)code;
    (void)input;
    result.message = "driver dispatch needs an x86_64 host";
#endif
    return result;
}

}  // namespace longene
