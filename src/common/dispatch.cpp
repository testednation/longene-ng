#include "longene/dispatch.hpp"
#include "../../headers/longene/driver_abi.h"
#include <cstring>

namespace longene {

DriverSession::DriverSession(DriverSession&& other) noexcept
    : driver_(std::move(other.driver_)),
      object_(other.object_),
      dispatch_(other.dispatch_),
      genuine_(other.genuine_) {
    other.object_ = nullptr;
    other.dispatch_ = nullptr;
}

DriverSession::~DriverSession() {
    delete[] static_cast<uint8_t*>(object_);
}

std::optional<DriverSession> DriverSession::start(
    const std::vector<uint8_t>& sys_bytes, std::string& error) {
    DriverSession session;
    auto shims = ShimRegistry::with_builtins();
    auto loaded = LoadedDriver::load(sys_bytes, shims, error);
    if (!loaded) return std::nullopt;
    session.driver_.emplace(std::move(*loaded));
    // Genuine-sized DRIVER_OBJECT (MajorFunction at 0x70); the
    // simplified view overlaps its start for synthetic drivers.
    auto* object = reinterpret_cast<LONGENE_DRIVER_OBJECT*>(
        new uint8_t[LONGENE_NT_DRIVER_OBJECT_MAJOR_FUNCTION_OFFSET +
                    28 * sizeof(void*)]());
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
    // Prefer the genuine MajorFunction slot; fall back to the
    // simplified slot for older synthetic drivers.
    void* genuine = *reinterpret_cast<void**>(
        reinterpret_cast<uint8_t*>(object) +
        LONGENE_NT_DRIVER_OBJECT_MAJOR_FUNCTION_OFFSET +
        LONGENE_IRP_MJ_DEVICE_CONTROL * sizeof(void*));
    session.dispatch_ =
        genuine ? genuine
                : object->MajorFunction[LONGENE_IRP_MJ_DEVICE_CONTROL];
    session.genuine_ = genuine != nullptr;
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
    using DispatchFn = __attribute__((ms_abi)) int32_t (*)(void*, void*);
    auto dispatch_fn = reinterpret_cast<DispatchFn>(dispatch_);
    if (genuine_) {
        // Genuine IRP + IO_STACK_LOCATION, buffered IOCTL.
        std::vector<uint8_t> irp_bytes(LONGENE_NT_IRP_SIZE +
                                       LONGENE_NT_STACK_SIZE, 0);
        uint8_t* irp = irp_bytes.data();
        uint8_t* stack = irp + LONGENE_NT_IRP_SIZE;
        *reinterpret_cast<uint16_t*>(irp) = LONGENE_NT_IRP_TYPE;
        *reinterpret_cast<uint16_t*>(irp + 2) = LONGENE_NT_IRP_SIZE;
        *reinterpret_cast<uint8_t**>(
            irp + LONGENE_NT_IRP_SYSTEM_BUFFER_OFFSET) = buffer.data();
        *reinterpret_cast<uint8_t**>(
            irp + LONGENE_NT_IRP_CURRENT_STACK_OFFSET) = stack;
        stack[0] = LONGENE_IRP_MJ_DEVICE_CONTROL;
        *reinterpret_cast<uint32_t*>(
            stack + LONGENE_NT_STACK_OUTPUT_LENGTH_OFFSET) =
            static_cast<uint32_t>(buffer.size());
        *reinterpret_cast<uint32_t*>(
            stack + LONGENE_NT_STACK_INPUT_LENGTH_OFFSET) =
            static_cast<uint32_t>(input.size());
        *reinterpret_cast<uint32_t*>(
            stack + LONGENE_NT_STACK_IOCTL_CODE_OFFSET) = code;
        int32_t status = dispatch_fn(nullptr, irp);
        result.status = static_cast<NtStatus>(status);
        uint64_t info = *reinterpret_cast<uint64_t*>(
            irp + LONGENE_NT_IRP_IO_STATUS_OFFSET + 8);
        if (status == 0) {
            size_t bytes = std::min<size_t>(
                static_cast<size_t>(info), buffer.size());
            result.output.assign(buffer.begin(), buffer.begin() + bytes);
        } else {
            result.message = "the driver answered with an error";
        }
        return result;
    }
    LONGENE_IRP irp{};
    irp.ioctl_code = code;
    irp.input_length = static_cast<uint32_t>(input.size());
    irp.output_length = static_cast<uint32_t>(buffer.size());
    irp.buffer = buffer.data();
    int32_t status = dispatch_fn(nullptr, &irp);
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
