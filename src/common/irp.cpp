#include "longene/irp.hpp"
#include "longene/memory.hpp"
#include <future>

namespace longene {

Irp::Irp() = default;
Irp::~Irp() = default;

const char* status_name(NtStatus s) {
    switch (s) {
        case NtStatus::Success: return "STATUS_SUCCESS";
        case NtStatus::Pending: return "STATUS_PENDING";
        case NtStatus::Cancelled: return "STATUS_CANCELLED";
        case NtStatus::DeviceRemoved: return "STATUS_DEVICE_REMOVED";
        case NtStatus::InvalidParameter: return "STATUS_INVALID_PARAMETER";
        case NtStatus::InvalidDeviceRequest: return "STATUS_INVALID_DEVICE_REQUEST";
        case NtStatus::NotSupported: return "STATUS_NOT_SUPPORTED";
        case NtStatus::Timeout: return "STATUS_TIMEOUT";
        case NtStatus::BufferTooSmall: return "STATUS_BUFFER_TOO_SMALL";
        case NtStatus::InvalidHandle: return "STATUS_INVALID_HANDLE";
        case NtStatus::ObjectNameNotFound: return "STATUS_OBJECT_NAME_NOT_FOUND";
        case NtStatus::ObjectNameCollision: return "STATUS_OBJECT_NAME_COLLISION";
        case NtStatus::InsufficientResources: return "STATUS_INSUFFICIENT_RESOURCES";
        case NtStatus::AccessViolation: return "STATUS_ACCESS_VIOLATION";
        case NtStatus::DeviceNotConnected: return "STATUS_DEVICE_NOT_CONNECTED";
    }
    return "STATUS_UNKNOWN";
}

std::string status_explain(NtStatus s) {
    switch (s) {
        case NtStatus::Success: return "it worked";
        case NtStatus::Pending: return "still working on it";
        case NtStatus::Cancelled: return "the request was cancelled";
        case NtStatus::DeviceRemoved:
            return "the device was unplugged or removed -- plug it back in and retry";
        case NtStatus::InvalidParameter:
            return "the program sent something the driver did not understand";
        case NtStatus::InvalidDeviceRequest:
            return "this device does not support that request";
        case NtStatus::NotSupported: return "this feature is not supported yet";
        case NtStatus::Timeout:
            return "the device did not answer in time -- check the cable/hub and retry";
        case NtStatus::DeviceNotConnected:
            return "the device is not connected -- plug it in and retry";
        case NtStatus::BufferTooSmall:
            return "the reply did not fit; the program needs a bigger buffer";
        case NtStatus::InvalidHandle:
            return "that device handle is no longer valid -- reopen the device";
        case NtStatus::ObjectNameNotFound:
            return "that device could not be found -- is it plugged in?";
        case NtStatus::ObjectNameCollision:
            return "something with that name already exists";
        case NtStatus::InsufficientResources:
            return "not enough memory/resources -- close something and retry";
        case NtStatus::AccessViolation:
            return "the driver tried to touch memory it should not -- it was stopped safely";
    }
    return "unknown error";
}

void IrpEngine::attach(const std::string& path, std::shared_ptr<Driver> driver) {
    if (auto* e = find(path)) { e->driver = std::move(driver); return; }
    devices_.push_back({path, Entry{std::move(driver), DeviceState::Absent}});
}

IrpEngine::Entry* IrpEngine::find(const std::string& path) {
    for (auto& [p, e] : devices_) if (p == path) return &e;
    return nullptr;
}
const IrpEngine::Entry* IrpEngine::find(const std::string& path) const {
    for (const auto& [p, e] : devices_) if (p == path) return &e;
    return nullptr;
}

DeviceState IrpEngine::state(const std::string& path) const {
    const auto* e = find(path);
    return e ? e->state : DeviceState::Absent;
}

NtStatus IrpEngine::pnp(const std::string& path, PnpMinor minor) {
    auto* e = find(path);
    if (!e || !e->driver) return NtStatus::DeviceRemoved;
    Irp irp;
    irp.major = IrpMajor::Pnp;
    irp.minor = static_cast<uint8_t>(minor);
    NtStatus st = e->driver->dispatch(irp);
    e->driver->on_pnp(minor);
    switch (minor) {
        case PnpMinor::StartDevice:
            if (st == NtStatus::Success) e->state = DeviceState::Started;
            break;
        case PnpMinor::QueryRemove: e->state = DeviceState::Removing; break;
        case PnpMinor::RemoveDevice:
        case PnpMinor::SurpriseRemoval: e->state = DeviceState::Removed; break;
        case PnpMinor::QueryCapabilities: break;
    }
    return st;
}

NtStatus IrpEngine::dispatch(const std::string& path, Irp& irp,
                             std::chrono::milliseconds timeout) {
    auto* e = find(path);
    if (!e || !e->driver || e->state != DeviceState::Started) {
        irp.status = NtStatus::DeviceRemoved;
        return irp.status;
    }
    // Run the driver on a worker so a hung driver cannot hang the caller.
    // (M2: the worker becomes the sandboxed driver-host process, which can
    // also be killed and restarted; a thread here can only be abandoned.)
    auto driver = e->driver;
    auto future = std::async(std::launch::async, [driver, &irp] {
        return driver->dispatch(irp);
    });
    if (future.wait_for(timeout) != std::future_status::ready) {
        irp.cancelled = true;
        irp.status = NtStatus::Timeout;
        return irp.status;
    }
    irp.status = future.get();
    if (irp.output.size() > irp.output_capacity && irp.output_capacity > 0) {
        irp.output.resize(irp.output_capacity);
        irp.status = NtStatus::BufferTooSmall;
    }
    irp.bytes_returned = irp.output.size();
    return irp.status;
}

NtStatus IrpEngine::device_io_control(const std::string& path, uint32_t code,
                                      const std::vector<uint8_t>& input,
                                      std::vector<uint8_t>& output,
                                      size_t output_capacity,
                                      std::chrono::milliseconds timeout) {
    Irp irp;
    irp.major = IrpMajor::DeviceControl;
    irp.ioctl_code = code;
    irp.input = input;  // buffered copy, never the caller's raw pointer
    irp.output_capacity = output_capacity;
    NtStatus st = dispatch(path, irp, timeout);
    output = irp.output;
    return st;
}

NtStatus IrpEngine::device_io_control_direct(const std::string& path, uint32_t code,
                                             const std::vector<uint8_t>& input,
                                             std::vector<uint8_t>& output,
                                             size_t output_capacity,
                                             std::chrono::milliseconds timeout) {
    Irp irp;
    irp.major = IrpMajor::DeviceControl;
    irp.ioctl_code = code;
    irp.mdl = Mdl::from_copy(input);  // copy, described by an MDL
    if (!irp.mdl) return NtStatus::InsufficientResources;
    irp.output_capacity = output_capacity;
    NtStatus st = dispatch(path, irp, timeout);
    output = irp.output;
    return st;
}

}  // namespace longene
