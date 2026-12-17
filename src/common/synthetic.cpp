#include "longene/synthetic.hpp"
#include "longene/memory.hpp"

namespace longene::synthetic {

NtStatus DongleDriver::dispatch(Irp& irp) {
    switch (irp.major) {
        case IrpMajor::Pnp: {
            auto minor = static_cast<PnpMinor>(irp.minor);
            if (minor == PnpMinor::StartDevice) started_ = true;
            if (minor == PnpMinor::RemoveDevice ||
                minor == PnpMinor::SurpriseRemoval) started_ = false;
            return NtStatus::Success;
        }
        case IrpMajor::Create:
        case IrpMajor::Close:
        case IrpMajor::Cleanup:
            return started_ ? NtStatus::Success : NtStatus::DeviceRemoved;
        case IrpMajor::DeviceControl: {
            if (!started_) return NtStatus::DeviceRemoved;
            ++ioctls_seen_;
            if (irp.ioctl_code == kIoctlGetSerial) {
                irp.output.assign(serial_.begin(), serial_.end());
                return NtStatus::Success;
            }
            if (irp.ioctl_code == kIoctlEchoDirect) {
                if (!irp.mdl) return NtStatus::InvalidParameter;
                auto view = irp.mdl->map();
                irp.output.assign(view.begin(), view.end());
                return NtStatus::Success;
            }
            if (irp.ioctl_code == kIoctlEcho) {
                irp.output = irp.input;  // round-trip proof of transport
                return NtStatus::Success;
            }
            return NtStatus::InvalidDeviceRequest;
        }
        default:
            return NtStatus::NotSupported;
    }
}

}  // namespace longene::synthetic
