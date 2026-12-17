#include "longene/kmdf.hpp"

namespace longene {

NtStatus KmdfQueue::deliver(std::unique_ptr<KmdfRequest> request) {
    if (!on_ioctl) {
        pending.push_back(std::move(request));
        return NtStatus::Pending;
    }
    on_ioctl(*this, *request);
    if (!request->completed) {
        pending.push_back(std::move(request));
        return NtStatus::Pending;
    }
    return request->status;
}

KmdfQueue* KmdfDevice::create_queue(bool is_default, bool parallel) {
    auto queue = std::make_unique<KmdfQueue>();
    queue->device = this;
    queue->is_default = is_default;
    queue->parallel_dispatch = parallel;
    KmdfQueue* raw = queue.get();
    queues.push_back(std::move(queue));
    if (is_default) default_queue = raw;
    return raw;
}

NtStatus KmdfDriver::add_device(const std::string& name) {
    auto device = std::make_unique<KmdfDevice>();
    device->name = name;
    KmdfDevice* raw = device.get();
    devices.push_back(std::move(device));
    if (on_device_add) return on_device_add(*this, *raw);
    return NtStatus::Success;
}

}  // namespace longene
