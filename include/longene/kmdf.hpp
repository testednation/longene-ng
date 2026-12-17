#pragma once
// M4 (started early): KMDF shim model. Most modern vendor drivers
// are KMDF: they call WdfDriverCreate, register EvtDeviceAdd, create
// queues, and complete requests. This models that object graph so
// hosted KMDF drivers have somewhere real to land; the WDFLDR
// function-table binding is the next step and is called out honestly
// in docs/ROADMAP.md.
#include "longene/irp.hpp"
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace longene {

struct KmdfRequest {
    uint32_t ioctl_code = 0;
    std::vector<uint8_t> input;
    std::vector<uint8_t> output;
    NtStatus status = NtStatus::Pending;
    size_t bytes_returned = 0;
    bool completed = false;
    void complete(NtStatus s, size_t bytes = 0) {
        status = s;
        bytes_returned = bytes;
        completed = true;
    }
};

struct KmdfDevice;
struct KmdfQueue {
    KmdfDevice* device = nullptr;
    bool is_default = false;
    bool parallel_dispatch = false;
    // EvtIoDeviceControl equivalent.
    std::function<void(KmdfQueue&, KmdfRequest&)> on_ioctl;
    std::vector<std::unique_ptr<KmdfRequest>> pending;

    // Deliver a request: dispatched immediately if a handler is set,
    // otherwise queued (sequential dispatch semantics).
    NtStatus deliver(std::unique_ptr<KmdfRequest> request);
};

struct KmdfDevice {
    std::string name;
    std::vector<std::unique_ptr<KmdfQueue>> queues;
    KmdfQueue* default_queue = nullptr;
    KmdfQueue* create_queue(bool is_default, bool parallel);
};

struct KmdfDriver {
    std::string name;
    // EvtDriverDeviceAdd equivalent.
    std::function<NtStatus(KmdfDriver&, KmdfDevice&)> on_device_add;
    std::vector<std::unique_ptr<KmdfDevice>> devices;

    // PnP arrival: create the device, run EvtDeviceAdd.
    NtStatus add_device(const std::string& name);
};

}  // namespace longene
