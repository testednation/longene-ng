#include "longene/dispatch.hpp"
#include "longene/urb.hpp"
#include "../../headers/longene/driver_abi.h"
#include <algorithm>
#include <cstring>

namespace longene {

DriverSession::DriverSession(DriverSession&& other) noexcept
    : driver_(std::move(other.driver_)),
      object_(other.object_),
      driver_extension_(other.driver_extension_),
      device_object_(other.device_object_),
      owns_device_object_(other.owns_device_object_),
      dispatch_(other.dispatch_),
      kmdf_ioctl_(other.kmdf_ioctl_),
      kmdf_queue_(other.kmdf_queue_),
      usb_backend_(other.usb_backend_),
      genuine_(other.genuine_) {
    std::memcpy(major_functions_, other.major_functions_,
                sizeof(major_functions_));
    other.object_ = nullptr;
    other.driver_extension_ = nullptr;
    other.device_object_ = nullptr;
    other.owns_device_object_ = false;
    other.dispatch_ = nullptr;
    other.kmdf_ioctl_ = nullptr;
    other.kmdf_queue_ = nullptr;
    other.usb_backend_ = nullptr;
    std::memset(other.major_functions_, 0, sizeof(other.major_functions_));
}

DriverSession::~DriverSession() {
    if (usb_backend_ && get_runtime_usb_backend() == usb_backend_)
        set_runtime_usb_backend(nullptr);
    if (owns_device_object_)
        delete[] static_cast<uint8_t*>(device_object_);
    delete[] static_cast<uint8_t*>(driver_extension_);
    delete[] static_cast<uint8_t*>(object_);
}

void DriverSession::attach_usb_backend(IUsbBackend* backend) {
    usb_backend_ = backend;
    set_runtime_usb_backend(backend);
}

std::optional<DriverSession> DriverSession::start(
    const std::vector<uint8_t>& sys_bytes, std::string& error,
    IUsbBackend* usb_backend) {
    DriverSession session;
    reset_runtime_driver_state();
    if (usb_backend) session.attach_usb_backend(usb_backend);

    auto shims = ShimRegistry::with_builtins();
    auto loaded = LoadedDriver::load(sys_bytes, shims, error);
    if (!loaded) return std::nullopt;
    session.driver_.emplace(std::move(*loaded));

    // Genuine x64 DRIVER_OBJECT (0x150 bytes) + DRIVER_EXTENSION (0x40 bytes).
    // The simplified LONGENE_DRIVER_OBJECT overlaps the start for synthetic drivers.
    auto* drv_bytes = new uint8_t[LONGENE_NT_DRIVER_OBJECT_SIZE]();
    auto* ext_bytes = new uint8_t[LONGENE_NT_DRIVER_EXTENSION_SIZE]();
    uint16_t drv_type = LONGENE_NT_DRIVER_TYPE;
    uint16_t drv_size = LONGENE_NT_DRIVER_OBJECT_SIZE;
    std::memcpy(drv_bytes + 0, &drv_type, 2);
    std::memcpy(drv_bytes + 2, &drv_size, 2);
    std::memcpy(drv_bytes + LONGENE_NT_DRIVER_OBJECT_EXTENSION_OFFSET,
                &ext_bytes, sizeof(void*));
    std::memcpy(ext_bytes + 0, &drv_bytes, sizeof(void*));  // DriverExtension->DriverObject

    session.object_ = drv_bytes;
    session.driver_extension_ = ext_bytes;

    auto status = session.driver_->call_driver_entry(
        drv_bytes, u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Longene");
    if (!status) {
        error = "this driver cannot be started on this computer "
                "(wrong architecture?)";
        return std::nullopt;
    }
    if (*status != 0) {
        error = "the driver refused to start";
        return std::nullopt;
    }

    // Collect genuine MajorFunction table (offset 0x70) and simplified fallback.
    auto* simp = reinterpret_cast<LONGENE_DRIVER_OBJECT*>(drv_bytes);
    bool any_genuine = false;
    for (int i = 0; i < 28; ++i) {
        void* fn = nullptr;
        std::memcpy(&fn,
                    drv_bytes + LONGENE_NT_DRIVER_OBJECT_MAJOR_FUNCTION_OFFSET +
                        static_cast<size_t>(i) * sizeof(void*),
                    sizeof(void*));
        if (fn) {
            session.major_functions_[i] = fn;
            any_genuine = true;
        }
    }
    session.genuine_ = any_genuine;
    if (any_genuine) {
        if (simp->magic_out == LONGENE_DRIVER_MAGIC &&
            session.major_functions_[LONGENE_IRP_MJ_CREATE] ==
                session.major_functions_[LONGENE_IRP_MJ_DEVICE_CONTROL]) {
            session.major_functions_[LONGENE_IRP_MJ_CREATE] = nullptr;
        }
        session.dispatch_ =
            session.major_functions_[LONGENE_IRP_MJ_DEVICE_CONTROL];
    } else {
        session.dispatch_ = simp->MajorFunction[LONGENE_IRP_MJ_DEVICE_CONTROL];
        session.major_functions_[LONGENE_IRP_MJ_DEVICE_CONTROL] =
            session.dispatch_;
    }

    // Check if the driver registered a WDM AddDevice or KMDF EvtDriverDeviceAdd.
#if defined(__x86_64__)
    void* add_device = nullptr;
    std::memcpy(&add_device,
                ext_bytes + LONGENE_NT_DRIVER_EXTENSION_ADD_DEVICE_OFFSET, 8);
    if (add_device && !get_runtime_last_device()) {
        // Synthesize a PDO for AddDevice(DriverObject, PhysicalDeviceObject).
        auto* pdo = new uint8_t[LONGENE_NT_DEVICE_OBJECT_SIZE]();
        uint16_t dev_type = LONGENE_NT_DEVICE_TYPE;
        uint16_t dev_size = LONGENE_NT_DEVICE_OBJECT_SIZE;
        std::memcpy(pdo + 0, &dev_type, 2);
        std::memcpy(pdo + 2, &dev_size, 2);
        pdo[LONGENE_NT_DEVICE_OBJECT_STACKSIZE_OFFSET] = 1;
        using AddDeviceFn = __attribute__((ms_abi)) int32_t (*)(void*, void*);
        reinterpret_cast<AddDeviceFn>(add_device)(drv_bytes, pdo);
        delete[] pdo;
    }
    if (void* kmdf_add = get_registered_kmdf_device_add_callback()) {
        if (!get_registered_kmdf_ioctl_callback()) {
            uint8_t dummy_init[64] = {};
            using KmdfAddFn = __attribute__((ms_abi)) int32_t (*)(void*, void*);
            reinterpret_cast<KmdfAddFn>(kmdf_add)(
                get_registered_kmdf_driver_handle(), dummy_init);
        }
    }
#endif

    session.kmdf_ioctl_ = get_registered_kmdf_ioctl_callback();
    session.kmdf_queue_ = get_registered_kmdf_queue_handle();

    // Use the DEVICE_OBJECT created by IoCreateDevice if available; otherwise
    // create a minimal genuine DEVICE_OBJECT so dispatch never receives nullptr.
    if (void* created = get_runtime_last_device()) {
        session.device_object_ = created;
        session.owns_device_object_ = false;
    } else {
        auto* dev = new uint8_t[LONGENE_NT_DEVICE_OBJECT_SIZE]();
        uint16_t dev_type = LONGENE_NT_DEVICE_TYPE;
        uint16_t dev_size = LONGENE_NT_DEVICE_OBJECT_SIZE;
        std::memcpy(dev + 0, &dev_type, 2);
        std::memcpy(dev + 2, &dev_size, 2);
        std::memcpy(dev + LONGENE_NT_DEVICE_OBJECT_DRIVER_OFFSET, &drv_bytes,
                    sizeof(void*));
        dev[LONGENE_NT_DEVICE_OBJECT_STACKSIZE_OFFSET] = 1;
        session.device_object_ = dev;
        session.owns_device_object_ = true;
    }

    return session;
}

DispatchResult DriverSession::dispatch_simple_major(
    uint8_t major, uint8_t minor, const std::vector<uint8_t>& input,
    size_t max_out) {
    DispatchResult result;
    void* fn = (major < 28) ? major_functions_[major] : nullptr;
    if (!fn) {
        // Drivers that only implement DeviceControl still accept Open/Close.
        if (major == LONGENE_IRP_MJ_CREATE || major == LONGENE_IRP_MJ_CLOSE ||
            major == LONGENE_IRP_MJ_PNP) {
            result.status = NtStatus::Success;
            return result;
        }
        result.message = "the driver does not implement that operation";
        return result;
    }
#if defined(__x86_64__)
    std::vector<uint8_t> buffer(std::max<size_t>({input.size(), max_out, 64}));
    if (!input.empty())
        std::memcpy(buffer.data(), input.data(), input.size());
    std::vector<uint8_t> irp_bytes(LONGENE_NT_IRP_SIZE + LONGENE_NT_STACK_SIZE, 0);
    uint8_t* irp = irp_bytes.data();
    uint8_t* stack = irp + LONGENE_NT_IRP_SIZE;
    uint16_t type = LONGENE_NT_IRP_TYPE;
    uint16_t sz = LONGENE_NT_IRP_SIZE;
    std::memcpy(irp + 0, &type, 2);
    std::memcpy(irp + 2, &sz, 2);
    uint8_t* buf_ptr = buffer.data();
    std::memcpy(irp + LONGENE_NT_IRP_SYSTEM_BUFFER_OFFSET, &buf_ptr, 8);
    std::memcpy(irp + LONGENE_NT_IRP_USER_BUFFER_OFFSET, &buf_ptr, 8);
    std::memcpy(irp + LONGENE_NT_IRP_CURRENT_STACK_OFFSET, &stack, 8);
    irp[LONGENE_NT_IRP_STACK_COUNT_OFFSET] = 1;
    irp[LONGENE_NT_IRP_CURRENT_LOC_OFFSET] = 1;
    stack[LONGENE_NT_STACK_MAJOR_OFFSET] = major;
    stack[LONGENE_NT_STACK_MINOR_OFFSET] = minor;
    uint32_t len = static_cast<uint32_t>(
        major == LONGENE_IRP_MJ_WRITE ? input.size() : max_out);
    std::memcpy(stack + LONGENE_NT_STACK_OUTPUT_LENGTH_OFFSET, &len, 4);
    std::memcpy(stack + LONGENE_NT_STACK_DEVICE_OBJECT_OFFSET, &device_object_, 8);

    using DispatchFn = __attribute__((ms_abi)) int32_t (*)(void*, void*);
    int32_t status = reinterpret_cast<DispatchFn>(fn)(device_object_, irp);
    result.status = static_cast<NtStatus>(status);
    uint64_t info = 0;
    std::memcpy(&info, irp + LONGENE_NT_IRP_IO_STATUS_OFFSET + 8, 8);
    if (status == 0 && major == LONGENE_IRP_MJ_READ) {
        size_t bytes = std::min<size_t>(static_cast<size_t>(info), buffer.size());
        result.output.assign(buffer.begin(), buffer.begin() + bytes);
    } else if (status != 0) {
        result.message = "the driver answered with an error";
    }
#else
    (void)minor;
    (void)input;
    (void)max_out;
    result.message = "driver dispatch needs an x86_64 host";
#endif
    return result;
}

DispatchResult DriverSession::create() {
    return dispatch_simple_major(LONGENE_IRP_MJ_CREATE);
}
DispatchResult DriverSession::close() {
    return dispatch_simple_major(LONGENE_IRP_MJ_CLOSE);
}
DispatchResult DriverSession::read(size_t max_bytes) {
    return dispatch_simple_major(LONGENE_IRP_MJ_READ, 0, {}, max_bytes);
}
DispatchResult DriverSession::write(const std::vector<uint8_t>& data) {
    return dispatch_simple_major(LONGENE_IRP_MJ_WRITE, 0, data, 0);
}
DispatchResult DriverSession::pnp_start() {
    return dispatch_simple_major(LONGENE_IRP_MJ_PNP, LONGENE_IRP_MN_START_DEVICE);
}

DispatchResult DriverSession::ioctl(uint32_t code,
                                    const std::vector<uint8_t>& input) {
    DispatchResult result;
#if defined(__x86_64__)
    // KMDF path: invoke EvtIoDeviceControl(Queue, Request, OutLen, InLen, Code).
    if (!dispatch_ && kmdf_ioctl_) {
        std::vector<uint8_t> in_copy = input;
        std::vector<uint8_t> out_buf(std::max<size_t>(input.size(), 4096), 0);
        ActiveKmdfIo io;
        io.ioctl_code = code;
        io.input = &in_copy;
        io.output = &out_buf;
        set_active_kmdf_io(&io);
        using KmdfIoctlFn = __attribute__((ms_abi)) void (*)(
            void*, void*, size_t, size_t, uint32_t);
        reinterpret_cast<KmdfIoctlFn>(kmdf_ioctl_)(
            kmdf_queue_, reinterpret_cast<void*>(0x5001), out_buf.size(),
            in_copy.size(), code);
        set_active_kmdf_io(nullptr);
        result.status = static_cast<NtStatus>(io.completion_status);
        if (io.completed && io.completion_status == 0) {
            size_t bytes = std::min<size_t>(io.completion_info, out_buf.size());
            result.output.assign(out_buf.begin(), out_buf.begin() + bytes);
        } else if (!io.completed) {
            result.status = NtStatus::Pending;
            result.message = "the KMDF driver left the request pending";
        } else {
            result.message = "the KMDF driver answered with an error";
        }
        return result;
    }

    if (!dispatch_) {
        result.message =
            "the driver started but did not register a request "
            "handler, so it cannot answer device requests yet";
        return result;
    }

    const uint32_t method = code & 0x3u;
    std::vector<uint8_t> buffer(std::max<size_t>(input.size(), 4096), 0);
    std::vector<uint8_t> direct_out(4096, 0);
    if (!input.empty())
        std::memcpy(buffer.data(), input.data(), input.size());
    using DispatchFn = __attribute__((ms_abi)) int32_t (*)(void*, void*);
    auto dispatch_fn = reinterpret_cast<DispatchFn>(dispatch_);

    if (genuine_) {
        std::vector<uint8_t> irp_bytes(LONGENE_NT_IRP_SIZE +
                                       LONGENE_NT_STACK_SIZE, 0);
        uint8_t* irp = irp_bytes.data();
        uint8_t* stack = irp + LONGENE_NT_IRP_SIZE;
        uint16_t type = LONGENE_NT_IRP_TYPE;
        uint16_t sz = LONGENE_NT_IRP_SIZE;
        std::memcpy(irp + 0, &type, 2);
        std::memcpy(irp + 2, &sz, 2);
        irp[LONGENE_NT_IRP_STACK_COUNT_OFFSET] = 1;
        irp[LONGENE_NT_IRP_CURRENT_LOC_OFFSET] = 1;
        std::memcpy(irp + LONGENE_NT_IRP_CURRENT_STACK_OFFSET, &stack, 8);

        LONGENE_MDL direct_mdl{};
        uint8_t* sys_buf = buffer.data();
        uint8_t* out_target = buffer.data();
        size_t out_capacity = buffer.size();

        if (method == LONGENE_METHOD_BUFFERED) {
            std::memcpy(irp + LONGENE_NT_IRP_SYSTEM_BUFFER_OFFSET, &sys_buf, 8);
        } else if (method == LONGENE_METHOD_IN_DIRECT ||
                   method == LONGENE_METHOD_OUT_DIRECT) {
            std::memcpy(irp + LONGENE_NT_IRP_SYSTEM_BUFFER_OFFSET, &sys_buf, 8);
            direct_mdl.Size = static_cast<int16_t>(sizeof(LONGENE_MDL));
            direct_mdl.MdlFlags = 0x0001;
            direct_mdl.MappedSystemVa = direct_out.data();
            direct_mdl.StartVa = reinterpret_cast<void*>(
                reinterpret_cast<uintptr_t>(direct_out.data()) & ~0xfffULL);
            direct_mdl.ByteOffset = static_cast<uint32_t>(
                reinterpret_cast<uintptr_t>(direct_out.data()) & 0xfffULL);
            direct_mdl.ByteCount = static_cast<uint32_t>(direct_out.size());
            void* mdl_ptr = &direct_mdl;
            std::memcpy(irp + LONGENE_NT_IRP_MDL_OFFSET, &mdl_ptr, 8);
            out_target = direct_out.data();
            out_capacity = direct_out.size();
        } else {
            // METHOD_NEITHER: Type3InputBuffer + UserBuffer.
            uint8_t* user_out = direct_out.data();
            std::memcpy(irp + LONGENE_NT_IRP_USER_BUFFER_OFFSET, &user_out, 8);
            std::memcpy(stack + LONGENE_NT_STACK_TYPE3_INPUT_OFFSET, &sys_buf, 8);
            out_target = direct_out.data();
            out_capacity = direct_out.size();
        }

        stack[LONGENE_NT_STACK_MAJOR_OFFSET] = LONGENE_IRP_MJ_DEVICE_CONTROL;
        uint32_t out_len = static_cast<uint32_t>(out_capacity);
        uint32_t in_len = static_cast<uint32_t>(input.size());
        std::memcpy(stack + LONGENE_NT_STACK_OUTPUT_LENGTH_OFFSET, &out_len, 4);
        std::memcpy(stack + LONGENE_NT_STACK_INPUT_LENGTH_OFFSET, &in_len, 4);
        std::memcpy(stack + LONGENE_NT_STACK_IOCTL_CODE_OFFSET, &code, 4);
        std::memcpy(stack + LONGENE_NT_STACK_DEVICE_OBJECT_OFFSET,
                    &device_object_, 8);

        int32_t status = dispatch_fn(device_object_, irp);
        result.status = static_cast<NtStatus>(status);
        uint64_t info = 0;
        std::memcpy(&info, irp + LONGENE_NT_IRP_IO_STATUS_OFFSET + 8, 8);
        if (status == 0) {
            size_t bytes =
                std::min<size_t>(static_cast<size_t>(info), out_capacity);
            result.output.assign(out_target, out_target + bytes);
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
    int32_t status = dispatch_fn(device_object_, &irp);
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
