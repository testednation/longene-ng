#pragma once
// M2: PE loader for real .sys files. Maps the image, applies
// relocations, resolves imports against the shim registry (unknown
// imports get a safe stub that returns STATUS_NOT_SUPPORTED and is
// reported, never a crash), enforces W^X page protections, and can
// call DriverEntry with the Microsoft x64 ABI.
//
// Beginner translation: this is the part that takes a vendor's driver
// file and puts it into memory ready to run, connecting every
// "phone number" it asks for (imports) to our Linux-side equivalents
// (shims) -- and honestly listing the ones we do not have yet.
//
// Safety: every offset/RVA from the file is bounds-checked; the image
// is capped; no page is ever writable+executable. Calling DriverEntry
// runs vendor code in-process until the sandbox lands, so the CLI
// requires an explicit --call-entry flag and says so plainly.
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace longene {

class IUsbBackend;
struct KmdfDriver;

struct ImportRef {
    std::string dll;
    std::string name;  // empty for ordinal imports
    uint16_t ordinal = 0;
    bool resolved = false;
};

// Runtime bridge hooks shared between the built-in kernel shims and
// DriverSession so IofCallDriver (URB submission), IoCreateDevice, and
// WDFLDR/KMDF callbacks connect to real host state.
void set_runtime_usb_backend(IUsbBackend* backend);
IUsbBackend* get_runtime_usb_backend();
void* get_runtime_last_device();
void reset_runtime_driver_state();
KmdfDriver* get_runtime_kmdf_driver();

// Set the active KMDF request input/output buffers while dispatching a
// KMDF EvtIoDeviceControl callback.
struct ActiveKmdfIo {
    uint32_t ioctl_code = 0;
    std::vector<uint8_t>* input = nullptr;
    std::vector<uint8_t>* output = nullptr;
    int32_t completion_status = 0;
    size_t completion_info = 0;
    bool completed = false;
};
void set_active_kmdf_io(ActiveKmdfIo* io);
void* get_registered_kmdf_ioctl_callback();
void* get_registered_kmdf_device_add_callback();
void* get_registered_kmdf_queue_handle();
void* get_registered_kmdf_driver_handle();

// Case-insensitive registry of shim functions drivers can import,
// keyed by "dll!function" (e.g. "ntoskrnl.exe!ExAllocatePoolWithTag").
class ShimRegistry {
  public:
    void add(const std::string& dll, const std::string& name, void* address);
    void* find(const std::string& dll, const std::string& name) const;
    size_t size() const { return shims_.size(); }
    // Built-in ntoskrnl/hal/usbd/wdfldr shims backed by the M1 kernel core.
    static ShimRegistry with_builtins();

  private:
    std::unordered_map<std::string, void*> shims_;
};

class LoadedDriver {
  public:
    // Parse + map + relocate + resolve imports. Does NOT run any
    // driver code; call_driver_entry() is the explicit next step.
    static std::optional<LoadedDriver> load(const std::vector<uint8_t>& bytes,
                                            const ShimRegistry& shims,
                                            std::string& error);
    ~LoadedDriver();
    LoadedDriver(const LoadedDriver&) = delete;
    LoadedDriver& operator=(const LoadedDriver&) = delete;
    LoadedDriver(LoadedDriver&& other) noexcept;
    LoadedDriver& operator=(LoadedDriver&&) = delete;

    const std::vector<ImportRef>& imports() const { return imports_; }
    std::vector<ImportRef> unresolved() const;
    void* base() const { return base_; }
    uint32_t entry_rva() const { return entry_rva_; }
    uint16_t machine() const { return machine_; }
    size_t tls_callbacks() const { return tls_callbacks_.size(); }

    // Call DriverEntry(driver_object, &unicode_registry_path) with the MS x64
    // ABI. x64 images on an x86_64 host only; returns the NTSTATUS the
    // driver returned, or nullopt if calling is not possible here.
    std::optional<int32_t> call_driver_entry(void* driver_object,
                                             const char16_t* registry_path);

  private:
    LoadedDriver() = default;
    void* base_ = nullptr;
    size_t image_size_ = 0;
    void* stub_page_ = nullptr;
    size_t stub_page_size_ = 0;
    uint32_t entry_rva_ = 0;
    uint16_t machine_ = 0;
    bool is_pe32_plus_ = false;
    std::vector<ImportRef> imports_;
    std::vector<uint32_t> tls_callbacks_;  // RVAs
};

}  // namespace longene
