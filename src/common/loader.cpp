#include "longene/loader.hpp"
#include "longene/irp.hpp"
#include "longene/kernel.hpp"
#include "longene/memory.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <memory>
#include <unordered_map>
#include <sys/mman.h>
#include <unistd.h>

namespace longene {
namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}
bool read_u16(const std::vector<uint8_t>& b, size_t off, uint16_t& out) {
    if (off + 2 > b.size()) return false;
    out = static_cast<uint16_t>(b[off] | (b[off + 1] << 8));
    return true;
}
bool read_u32(const std::vector<uint8_t>& b, size_t off, uint32_t& out) {
    if (off + 4 > b.size()) return false;
    std::memcpy(&out, b.data() + off, 4);
    return true;
}
bool read_u64(const std::vector<uint8_t>& b, size_t off, uint64_t& out) {
    if (off + 8 > b.size()) return false;
    std::memcpy(&out, b.data() + off, 8);
    return true;
}
constexpr size_t kMaxImageBytes = 256u * 1024 * 1024;
constexpr size_t kPage = 4096;

struct Section {
    std::string name;
    uint32_t virtual_size = 0;
    uint32_t virtual_address = 0;
    uint32_t raw_size = 0;
    uint32_t raw_ptr = 0;
    uint32_t characteristics = 0;
};

// ---- built-in shims (Microsoft x64 ABI: what driver code expects) ----
Pool& shim_pool() {
    static Pool pool(64u * 1024 * 1024);
    return pool;
}
extern "C" {
__attribute__((ms_abi)) void* shim_ExAllocatePoolWithTag(int type, size_t size,
                                                         uint32_t tag) {
    auto pool_type = type == 1 ? PoolType::Paged : PoolType::NonPagedNx;
    return shim_pool().allocate(pool_type, size, tag);
}
__attribute__((ms_abi)) void* shim_ExAllocatePool2(uint64_t flags, size_t size,
                                                   uint32_t tag) {
    (void)flags;
    return shim_pool().allocate(PoolType::NonPagedNx, size, tag);
}
__attribute__((ms_abi)) void shim_ExFreePool(void* ptr) { shim_pool().free(ptr); }
__attribute__((ms_abi)) void shim_ExFreePoolWithTag(void* ptr, uint32_t tag) {
    shim_pool().free(ptr, tag);
}
__attribute__((ms_abi)) int shim_DbgPrint(const char*, ...) { return 0; }
__attribute__((ms_abi)) void shim_RtlZeroMemory(void* dst, size_t len) {
    std::memset(dst, 0, len);
}
__attribute__((ms_abi)) void shim_RtlCopyMemory(void* dst, const void* src,
                                                size_t len) {
    std::memcpy(dst, src, len);
}
__attribute__((ms_abi)) int32_t shim_not_supported() {
    return static_cast<int32_t>(NtStatus::NotSupported);
}
// KeInitializeEvent/KeSetEvent/KeClearEvent backed by M1 events,
// keyed by the driver's KEVENT pointer.
std::unordered_map<void*, std::unique_ptr<kernel::KernelEvent>>& shim_events() {
    static std::unordered_map<void*, std::unique_ptr<kernel::KernelEvent>> events;
    return events;
}
__attribute__((ms_abi)) void shim_KeInitializeEvent(void* event, int type,
                                                    int state) {
    // EVENT_TYPE: 0 = Notification (manual reset), 1 = Synchronization.
    shim_events()[event] =
        std::make_unique<kernel::KernelEvent>(type == 0, state != 0);
}
__attribute__((ms_abi)) int32_t shim_KeSetEvent(void* event, int, int) {
    auto it = shim_events().find(event);
    if (it != shim_events().end()) it->second->set();
    return 0;
}
__attribute__((ms_abi)) void shim_KeClearEvent(void* event) {
    auto it = shim_events().find(event);
    if (it != shim_events().end()) it->second->reset();
}
// IoCreateDevice: allocate a zeroed device-object block the driver
// can use; the broker owns naming/claiming separately.
__attribute__((ms_abi)) int32_t shim_IoCreateDevice(void*, uint32_t ext_size,
                                                    void*, uint32_t, uint32_t,
                                                    int, void** out_device) {
    if (!out_device) return static_cast<int32_t>(NtStatus::InvalidParameter);
    *out_device = shim_pool().allocate(PoolType::NonPagedNx,
                                       512 + ext_size, 0x5645444c /*'LDEV'*/);
    return *out_device ? 0
                       : static_cast<int32_t>(NtStatus::InsufficientResources);
}
__attribute__((ms_abi)) void shim_IoDeleteDevice(void* device) {
    shim_pool().free(device);
}
__attribute__((ms_abi)) int32_t shim_IoCreateSymbolicLink(void*, void*) {
    return 0;  // broker records the friendly name; see plan/claiming
}
// KMDF shims: direct-import names plus WDFLDR function-table
// binding below, giving real handles backed by the KMDF model.
__attribute__((ms_abi)) int32_t shim_WdfDriverCreate(void*, void*, void*,
                                                     void** out_driver) {
    if (!out_driver) return static_cast<int32_t>(NtStatus::InvalidParameter);
    *out_driver = shim_pool().allocate(PoolType::NonPagedNx, 256,
                                       0x4644574c /*'LWDF'*/);
    return *out_driver ? 0
                       : static_cast<int32_t>(NtStatus::InsufficientResources);
}
__attribute__((ms_abi)) int32_t shim_WdfDeviceCreate(void** device_init,
                                                     void*, void** out_device) {
    (void)device_init;
    if (!out_device) return static_cast<int32_t>(NtStatus::InvalidParameter);
    *out_device = shim_pool().allocate(PoolType::NonPagedNx, 256,
                                       0x5644574c /*'LW DV'*/);
    return *out_device ? 0
                       : static_cast<int32_t>(NtStatus::InsufficientResources);
}
__attribute__((ms_abi)) int32_t shim_WdfIoQueueCreate(void*, void*, void*,
                                                      void** out_queue) {
    if (!out_queue) return static_cast<int32_t>(NtStatus::InvalidParameter);
    *out_queue = shim_pool().allocate(PoolType::NonPagedNx, 256,
                                      0x5144574c /*'LWDQ'*/);
    return *out_queue ? 0
                      : static_cast<int32_t>(NtStatus::InsufficientResources);
}
// WDFLDR function-table binding. Table indices are the public
// KMDF ABI (wdffuncenum anchors, KMDF 1.33): WdfDeviceCreate 75,
// WdfDriverCreate 116, WdfIoQueueCreate 152, WdfRequestComplete
// 263, WdfRequestRetrieveInputBuffer 269,
// WdfRequestRetrieveOutputBuffer 270. Every other slot is a clean
// STATUS_NOT_SUPPORTED stub, never a null call.
__attribute__((ms_abi)) int32_t tbl_WdfDriverCreate(
    void* /*globals*/, void*, void*, void*, void*, void** out) {
    if (!out) return 0;  // WDF_NO_HANDLE is legal
    *out = shim_pool().allocate(PoolType::NonPagedNx, 256, 0x4644574c);
    return *out ? 0
                : static_cast<int32_t>(NtStatus::InsufficientResources);
}
__attribute__((ms_abi)) int32_t tbl_WdfDeviceCreate(
    void* /*globals*/, void** /*device_init*/, void*, void** out) {
    if (!out) return static_cast<int32_t>(NtStatus::InvalidParameter);
    *out = shim_pool().allocate(PoolType::NonPagedNx, 256, 0x5644574c);
    return *out ? 0
                : static_cast<int32_t>(NtStatus::InsufficientResources);
}
__attribute__((ms_abi)) int32_t tbl_WdfIoQueueCreate(
    void* /*globals*/, void*, void*, void*, void** out) {
    if (!out) return 0;
    *out = shim_pool().allocate(PoolType::NonPagedNx, 256, 0x5144574c);
    return *out ? 0
                : static_cast<int32_t>(NtStatus::InsufficientResources);
}
__attribute__((ms_abi)) void tbl_WdfRequestComplete(void*, void*,
                                                    int32_t) {}
__attribute__((ms_abi)) int32_t tbl_WdfRequestRetrieveBuffer(
    void* /*globals*/, void*, size_t length, void** out_buffer,
    size_t* out_length) {
    if (!out_buffer)
        return static_cast<int32_t>(NtStatus::InvalidParameter);
    size_t size = length ? length : 4096;
    *out_buffer = shim_pool().allocate(PoolType::NonPagedNx, size,
                                       0x5244574c /*'LWDR'*/);
    if (!*out_buffer)
        return static_cast<int32_t>(NtStatus::InsufficientResources);
    if (out_length) *out_length = size;
    return 0;
}
__attribute__((ms_abi)) int32_t shim_WdfVersionBind(void*, void*,
                                                    void* bind_info,
                                                    void* out_globals) {
    if (!bind_info)
        return static_cast<int32_t>(NtStatus::InvalidParameter);
    auto* info = static_cast<uint8_t*>(bind_info);
    uint32_t major = *reinterpret_cast<uint32_t*>(info + 16);
    uint32_t minor = *reinterpret_cast<uint32_t*>(info + 20);
    uint32_t func_count = *reinterpret_cast<uint32_t*>(info + 32);
    void** func_table_slot =
        *reinterpret_cast<void***>(info + 40);
    if (major != 1)
        return static_cast<int32_t>(NtStatus::NotSupported);
    if (func_count == 0 || func_count > 1024) func_count = 458;
    auto** table = static_cast<void**>(shim_pool().allocate(
        PoolType::NonPagedNx, func_count * sizeof(void*),
        0x5444574c /*'LWDT'*/));
    if (!table)
        return static_cast<int32_t>(NtStatus::InsufficientResources);
    for (uint32_t i = 0; i < func_count; ++i)
        table[i] = reinterpret_cast<void*>(&shim_not_supported);
    auto set = [&](uint32_t index, void* fn) {
        if (index < func_count) table[index] = fn;
    };
    set(75, reinterpret_cast<void*>(&tbl_WdfDeviceCreate));
    set(116, reinterpret_cast<void*>(&tbl_WdfDriverCreate));
    set(152, reinterpret_cast<void*>(&tbl_WdfIoQueueCreate));
    set(263, reinterpret_cast<void*>(&tbl_WdfRequestComplete));
    set(269, reinterpret_cast<void*>(&tbl_WdfRequestRetrieveBuffer));
    set(270, reinterpret_cast<void*>(&tbl_WdfRequestRetrieveBuffer));
    if (func_table_slot) {
        // KMDF >= 1.15: FuncTable points at the driver's table
        // pointer variable; older: it is the table array itself.
        if (minor >= 15)
            *func_table_slot = table;
        else
            std::memcpy(func_table_slot, table,
                        func_count * sizeof(void*));
    }
    if (out_globals) {
        void* globals = shim_pool().allocate(PoolType::NonPagedNx, 256,
                                             0x4744574c /*'LWDG'*/);
        *static_cast<void**>(out_globals) = globals;
    }
    return 0;
}
__attribute__((ms_abi)) void shim_WdfVersionUnbind(void*, void*, void*) {}
}  // extern "C"

}  // namespace

void ShimRegistry::add(const std::string& dll, const std::string& name,
                       void* address) {
    shims_[lower(dll) + "!" + lower(name)] = address;
}
void* ShimRegistry::find(const std::string& dll, const std::string& name) const {
    auto it = shims_.find(lower(dll) + "!" + lower(name));
    return it == shims_.end() ? nullptr : it->second;
}

ShimRegistry ShimRegistry::with_builtins() {
    ShimRegistry r;
    auto add = [&](const char* name, void* fn) {
        r.add("ntoskrnl.exe", name, fn);
        r.add("hal.dll", name, fn);
    };
    add("ExAllocatePoolWithTag", reinterpret_cast<void*>(&shim_ExAllocatePoolWithTag));
    add("ExAllocatePool2", reinterpret_cast<void*>(&shim_ExAllocatePool2));
    add("ExFreePool", reinterpret_cast<void*>(&shim_ExFreePool));
    add("ExFreePoolWithTag", reinterpret_cast<void*>(&shim_ExFreePoolWithTag));
    add("DbgPrint", reinterpret_cast<void*>(&shim_DbgPrint));
    add("RtlZeroMemory", reinterpret_cast<void*>(&shim_RtlZeroMemory));
    add("RtlCopyMemory", reinterpret_cast<void*>(&shim_RtlCopyMemory));
    add("KeInitializeEvent", reinterpret_cast<void*>(&shim_KeInitializeEvent));
    add("KeSetEvent", reinterpret_cast<void*>(&shim_KeSetEvent));
    add("KeClearEvent", reinterpret_cast<void*>(&shim_KeClearEvent));
    add("IoCreateDevice", reinterpret_cast<void*>(&shim_IoCreateDevice));
    add("IoDeleteDevice", reinterpret_cast<void*>(&shim_IoDeleteDevice));
    add("IoCreateSymbolicLink",
        reinterpret_cast<void*>(&shim_IoCreateSymbolicLink));
    // Known-but-unimplemented: resolve to a clean STATUS_NOT_SUPPORTED
    // stub so classification can report them precisely.
    for (const char* name : {"IoDeleteSymbolicLink", "KeWaitForSingleObject",
                             "PsCreateSystemThread"})
        add(name, reinterpret_cast<void*>(&shim_not_supported));
    // KMDF: register under every DLL name KMDF drivers import from.
    for (const char* dll : {"wdfldr.sys", "wdf01000.sys", "ntoskrnl.exe"}) {
        r.add(dll, "WdfDriverCreate",
              reinterpret_cast<void*>(&shim_WdfDriverCreate));
        r.add(dll, "WdfDeviceCreate",
              reinterpret_cast<void*>(&shim_WdfDeviceCreate));
        r.add(dll, "WdfIoQueueCreate",
              reinterpret_cast<void*>(&shim_WdfIoQueueCreate));
        r.add(dll, "WdfVersionBind",
              reinterpret_cast<void*>(&shim_WdfVersionBind));
        r.add(dll, "WdfVersionUnbind",
              reinterpret_cast<void*>(&shim_WdfVersionUnbind));
    }
    return r;
}

LoadedDriver::~LoadedDriver() {
    if (base_) munmap(base_, image_size_);
    if (stub_page_) munmap(stub_page_, stub_page_size_);
}
LoadedDriver::LoadedDriver(LoadedDriver&& other) noexcept
    : base_(other.base_), image_size_(other.image_size_),
      stub_page_(other.stub_page_), stub_page_size_(other.stub_page_size_),
      entry_rva_(other.entry_rva_), machine_(other.machine_),
      is_pe32_plus_(other.is_pe32_plus_), imports_(std::move(other.imports_)),
      tls_callbacks_(std::move(other.tls_callbacks_)) {
    other.base_ = nullptr;
    other.stub_page_ = nullptr;
}

std::vector<ImportRef> LoadedDriver::unresolved() const {
    std::vector<ImportRef> out;
    for (const auto& i : imports_)
        if (!i.resolved) out.push_back(i);
    return out;
}

std::optional<LoadedDriver> LoadedDriver::load(const std::vector<uint8_t>& bytes,
                                               const ShimRegistry& shims,
                                               std::string& error) {
    auto fail = [&](const std::string& msg) -> std::optional<LoadedDriver> {
        error = msg;
        return std::nullopt;
    };
    uint16_t mz = 0;
    if (!read_u16(bytes, 0, mz) || mz != 0x5a4d)
        return fail("not a Windows driver file (missing MZ signature)");
    uint32_t pe_off = 0, sig = 0;
    if (!read_u32(bytes, 0x3c, pe_off) || !read_u32(bytes, pe_off, sig) ||
        sig != 0x00004550)
        return fail("not a Windows driver file (missing PE signature)");

    const size_t coff = static_cast<size_t>(pe_off) + 4;
    uint16_t machine = 0, num_sections = 0, opt_size = 0;
    if (!read_u16(bytes, coff, machine) || !read_u16(bytes, coff + 2, num_sections) ||
        !read_u16(bytes, coff + 16, opt_size))
        return fail("truncated driver header");
    if (num_sections == 0 || num_sections > 96)
        return fail("implausible section count in driver header");

    const size_t opt = coff + 20;
    uint16_t magic = 0;
    if (opt_size < 96 || !read_u16(bytes, opt, magic) ||
        (magic != 0x20b && magic != 0x10b))
        return fail("unknown optional-header format");
    const bool pe32_plus = magic == 0x20b;

    uint32_t entry_rva = 0, size_of_image = 0, size_of_headers = 0;
    uint64_t image_base = 0;
    read_u32(bytes, opt + 16, entry_rva);
    read_u32(bytes, opt + 56, size_of_image);
    read_u32(bytes, opt + 60, size_of_headers);
    if (pe32_plus) read_u64(bytes, opt + 24, image_base);
    else { uint32_t v = 0; read_u32(bytes, opt + 28, v); image_base = v; }
    if (size_of_image == 0 || size_of_image > kMaxImageBytes)
        return fail("driver image size is implausible");

    auto directory = [&](int index, uint32_t& rva, uint32_t& size) {
        size_t dir_base = opt + (pe32_plus ? 112 : 96);
        rva = size = 0;
        read_u32(bytes, dir_base + index * 8, rva);
        read_u32(bytes, dir_base + index * 8 + 4, size);
    };

    std::vector<Section> sections;
    const size_t sec_table = opt + opt_size;
    for (uint16_t i = 0; i < num_sections; ++i) {
        const size_t s = sec_table + static_cast<size_t>(i) * 40;
        if (s + 40 > bytes.size()) return fail("truncated section table");
        Section sec;
        char name[9] = {};
        std::memcpy(name, bytes.data() + s, 8);
        sec.name = name;
        read_u32(bytes, s + 8, sec.virtual_size);
        read_u32(bytes, s + 12, sec.virtual_address);
        read_u32(bytes, s + 16, sec.raw_size);
        read_u32(bytes, s + 20, sec.raw_ptr);
        read_u32(bytes, s + 36, sec.characteristics);
        if (sec.virtual_address >= size_of_image)
            return fail("section " + sec.name + " lies outside the image");
        sections.push_back(sec);
    }

    LoadedDriver driver;
    driver.machine_ = machine;
    driver.is_pe32_plus_ = pe32_plus;
    driver.entry_rva_ = entry_rva;
    driver.image_size_ = (size_of_image + kPage - 1) / kPage * kPage;
    void* base = mmap(nullptr, driver.image_size_, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return fail("could not allocate memory for the driver");
    driver.base_ = base;
    auto* image = static_cast<uint8_t*>(base);

    // Headers + sections.
    std::memcpy(image, bytes.data(),
                std::min<size_t>({size_of_headers, bytes.size(), driver.image_size_}));
    for (const auto& sec : sections) {
        size_t copy = std::min<size_t>(sec.raw_size, sec.virtual_size
                                                           ? sec.virtual_size
                                                           : sec.raw_size);
        if (copy == 0) continue;
        if (sec.raw_ptr + copy > bytes.size() ||
            sec.virtual_address + copy > driver.image_size_)
            return fail("section " + sec.name + " is truncated or out of bounds");
        std::memcpy(image + sec.virtual_address, bytes.data() + sec.raw_ptr, copy);
    }

    auto in_image = [&](uint32_t rva, size_t len) {
        return static_cast<size_t>(rva) + len <= driver.image_size_;
    };
    auto cstring_at = [&](uint32_t rva) -> std::optional<std::string> {
        if (!in_image(rva, 1)) return std::nullopt;
        const char* start = reinterpret_cast<const char*>(image + rva);
        size_t max_len = driver.image_size_ - rva;
        size_t len = 0;
        while (len < max_len && start[len]) ++len;
        if (len == max_len) return std::nullopt;
        return std::string(start, len);
    };

    // Relocations.
    uint32_t reloc_rva = 0, reloc_size = 0;
    directory(5, reloc_rva, reloc_size);
    const int64_t delta =
        static_cast<int64_t>(reinterpret_cast<uintptr_t>(base)) -
        static_cast<int64_t>(image_base);
    if (reloc_rva && delta != 0) {
        if (!in_image(reloc_rva, reloc_size)) return fail("relocation table out of bounds");
        size_t pos = reloc_rva;
        const size_t end = reloc_rva + reloc_size;
        while (pos + 8 <= end) {
            uint32_t page_rva = 0, block_size = 0;
            std::memcpy(&page_rva, image + pos, 4);
            std::memcpy(&block_size, image + pos + 4, 4);
            if (block_size < 8 || pos + block_size > end)
                return fail("malformed relocation block");
            for (size_t i = pos + 8; i + 2 <= pos + block_size; i += 2) {
                uint16_t entry = 0;
                std::memcpy(&entry, image + i, 2);
                uint32_t type = entry >> 12;
                uint32_t target = page_rva + (entry & 0xfff);
                if (type == 0) continue;  // ABSOLUTE padding
                if (type == 10) {         // DIR64
                    if (!in_image(target, 8)) return fail("relocation target out of bounds");
                    uint64_t v = 0;
                    std::memcpy(&v, image + target, 8);
                    v = static_cast<uint64_t>(static_cast<int64_t>(v) + delta);
                    std::memcpy(image + target, &v, 8);
                } else if (type == 3) {   // HIGHLOW
                    if (!in_image(target, 4)) return fail("relocation target out of bounds");
                    uint32_t v = 0;
                    std::memcpy(&v, image + target, 4);
                    v = static_cast<uint32_t>(static_cast<int64_t>(v) + delta);
                    std::memcpy(image + target, &v, 4);
                } else {
                    return fail("unsupported relocation type " + std::to_string(type));
                }
            }
            pos += block_size;
        }
    }

    // Imports: resolve against shims; unknown -> safe stub + report.
    // First pass counts imports so the stub page can be sized.
    struct PendingImport { ImportRef ref; uint32_t iat_rva; };
    std::vector<PendingImport> pending;
    uint32_t import_rva = 0, import_size = 0;
    directory(1, import_rva, import_size);
    if (import_rva) {
        if (!in_image(import_rva, 20)) return fail("import table out of bounds");
        for (size_t d = import_rva;; d += 20) {
            if (!in_image(static_cast<uint32_t>(d), 20))
                return fail("import table is not terminated");
            uint32_t oft = 0, name_rva = 0, ft = 0;
            std::memcpy(&oft, image + d, 4);
            std::memcpy(&name_rva, image + d + 12, 4);
            std::memcpy(&ft, image + d + 16, 4);
            if (oft == 0 && name_rva == 0 && ft == 0) break;
            auto dll = cstring_at(name_rva);
            if (!dll) return fail("import DLL name out of bounds");
            uint32_t thunk_rva = oft ? oft : ft;
            const size_t thunk_size = pe32_plus ? 8 : 4;
            for (size_t t = 0;; ++t) {
                uint32_t slot_rva = ft + static_cast<uint32_t>(t * thunk_size);
                uint32_t lookup_rva = thunk_rva + static_cast<uint32_t>(t * thunk_size);
                if (!in_image(lookup_rva, thunk_size) || !in_image(slot_rva, thunk_size))
                    return fail("import thunk table out of bounds");
                uint64_t thunk = 0;
                if (pe32_plus) std::memcpy(&thunk, image + lookup_rva, 8);
                else { uint32_t v = 0; std::memcpy(&v, image + lookup_rva, 4); thunk = v; }
                if (thunk == 0) break;
                ImportRef ref;
                ref.dll = *dll;
                const uint64_t ordinal_flag = pe32_plus ? (1ull << 63) : (1ull << 31);
                if (thunk & ordinal_flag) {
                    ref.ordinal = static_cast<uint16_t>(thunk & 0xffff);
                } else {
                    auto name = cstring_at(static_cast<uint32_t>(thunk) + 2);
                    if (!name) return fail("import name out of bounds");
                    ref.name = *name;
                }
                pending.push_back(PendingImport{ref, slot_rva});
                if (pending.size() > 100000) return fail("implausible import count");
            }
        }
    }

    size_t unresolved_count = 0;
    for (auto& p : pending)
        if (!shims.find(p.ref.dll, p.ref.name)) ++unresolved_count;
    uint8_t* stub_cursor = nullptr;
    if (unresolved_count > 0) {
        driver.stub_page_size_ =
            ((unresolved_count * 16) + kPage - 1) / kPage * kPage;
        void* stubs = mmap(nullptr, driver.stub_page_size_, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stubs == MAP_FAILED) return fail("could not allocate import stubs");
        driver.stub_page_ = stubs;
        stub_cursor = static_cast<uint8_t*>(stubs);
        // mov eax, STATUS_NOT_SUPPORTED (0xC00000BB); ret; int3 padding
        for (size_t i = 0; i < unresolved_count; ++i) {
            uint8_t* s = stub_cursor + i * 16;
            std::memset(s, 0xcc, 16);
            s[0] = 0xb8; s[1] = 0xbb; s[2] = 0x00; s[3] = 0x00; s[4] = 0xc0;
            s[5] = 0xc3;
        }
        mprotect(stubs, driver.stub_page_size_, PROT_READ | PROT_EXEC);
    }
    size_t stub_index = 0;
    for (auto& p : pending) {
        void* address = shims.find(p.ref.dll, p.ref.name);
        if (address) {
            p.ref.resolved = true;
        } else {
            address = stub_cursor + stub_index++ * 16;
        }
        if (pe32_plus) {
            uint64_t v = reinterpret_cast<uintptr_t>(address);
            std::memcpy(image + p.iat_rva, &v, 8);
        } else {
            uint32_t v = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(address));
            std::memcpy(image + p.iat_rva, &v, 4);
        }
        driver.imports_.push_back(p.ref);
    }

    // TLS callbacks (invoked before DriverEntry, like the real loader).
    uint32_t tls_rva = 0, tls_size = 0;
    directory(9, tls_rva, tls_size);
    if (tls_rva && pe32_plus && in_image(tls_rva, 40)) {
        uint64_t callbacks_va = 0;
        std::memcpy(&callbacks_va, image + tls_rva + 24, 8);
        if (callbacks_va) {
            uint32_t cb_rva = static_cast<uint32_t>(
                callbacks_va - reinterpret_cast<uintptr_t>(base));
            for (size_t i = 0; i < 256 && in_image(cb_rva + i * 8, 8); ++i) {
                uint64_t cb = 0;
                std::memcpy(&cb, image + cb_rva + i * 8, 8);
                if (!cb) break;
                driver.tls_callbacks_.push_back(static_cast<uint32_t>(
                    cb - reinterpret_cast<uintptr_t>(base)));
            }
        }
    }

    // Page protections from section characteristics; never W+X.
    mprotect(base, driver.image_size_, PROT_READ);
    for (const auto& sec : sections) {
        size_t start = sec.virtual_address / kPage * kPage;
        size_t span = sec.virtual_size ? sec.virtual_size : sec.raw_size;
        if (span == 0) continue;
        size_t end = (sec.virtual_address + span + kPage - 1) / kPage * kPage;
        end = std::min(end, driver.image_size_);
        int prot = PROT_READ;
        if (sec.characteristics & 0x20000000) prot |= PROT_EXEC;
        else if (sec.characteristics & 0x80000000) prot |= PROT_WRITE;
        mprotect(image + start, end - start, prot);
    }
    error.clear();
    return driver;
}

std::optional<int32_t> LoadedDriver::call_driver_entry(
    void* driver_object, const char16_t* registry_path) {
#if defined(__x86_64__)
    if (!base_ || machine_ != 0x8664 || !is_pe32_plus_) return std::nullopt;
    using TlsCallback = __attribute__((ms_abi)) void (*)(void*, uint32_t, void*);
    for (uint32_t rva : tls_callbacks_) {
        auto cb = reinterpret_cast<TlsCallback>(
            static_cast<uint8_t*>(base_) + rva);
        cb(base_, 1 /*DLL_PROCESS_ATTACH*/, nullptr);
    }
    using DriverEntry = __attribute__((ms_abi)) int32_t (*)(void*, const char16_t*);
    auto entry = reinterpret_cast<DriverEntry>(
        static_cast<uint8_t*>(base_) + entry_rva_);
    return entry(driver_object, registry_path);
#else
    (void)driver_object; (void)registry_path;
    return std::nullopt;
#endif
}

}  // namespace longene
