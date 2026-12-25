#include "longene/loader.hpp"
#include "longene/irp.hpp"
#include "longene/kernel.hpp"
#include "longene/kmdf.hpp"
#include "longene/memory.hpp"
#include "longene/registry.hpp"
#include "longene/urb.hpp"
#include "../../headers/longene/driver_abi.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <memory>
#include <mutex>
#include <thread>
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

// ---- Process-local driver runtime state (inside sandboxed host) ----
struct RuntimeState {
    std::mutex mu;
    IUsbBackend* usb_backend = nullptr;
    void* last_device = nullptr;
    KmdfDriver kmdf_driver;
    void* kmdf_driver_handle = nullptr;
    void* kmdf_device_add_cb = nullptr;
    void* kmdf_queue_handle = nullptr;
    void* kmdf_ioctl_cb = nullptr;
    ActiveKmdfIo* active_kmdf_io = nullptr;
    std::unordered_map<void*, std::unique_ptr<kernel::KernelEvent>> events;
    std::unordered_map<void*, std::unique_ptr<kernel::KernelMutex>> mutexes;
    std::unordered_map<void*, std::unique_ptr<kernel::KernelSemaphore>> semaphores;
    std::unordered_map<void*, std::unique_ptr<std::mutex>> spinlocks;
    std::unordered_map<void*, std::vector<uint8_t>> object_contexts;
    uint8_t current_irql = 0;
};

RuntimeState& rt() {
    static RuntimeState state;
    return state;
}

Pool& shim_pool() {
    static Pool pool(64u * 1024 * 1024);
    return pool;
}

std::string utf16_to_ascii(const LONGENE_UNICODE_STRING* us) {
    if (!us || !us->Buffer || us->Length == 0) return {};
    size_t chars = us->Length / 2;
    std::string out;
    out.reserve(chars);
    for (size_t i = 0; i < chars; ++i) {
        uint16_t ch = us->Buffer[i];
        out.push_back(ch < 128 ? static_cast<char>(ch) : '?');
    }
    return out;
}

// Data import backing IoFileObjectType (POBJECT_TYPE*).
void* g_file_object_type_sentinel = reinterpret_cast<void*>(0x1001);
void* g_io_file_object_type = &g_file_object_type_sentinel;

// Translate a Windows URB submitted via IOCTL_INTERNAL_USB_SUBMIT_URB to
// longene::Urb and submit it through the active IUsbBackend.
int32_t submit_windows_urb(uint8_t* urb_ptr) {
    if (!urb_ptr) return static_cast<int32_t>(NtStatus::InvalidParameter);
    IUsbBackend* backend = get_runtime_usb_backend();
    uint16_t func = 0;
    std::memcpy(&func, urb_ptr + 2, 2);

    // Common URB header offsets on x64:
    // 0x00: Length (u16), 0x02: Function (u16), 0x04: Status (u32)
    // 0x18: UsbdDeviceHandle (ptr), 0x20: PipeHandle (ptr) for Bulk/Ctrl
    if (!backend) {
        int32_t st = static_cast<int32_t>(NtStatus::DeviceNotConnected);
        std::memcpy(urb_ptr + 4, &st, 4);
        return st;
    }

    Urb u;
    if (func == 0x0008 /* URB_FUNCTION_CONTROL_TRANSFER */) {
        u.function = UrbFunction::ControlTransfer;
        uint32_t transfer_len = 0;
        void* transfer_buf = nullptr;
        std::memcpy(&transfer_len, urb_ptr + 0x2c, 4);
        std::memcpy(&transfer_buf, urb_ptr + 0x30, sizeof(transfer_buf));
        // SetupPacket is at offset 0x78 on x64 _URB_CONTROL_TRANSFER
        std::memcpy(&u.setup, urb_ptr + 0x78, sizeof(UsbSetupPacket));
        if (transfer_buf && transfer_len > 0 && transfer_len <= 65536) {
            u.buffer.resize(transfer_len);
            if ((u.setup.request_type & 0x80) == 0)
                std::memcpy(u.buffer.data(), transfer_buf, transfer_len);
        }
        UrbResult res = backend->submit(u);
        if (res.ok() && transfer_buf && (u.setup.request_type & 0x80) != 0) {
            size_t copy = std::min<size_t>(res.actual_length, transfer_len);
            std::memcpy(transfer_buf, u.buffer.data(), copy);
        }
        uint32_t actual = static_cast<uint32_t>(res.actual_length);
        std::memcpy(urb_ptr + 0x2c, &actual, 4);
        int32_t st = static_cast<int32_t>(res.status);
        std::memcpy(urb_ptr + 4, &st, 4);
        return st;
    }
    if (func == 0x0009 /* URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER */) {
        u.function = UrbFunction::BulkOrInterruptTransfer;
        uintptr_t pipe = 0;
        uint32_t transfer_flags = 0;
        uint32_t transfer_len = 0;
        void* transfer_buf = nullptr;
        std::memcpy(&pipe, urb_ptr + 0x20, sizeof(pipe));
        std::memcpy(&transfer_flags, urb_ptr + 0x28, 4);
        std::memcpy(&transfer_len, urb_ptr + 0x2c, 4);
        std::memcpy(&transfer_buf, urb_ptr + 0x30, sizeof(transfer_buf));
        u.endpoint = static_cast<uint8_t>(pipe & 0xff);
        if (transfer_flags & 0x1 /* USBD_TRANSFER_DIRECTION_IN */)
            u.endpoint |= 0x80;
        u.short_packet_ok = (transfer_flags & 0x2) != 0;
        if (transfer_buf && transfer_len > 0 && transfer_len <= 1024 * 1024) {
            u.buffer.resize(transfer_len);
            if ((u.endpoint & 0x80) == 0)
                std::memcpy(u.buffer.data(), transfer_buf, transfer_len);
        }
        UrbResult res = backend->submit(u);
        if (res.ok() && transfer_buf && (u.endpoint & 0x80) != 0) {
            size_t copy = std::min<size_t>(res.actual_length, transfer_len);
            std::memcpy(transfer_buf, u.buffer.data(), copy);
        }
        uint32_t actual = static_cast<uint32_t>(res.actual_length);
        std::memcpy(urb_ptr + 0x2c, &actual, 4);
        int32_t st = static_cast<int32_t>(res.status);
        std::memcpy(urb_ptr + 4, &st, 4);
        return st;
    }
    if (func == 0x001e /* URB_FUNCTION_RESET_PIPE */ ||
        func == 0x0013 /* URB_FUNCTION_SYNC_RESET_PIPE_AND_CLEAR_STALL */) {
        u.function = UrbFunction::ResetPipe;
        uintptr_t pipe = 0;
        std::memcpy(&pipe, urb_ptr + 0x20, sizeof(pipe));
        u.endpoint = static_cast<uint8_t>(pipe & 0xff);
        UrbResult res = backend->submit(u);
        int32_t st = static_cast<int32_t>(res.status);
        std::memcpy(urb_ptr + 4, &st, 4);
        return st;
    }
    if (func == 0x0000 /* URB_FUNCTION_SELECT_CONFIGURATION */) {
        int32_t zero = 0;
        std::memcpy(urb_ptr + 4, &zero, 4);
        return 0;
    }
    int32_t st = static_cast<int32_t>(NtStatus::NotSupported);
    std::memcpy(urb_ptr + 4, &st, 4);
    return st;
}

// ---- built-in shims (Microsoft x64 ABI: what driver code expects) ----
extern "C" {

// --- Pool & Memory ---
__attribute__((ms_abi)) void* shim_ExAllocatePool(int type, size_t size) {
    auto pool_type = type == 1 ? PoolType::Paged : PoolType::NonPagedNx;
    return shim_pool().allocate(pool_type, size ? size : 16, 0x454e4f4c);
}
__attribute__((ms_abi)) void* shim_ExAllocatePoolWithTag(int type, size_t size,
                                                         uint32_t tag) {
    auto pool_type = type == 1 ? PoolType::Paged : PoolType::NonPagedNx;
    return shim_pool().allocate(pool_type, size ? size : 16, tag);
}
__attribute__((ms_abi)) void* shim_ExAllocatePool2(uint64_t flags, size_t size,
                                                   uint32_t tag) {
    (void)flags;
    return shim_pool().allocate(PoolType::NonPagedNx, size ? size : 16, tag);
}
__attribute__((ms_abi)) void shim_ExFreePool(void* ptr) {
    if (ptr) shim_pool().free(ptr);
}
__attribute__((ms_abi)) void shim_ExFreePoolWithTag(void* ptr, uint32_t tag) {
    if (ptr) shim_pool().free(ptr, tag);
}
__attribute__((ms_abi)) void* shim_IoAllocateMdl(void* va, uint32_t length,
                                                 uint8_t /*secondary*/,
                                                 uint8_t /*charge_quota*/,
                                                 void* irp) {
    auto* mdl = static_cast<LONGENE_MDL*>(shim_pool().allocate(
        PoolType::NonPagedNx, sizeof(LONGENE_MDL), 0x4c444d4c /*'LMDL'*/));
    if (!mdl) return nullptr;
    mdl->Size = static_cast<int16_t>(sizeof(LONGENE_MDL));
    mdl->MdlFlags = 0x0001 /* MDL_MAPPED_TO_SYSTEM_VA */;
    mdl->MappedSystemVa = va;
    mdl->StartVa = reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(va) & ~0xfffULL);
    mdl->ByteOffset = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(va) & 0xfffULL);
    mdl->ByteCount = length;
    if (irp) {
        auto* irp_bytes = static_cast<uint8_t*>(irp);
        std::memcpy(irp_bytes + LONGENE_NT_IRP_MDL_OFFSET, &mdl, sizeof(mdl));
    }
    return mdl;
}
__attribute__((ms_abi)) void shim_IoFreeMdl(void* mdl) {
    if (mdl) shim_pool().free(mdl);
}
__attribute__((ms_abi)) void shim_MmProbeAndLockPages(void*, int, int) {}
__attribute__((ms_abi)) void shim_MmUnlockPages(void*) {}
__attribute__((ms_abi)) void* shim_MmMapLockedPages(void* mdl_ptr, int) {
    if (!mdl_ptr) return nullptr;
    auto* mdl = static_cast<LONGENE_MDL*>(mdl_ptr);
    return mdl->MappedSystemVa
               ? mdl->MappedSystemVa
               : static_cast<uint8_t*>(mdl->StartVa) + mdl->ByteOffset;
}
__attribute__((ms_abi)) void* shim_MmMapLockedPagesSpecifyCache(
    void* mdl_ptr, int, int, void*, uint32_t, uint32_t) {
    return shim_MmMapLockedPages(mdl_ptr, 0);
}
__attribute__((ms_abi)) void shim_MmUnmapLockedPages(void*, void*) {}
__attribute__((ms_abi)) void* shim_MmLockPagableDataSection(void* addr) {
    return addr ? addr : reinterpret_cast<void*>(0x1);
}
__attribute__((ms_abi)) void shim_MmUnlockPagableImageSection(void*) {}
__attribute__((ms_abi)) void shim_ProbeForRead(const void*, size_t, uint32_t) {}
__attribute__((ms_abi)) void shim_ProbeForWrite(void*, size_t, uint32_t) {}
__attribute__((ms_abi)) void* shim_MmGetSystemRoutineAddress(
    LONGENE_UNICODE_STRING* name) {
    static ShimRegistry cached = ShimRegistry::with_builtins();
    std::string ascii = utf16_to_ascii(name);
    if (ascii.empty()) return nullptr;
    if (void* fn = cached.find("ntoskrnl.exe", ascii)) return fn;
    if (void* fn = cached.find("hal.dll", ascii)) return fn;
    return nullptr;
}

// --- Strings, CRT, Debug, Time ---
__attribute__((ms_abi)) int shim_DbgPrint(const char*, ...) { return 0; }
__attribute__((ms_abi)) int shim_DbgPrintEx(uint32_t, uint32_t, const char*, ...) {
    return 0;
}
// Safe minimal printf formatter consuming MS x64 ABI va_list (__builtin_ms_va_list),
// avoiding UB/crashes from passing an MS-ABI va_list into SysV glibc vsprintf.
#if defined(__x86_64__)
using LongeneMsVaList = __builtin_ms_va_list;
#define LONGENE_MS_VA_START(ap, last) __builtin_ms_va_start(ap, last)
#define LONGENE_MS_VA_END(ap) __builtin_ms_va_end(ap)
#else
using LongeneMsVaList = __builtin_va_list;
#define LONGENE_MS_VA_START(ap, last) __builtin_va_start(ap, last)
#define LONGENE_MS_VA_END(ap) __builtin_va_end(ap)
#endif
static int ms_format_buf(char* buf, size_t cap, const char* fmt,
                         LongeneMsVaList ap) {
    if (!buf || cap == 0 || !fmt) return -1;
    size_t pos = 0;
    auto emit = [&](char c) {
        if (pos + 1 < cap) buf[pos] = c;
        ++pos;
    };
    auto emit_str = [&](const char* s) {
        if (!s) s = "(null)";
        while (*s) emit(*s++);
    };
    for (const char* p = fmt; *p; ++p) {
        if (*p != '%') {
            emit(*p);
            continue;
        }
        ++p;
        if (*p == '%') { emit('%'); continue; }
        // Skip flags, width, precision, length modifiers cleanly.
        while (*p == '-' || *p == '+' || *p == ' ' || *p == '#' || *p == '0') ++p;
        while (*p >= '0' && *p <= '9') ++p;
        if (*p == '.') {
            ++p;
            while (*p >= '0' && *p <= '9') ++p;
        }
        bool is_long64 = false;
        if (*p == 'l') {
            ++p;
            if (*p == 'l') { is_long64 = true; ++p; }
        } else if (*p == 'I' && p[1] == '6' && p[2] == '4') {
            is_long64 = true;
            p += 3;
        } else if (*p == 'z') {
            is_long64 = true;
            ++p;
        }
        char tmp[64];
        switch (*p) {
            case 's': {
                const char* s = __builtin_va_arg(ap, const char*);
                emit_str(s);
                break;
            }
            case 'c': {
                int c = __builtin_va_arg(ap, int);
                emit(static_cast<char>(c));
                break;
            }
            case 'd':
            case 'i': {
                long long v = is_long64 ? __builtin_va_arg(ap, long long)
                                        : __builtin_va_arg(ap, int);
                std::snprintf(tmp, sizeof(tmp), "%lld", v);
                emit_str(tmp);
                break;
            }
            case 'u': {
                unsigned long long v = is_long64
                    ? __builtin_va_arg(ap, unsigned long long)
                    : __builtin_va_arg(ap, unsigned int);
                std::snprintf(tmp, sizeof(tmp), "%llu", v);
                emit_str(tmp);
                break;
            }
            case 'x':
            case 'X': {
                unsigned long long v = is_long64
                    ? __builtin_va_arg(ap, unsigned long long)
                    : __builtin_va_arg(ap, unsigned int);
                std::snprintf(tmp, sizeof(tmp), *p == 'X' ? "%llX" : "%llx", v);
                emit_str(tmp);
                break;
            }
            case 'p': {
                void* ptr = __builtin_va_arg(ap, void*);
                std::snprintf(tmp, sizeof(tmp), "%p", ptr);
                emit_str(tmp);
                break;
            }
            default:
                if (*p) emit(*p);
                else --p;
                break;
        }
    }
    buf[std::min(pos, cap - 1)] = '\0';
    return static_cast<int>(pos);
}

__attribute__((ms_abi)) int shim_vsnprintf(char* buf, size_t size,
                                           const char* fmt,
                                           LongeneMsVaList ap) {
    return ms_format_buf(buf, size, fmt, ap);
}
__attribute__((ms_abi)) int shim_sprintf(char* buf, const char* fmt, ...) {
    LongeneMsVaList ap;
    LONGENE_MS_VA_START(ap, fmt);
    int n = ms_format_buf(buf, 4096, fmt, ap);
    LONGENE_MS_VA_END(ap);
    return n;
}
__attribute__((ms_abi)) char* shim_itoa(int val, char* buf, int radix) {
    if (!buf || radix < 2 || radix > 36) return buf;
    if (radix == 10) {
        std::snprintf(buf, 32, "%d", val);
        return buf;
    }
    unsigned int u = static_cast<unsigned int>(val);
    static const char digits[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    char tmp[36];
    int i = 0;
    do {
        tmp[i++] = digits[u % static_cast<unsigned int>(radix)];
        u /= static_cast<unsigned int>(radix);
    } while (u && i < 35);
    for (int j = 0; j < i; ++j) buf[j] = tmp[i - 1 - j];
    buf[i] = '\0';
    return buf;
}
__attribute__((ms_abi)) void shim_RtlZeroMemory(void* dst, size_t len) {
    if (dst && len) std::memset(dst, 0, len);
}
__attribute__((ms_abi)) void shim_RtlCopyMemory(void* dst, const void* src,
                                                size_t len) {
    if (dst && src && len) std::memcpy(dst, src, len);
}
__attribute__((ms_abi)) size_t shim_RtlCompareMemory(const void* a,
                                                     const void* b,
                                                     size_t len) {
    if (!a || !b) return 0;
    const auto* pa = static_cast<const uint8_t*>(a);
    const auto* pb = static_cast<const uint8_t*>(b);
    size_t i = 0;
    while (i < len && pa[i] == pb[i]) ++i;
    return i;
}
__attribute__((ms_abi)) void shim_RtlInitUnicodeString(
    LONGENE_UNICODE_STRING* dst, const uint16_t* src) {
    if (!dst) return;
    if (!src) {
        dst->Length = 0;
        dst->MaximumLength = 0;
        dst->Buffer = nullptr;
        return;
    }
    size_t len = 0;
    while (src[len] && len < 32766) ++len;
    dst->Length = static_cast<uint16_t>(len * 2);
    dst->MaximumLength = static_cast<uint16_t>((len + 1) * 2);
    dst->Buffer = const_cast<uint16_t*>(src);
}
__attribute__((ms_abi)) void shim_RtlCopyUnicodeString(
    LONGENE_UNICODE_STRING* dst, const LONGENE_UNICODE_STRING* src) {
    if (!dst) return;
    if (!src || !src->Buffer) {
        dst->Length = 0;
        return;
    }
    uint16_t copy = std::min(src->Length, dst->MaximumLength);
    if (dst->Buffer && copy) std::memcpy(dst->Buffer, src->Buffer, copy);
    dst->Length = copy;
    if (dst->Buffer && copy + 2 <= dst->MaximumLength)
        dst->Buffer[copy / 2] = 0;
}
__attribute__((ms_abi)) int32_t shim_RtlAppendUnicodeStringToString(
    LONGENE_UNICODE_STRING* dst, const LONGENE_UNICODE_STRING* src) {
    if (!dst || !src) return static_cast<int32_t>(NtStatus::InvalidParameter);
    if (src->Length == 0) return 0;
    if (static_cast<uint32_t>(dst->Length) + src->Length > dst->MaximumLength)
        return static_cast<int32_t>(NtStatus::BufferTooSmall);
    if (dst->Buffer && src->Buffer) {
        std::memcpy(reinterpret_cast<uint8_t*>(dst->Buffer) + dst->Length,
                    src->Buffer, src->Length);
    }
    dst->Length = static_cast<uint16_t>(dst->Length + src->Length);
    if (dst->Buffer && dst->Length + 2 <= dst->MaximumLength)
        dst->Buffer[dst->Length / 2] = 0;
    return 0;
}
__attribute__((ms_abi)) int32_t shim_RtlCompareUnicodeString(
    const LONGENE_UNICODE_STRING* a, const LONGENE_UNICODE_STRING* b,
    uint8_t case_insensitive) {
    if (!a || !b) return 0;
    size_t na = a->Length / 2, nb = b->Length / 2;
    size_t n = std::min(na, nb);
    for (size_t i = 0; i < n; ++i) {
        uint16_t ca = a->Buffer ? a->Buffer[i] : 0;
        uint16_t cb = b->Buffer ? b->Buffer[i] : 0;
        if (case_insensitive) {
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (cb >= 'A' && cb <= 'Z') cb += 32;
        }
        if (ca != cb) return ca < cb ? -1 : 1;
    }
    if (na != nb) return na < nb ? -1 : 1;
    return 0;
}
__attribute__((ms_abi)) void shim_RtlFreeUnicodeString(
    LONGENE_UNICODE_STRING* str) {
    if (!str) return;
    if (str->Buffer) shim_pool().free(str->Buffer);
    str->Buffer = nullptr;
    str->Length = str->MaximumLength = 0;
}
__attribute__((ms_abi)) int32_t shim_RtlUnicodeStringToInteger(
    const LONGENE_UNICODE_STRING* str, uint32_t base, uint32_t* out_val) {
    if (!str || !out_val) return static_cast<int32_t>(NtStatus::InvalidParameter);
    std::string s = utf16_to_ascii(str);
    char* end = nullptr;
    unsigned long v = std::strtoul(s.c_str(), &end, static_cast<int>(base));
    *out_val = static_cast<uint32_t>(v);
    return 0;
}
__attribute__((ms_abi)) void shim_RtlInitAnsiString(LONGENE_ANSI_STRING* dst,
                                                    const char* src) {
    if (!dst) return;
    if (!src) {
        dst->Length = dst->MaximumLength = 0;
        dst->Buffer = nullptr;
        return;
    }
    size_t len = std::strlen(src);
    if (len > 65534) len = 65534;
    dst->Length = static_cast<uint16_t>(len);
    dst->MaximumLength = static_cast<uint16_t>(len + 1);
    dst->Buffer = const_cast<char*>(src);
}
__attribute__((ms_abi)) int32_t shim_RtlUnicodeStringToAnsiString(
    LONGENE_ANSI_STRING* dst, const LONGENE_UNICODE_STRING* src,
    uint8_t allocate_dst) {
    if (!dst || !src) return static_cast<int32_t>(NtStatus::InvalidParameter);
    std::string ascii = utf16_to_ascii(src);
    if (allocate_dst) {
        char* buf = static_cast<char*>(shim_pool().allocate(
            PoolType::Paged, ascii.size() + 1, 0x414e5349 /*'ANSI'*/));
        if (!buf) return static_cast<int32_t>(NtStatus::InsufficientResources);
        std::memcpy(buf, ascii.data(), ascii.size());
        buf[ascii.size()] = '\0';
        dst->Buffer = buf;
        dst->Length = static_cast<uint16_t>(ascii.size());
        dst->MaximumLength = static_cast<uint16_t>(ascii.size() + 1);
        return 0;
    }
    if (!dst->Buffer || dst->MaximumLength <= ascii.size())
        return static_cast<int32_t>(NtStatus::BufferTooSmall);
    std::memcpy(dst->Buffer, ascii.data(), ascii.size());
    dst->Buffer[ascii.size()] = '\0';
    dst->Length = static_cast<uint16_t>(ascii.size());
    return 0;
}
__attribute__((ms_abi)) void shim_RtlFreeAnsiString(LONGENE_ANSI_STRING* str) {
    if (!str) return;
    if (str->Buffer) shim_pool().free(str->Buffer);
    str->Buffer = nullptr;
    str->Length = str->MaximumLength = 0;
}
__attribute__((ms_abi)) void shim_KeQuerySystemTime(int64_t* out_time) {
    if (!out_time) return;
    using namespace std::chrono;
    // Windows FILETIME: 100ns ticks since 1601-01-01.
    constexpr int64_t kEpochDiff100ns = 116444736000000000LL;
    auto ns = duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count();
    *out_time = kEpochDiff100ns + ns / 100;
}
__attribute__((ms_abi)) void shim_RtlTimeToTimeFields(const int64_t* nt_time,
                                                      int16_t* fields) {
    if (!nt_time || !fields) return;
    constexpr int64_t kEpochDiff100ns = 116444736000000000LL;
    int64_t unix_100ns = *nt_time - kEpochDiff100ns;
    std::time_t secs = static_cast<std::time_t>(unix_100ns / 10000000LL);
    struct tm tm_utc {};
    gmtime_r(&secs, &tm_utc);
    fields[0] = static_cast<int16_t>(tm_utc.tm_year + 1900);
    fields[1] = static_cast<int16_t>(tm_utc.tm_mon + 1);
    fields[2] = static_cast<int16_t>(tm_utc.tm_mday);
    fields[3] = static_cast<int16_t>(tm_utc.tm_hour);
    fields[4] = static_cast<int16_t>(tm_utc.tm_min);
    fields[5] = static_cast<int16_t>(tm_utc.tm_sec);
    fields[6] = static_cast<int16_t>((unix_100ns / 10000LL) % 1000);
    fields[7] = static_cast<int16_t>(tm_utc.tm_wday);
}
__attribute__((ms_abi)) void shim_KeStallExecutionProcessor(uint32_t usec) {
    if (usec > 0 && usec <= 50000) ::usleep(usec);
}
__attribute__((ms_abi)) int32_t shim_KeDelayExecutionThread(
    int /*mode*/, uint8_t /*alertable*/, const int64_t* interval) {
    if (interval && *interval < 0) {
        int64_t us = (-*interval) / 10;
        if (us > 0 && us <= 200000) ::usleep(static_cast<useconds_t>(us));
    }
    return 0;
}
__attribute__((ms_abi)) uint8_t shim_IoIsWdmVersionAvailable(uint8_t major,
                                                             uint8_t minor) {
    // Report WDM 1.30 (Windows 10/11).
    return (major < 1 || (major == 1 && minor <= 0x30)) ? 1 : 0;
}
__attribute__((ms_abi)) uint8_t shim_IoIs32bitProcess(void*) { return 0; }
__attribute__((ms_abi)) uint8_t shim_PsGetVersion(
    uint32_t* major, uint32_t* minor, uint32_t* build,
    LONGENE_UNICODE_STRING* csd) {
    if (major) *major = 10;
    if (minor) *minor = 0;
    if (build) *build = 19045;
    if (csd) csd->Length = 0;
    return 0;  // free build
}
__attribute__((ms_abi)) int32_t shim_C_specific_handler(void*, void*, void*, void*) {
    return 1 /* ExceptionContinueSearch */;
}
__attribute__((ms_abi)) void shim_KeBugCheckEx(uint32_t, uintptr_t, uintptr_t,
                                               uintptr_t, uintptr_t) {
    _exit(134);
}
__attribute__((ms_abi)) int32_t shim_not_supported() {
    return static_cast<int32_t>(NtStatus::NotSupported);
}

// --- Sync, IRQL, DPC, Timers, Threads ---
__attribute__((ms_abi)) void shim_KeInitializeEvent(void* event, int type,
                                                    int state) {
    std::lock_guard<std::mutex> lk(rt().mu);
    rt().events[event] =
        std::make_unique<kernel::KernelEvent>(type == 0, state != 0);
}
__attribute__((ms_abi)) int32_t shim_KeSetEvent(void* event, int, int) {
    std::lock_guard<std::mutex> lk(rt().mu);
    auto it = rt().events.find(event);
    if (it != rt().events.end()) it->second->set();
    return 0;
}
__attribute__((ms_abi)) void shim_KeClearEvent(void* event) {
    std::lock_guard<std::mutex> lk(rt().mu);
    auto it = rt().events.find(event);
    if (it != rt().events.end()) it->second->reset();
}
__attribute__((ms_abi)) int32_t shim_KeResetEvent(void* event) {
    std::lock_guard<std::mutex> lk(rt().mu);
    auto it = rt().events.find(event);
    if (it != rt().events.end()) it->second->reset();
    return 0;
}
__attribute__((ms_abi)) void shim_KeInitializeMutex(void* mtx, uint32_t) {
    std::lock_guard<std::mutex> lk(rt().mu);
    rt().mutexes[mtx] = std::make_unique<kernel::KernelMutex>();
}
__attribute__((ms_abi)) int32_t shim_KeReleaseMutex(void* mtx, uint8_t) {
    std::lock_guard<std::mutex> lk(rt().mu);
    auto it = rt().mutexes.find(mtx);
    if (it != rt().mutexes.end()) it->second->release();
    return 0;
}
__attribute__((ms_abi)) void shim_KeInitializeSemaphore(void* sem,
                                                        int32_t count,
                                                        int32_t limit) {
    std::lock_guard<std::mutex> lk(rt().mu);
    rt().semaphores[sem] =
        std::make_unique<kernel::KernelSemaphore>(count, limit > 0 ? limit : 1);
}
__attribute__((ms_abi)) int32_t shim_KeReleaseSemaphore(void* sem, int32_t,
                                                        int32_t adj, uint8_t) {
    std::lock_guard<std::mutex> lk(rt().mu);
    auto it = rt().semaphores.find(sem);
    if (it != rt().semaphores.end()) it->second->release(adj > 0 ? adj : 1);
    return 0;
}
__attribute__((ms_abi)) int32_t shim_KeWaitForSingleObject(
    void* obj, int /*reason*/, int /*mode*/, uint8_t /*alertable*/,
    const int64_t* timeout) {
    std::chrono::milliseconds wait_ms(50);
    if (timeout) {
        if (*timeout == 0) wait_ms = std::chrono::milliseconds(0);
        else if (*timeout < 0) {
            int64_t ms = (-*timeout) / 10000;
            wait_ms = std::chrono::milliseconds(std::min<int64_t>(ms, 500));
        }
    }
    kernel::KernelEvent* ev = nullptr;
    kernel::KernelMutex* mtx = nullptr;
    kernel::KernelSemaphore* sem = nullptr;
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        if (auto it = rt().events.find(obj); it != rt().events.end())
            ev = it->second.get();
        else if (auto it2 = rt().mutexes.find(obj); it2 != rt().mutexes.end())
            mtx = it2->second.get();
        else if (auto it3 = rt().semaphores.find(obj); it3 != rt().semaphores.end())
            sem = it3->second.get();
    }
    if (ev) return static_cast<int32_t>(ev->wait(wait_ms));
    if (mtx) return static_cast<int32_t>(mtx->wait(wait_ms));
    if (sem) return static_cast<int32_t>(sem->wait(wait_ms));
    return 0;
}
__attribute__((ms_abi)) void shim_ExAcquireFastMutex(void* fm) {
    std::mutex* m = nullptr;
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        auto& ptr = rt().spinlocks[fm];
        if (!ptr) ptr = std::make_unique<std::mutex>();
        m = ptr.get();
    }
    m->lock();
}
__attribute__((ms_abi)) void shim_ExReleaseFastMutex(void* fm) {
    std::mutex* m = nullptr;
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        auto it = rt().spinlocks.find(fm);
        if (it != rt().spinlocks.end()) m = it->second.get();
    }
    if (m) m->unlock();
}
__attribute__((ms_abi)) void shim_KeInitializeSpinLock(void* sl) {
    if (sl) std::memset(sl, 0, sizeof(uintptr_t));
}
__attribute__((ms_abi)) uint8_t shim_KeAcquireSpinLockRaiseToDpc(void*) {
    uint8_t prev = rt().current_irql;
    rt().current_irql = 2;
    return prev;
}
__attribute__((ms_abi)) void shim_KeReleaseSpinLock(void*, uint8_t old_irql) {
    rt().current_irql = old_irql;
}
__attribute__((ms_abi)) uint8_t shim_KfRaiseIrql(uint8_t new_irql) {
    uint8_t prev = rt().current_irql;
    rt().current_irql = new_irql;
    return prev;
}
__attribute__((ms_abi)) void shim_KeLowerIrql(uint8_t old_irql) {
    rt().current_irql = old_irql;
}
__attribute__((ms_abi)) void shim_KeEnterCriticalRegion() {}
__attribute__((ms_abi)) void shim_KeLeaveCriticalRegion() {}
__attribute__((ms_abi)) void shim_KeInitializeDpc(void* dpc, void*, void*) {
    if (dpc) std::memset(dpc, 0, 64);
}
__attribute__((ms_abi)) void shim_KeInitializeTimer(void* timer) {
    if (timer) std::memset(timer, 0, 64);
}
__attribute__((ms_abi)) uint8_t shim_KeSetTimer(void*, int64_t, void*) {
    return 0;
}
__attribute__((ms_abi)) uint8_t shim_KeSetTimerEx(void*, int64_t, int32_t, void*) {
    return 0;
}
__attribute__((ms_abi)) uint8_t shim_KeCancelTimer(void*) { return 0; }
__attribute__((ms_abi)) int32_t shim_KeSetPriorityThread(void*, int32_t prio) {
    return prio;
}
__attribute__((ms_abi)) void shim_IoAcquireCancelSpinLock(uint8_t* irql) {
    if (irql) *irql = rt().current_irql;
    rt().current_irql = 2;
}
__attribute__((ms_abi)) void shim_IoReleaseCancelSpinLock(uint8_t irql) {
    rt().current_irql = irql;
}
__attribute__((ms_abi)) int32_t shim_PsCreateSystemThread(
    void** handle_out, uint32_t, void*, void*, void*, void*, void*) {
    if (handle_out) *handle_out = reinterpret_cast<void*>(0x2001);
    return 0;
}
__attribute__((ms_abi)) int32_t shim_PsTerminateSystemThread(int32_t status) {
    return status;
}

// --- I/O Manager, PnP, Power, RemoveLock, Registry, Objects ---
__attribute__((ms_abi)) int32_t shim_IoCreateDevice(
    void* driver_object, uint32_t ext_size, void* /*device_name*/,
    uint32_t device_type, uint32_t /*characteristics*/, int /*exclusive*/,
    void** out_device) {
    if (!out_device) return static_cast<int32_t>(NtStatus::InvalidParameter);
    size_t total = LONGENE_NT_DEVICE_OBJECT_SIZE + ext_size;
    auto* dev = static_cast<uint8_t*>(shim_pool().allocate(
        PoolType::NonPagedNx, total, 0x5645444c /*'LDEV'*/));
    if (!dev) return static_cast<int32_t>(NtStatus::InsufficientResources);
    uint16_t type = LONGENE_NT_DEVICE_TYPE;
    uint16_t sz = LONGENE_NT_DEVICE_OBJECT_SIZE;
    std::memcpy(dev + 0, &type, 2);
    std::memcpy(dev + 2, &sz, 2);
    std::memcpy(dev + LONGENE_NT_DEVICE_OBJECT_DRIVER_OFFSET, &driver_object, sizeof(driver_object));
    void* ext_ptr = ext_size ? (dev + LONGENE_NT_DEVICE_OBJECT_SIZE) : nullptr;
    std::memcpy(dev + LONGENE_NT_DEVICE_OBJECT_EXTENSION_OFFSET, &ext_ptr, sizeof(ext_ptr));
    std::memcpy(dev + LONGENE_NT_DEVICE_OBJECT_DEVTYPE_OFFSET, &device_type, 4);
    dev[LONGENE_NT_DEVICE_OBJECT_STACKSIZE_OFFSET] = 2;
    if (driver_object) {
        auto* drv = static_cast<uint8_t*>(driver_object);
        void* prev_dev = nullptr;
        std::memcpy(&prev_dev, drv + LONGENE_NT_DRIVER_OBJECT_DEVICE_OFFSET, sizeof(prev_dev));
        std::memcpy(dev + LONGENE_NT_DEVICE_OBJECT_NEXT_OFFSET, &prev_dev, sizeof(prev_dev));
        void* dev_ptr = dev;
        std::memcpy(drv + LONGENE_NT_DRIVER_OBJECT_DEVICE_OFFSET, &dev_ptr, sizeof(dev_ptr));
    }
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        rt().last_device = dev;
    }
    *out_device = dev;
    return 0;
}
__attribute__((ms_abi)) void shim_IoDeleteDevice(void* device) {
    if (!device) return;
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        if (rt().last_device == device) rt().last_device = nullptr;
    }
    shim_pool().free(device);
}
__attribute__((ms_abi)) int32_t shim_IoCreateSymbolicLink(void*, void*) {
    return 0;
}
__attribute__((ms_abi)) int32_t shim_IoDeleteSymbolicLink(void*) { return 0; }
__attribute__((ms_abi)) void* shim_IoAttachDeviceToDeviceStack(void* src,
                                                               void* target) {
    if (src) {
        auto* s = static_cast<uint8_t*>(src);
        uint8_t target_stack = target
            ? static_cast<uint8_t*>(target)[LONGENE_NT_DEVICE_OBJECT_STACKSIZE_OFFSET]
            : 1;
        s[LONGENE_NT_DEVICE_OBJECT_STACKSIZE_OFFSET] =
            static_cast<uint8_t>(target_stack + 1);
    }
    return target ? target : src;
}
__attribute__((ms_abi)) void shim_IoDetachDevice(void*) {}
__attribute__((ms_abi)) int32_t shim_IoRegisterDeviceInterface(
    void*, const void*, const LONGENE_UNICODE_STRING*,
    LONGENE_UNICODE_STRING* out_symlink) {
    if (out_symlink) {
        static const char16_t kSym[] = u"\\??\\LongeneUsbDongle0";
        size_t bytes = sizeof(kSym);
        auto* buf = static_cast<uint16_t*>(shim_pool().allocate(
            PoolType::Paged, bytes, 0x4946434c /*'LIFC'*/));
        if (!buf) return static_cast<int32_t>(NtStatus::InsufficientResources);
        std::memcpy(buf, kSym, bytes);
        out_symlink->Buffer = buf;
        out_symlink->Length = static_cast<uint16_t>(bytes - 2);
        out_symlink->MaximumLength = static_cast<uint16_t>(bytes);
    }
    return 0;
}
__attribute__((ms_abi)) int32_t shim_IoSetDeviceInterfaceState(
    LONGENE_UNICODE_STRING*, uint8_t) {
    return 0;
}
__attribute__((ms_abi)) int32_t shim_IoGetDeviceInterfaces(
    const void*, void*, uint32_t, uint16_t** out_list) {
    if (out_list) {
        auto* buf = static_cast<uint16_t*>(shim_pool().allocate(
            PoolType::Paged, 4, 0x49464c54));
        if (!buf) return static_cast<int32_t>(NtStatus::InsufficientResources);
        buf[0] = 0;
        buf[1] = 0;
        *out_list = buf;
    }
    return 0;
}
__attribute__((ms_abi)) int32_t shim_IoRegisterPlugPlayNotification(
    int, uint32_t, void*, void*, void*, void*, void** entry_out) {
    if (entry_out) *entry_out = reinterpret_cast<void*>(0x3001);
    return 0;
}
__attribute__((ms_abi)) int32_t shim_IoUnregisterPlugPlayNotification(void*) {
    return 0;
}
__attribute__((ms_abi)) void shim_IoInitializeRemoveLockEx(
    void* lock, uint32_t, uint32_t, uint32_t, uint32_t size) {
    if (lock && size) std::memset(lock, 0, size);
}
__attribute__((ms_abi)) int32_t shim_IoAcquireRemoveLockEx(
    void*, void*, const char*, uint32_t, uint32_t) {
    return 0;
}
__attribute__((ms_abi)) void shim_IoReleaseRemoveLockEx(void*, void*, uint32_t) {}
__attribute__((ms_abi)) void shim_IoReleaseRemoveLockAndWaitEx(void*, void*, uint32_t) {}
__attribute__((ms_abi)) void* shim_IoAllocateIrp(int8_t stack_size, uint8_t) {
    uint8_t count = stack_size > 0 ? static_cast<uint8_t>(stack_size) : 2;
    size_t total = LONGENE_NT_IRP_SIZE + count * LONGENE_NT_STACK_SIZE;
    auto* irp = static_cast<uint8_t*>(shim_pool().allocate(
        PoolType::NonPagedNx, total, 0x5052494c /*'LIRP'*/));
    if (!irp) return nullptr;
    uint16_t type = LONGENE_NT_IRP_TYPE;
    uint16_t sz = static_cast<uint16_t>(total);
    std::memcpy(irp + 0, &type, 2);
    std::memcpy(irp + 2, &sz, 2);
    irp[LONGENE_NT_IRP_STACK_COUNT_OFFSET] = count;
    irp[LONGENE_NT_IRP_CURRENT_LOC_OFFSET] = static_cast<uint8_t>(count + 1);
    uint8_t* stack_end = irp + LONGENE_NT_IRP_SIZE + count * LONGENE_NT_STACK_SIZE;
    std::memcpy(irp + LONGENE_NT_IRP_CURRENT_STACK_OFFSET, &stack_end, sizeof(stack_end));
    return irp;
}
__attribute__((ms_abi)) void shim_IoInitializeIrp(void* irp_ptr,
                                                  uint16_t packet_size,
                                                  int8_t stack_size) {
    if (!irp_ptr) return;
    std::memset(irp_ptr, 0, packet_size);
    auto* irp = static_cast<uint8_t*>(irp_ptr);
    uint16_t type = LONGENE_NT_IRP_TYPE;
    std::memcpy(irp + 0, &type, 2);
    std::memcpy(irp + 2, &packet_size, 2);
    uint8_t count = stack_size > 0 ? static_cast<uint8_t>(stack_size) : 1;
    irp[LONGENE_NT_IRP_STACK_COUNT_OFFSET] = count;
    irp[LONGENE_NT_IRP_CURRENT_LOC_OFFSET] = static_cast<uint8_t>(count + 1);
    uint8_t* stack_end = irp + LONGENE_NT_IRP_SIZE + count * LONGENE_NT_STACK_SIZE;
    std::memcpy(irp + LONGENE_NT_IRP_CURRENT_STACK_OFFSET, &stack_end, sizeof(stack_end));
}
__attribute__((ms_abi)) void shim_IoFreeIrp(void* irp) {
    if (irp) shim_pool().free(irp);
}
__attribute__((ms_abi)) uint8_t shim_IoCancelIrp(void*) { return 1; }
__attribute__((ms_abi)) void* shim_IoBuildDeviceIoControlRequest(
    uint32_t ioctl_code, void* /*device*/, void* in_buf, uint32_t in_len,
    void* out_buf, uint32_t out_len, uint8_t internal_flag, void* event,
    void* iosb) {
    auto* irp = static_cast<uint8_t*>(shim_IoAllocateIrp(2, 0));
    if (!irp) return nullptr;
    std::memcpy(irp + LONGENE_NT_IRP_SYSTEM_BUFFER_OFFSET, &in_buf, sizeof(in_buf));
    std::memcpy(irp + LONGENE_NT_IRP_USER_BUFFER_OFFSET, &out_buf, sizeof(out_buf));
    std::memcpy(irp + LONGENE_NT_IRP_USER_IOSB_OFFSET, &iosb, sizeof(iosb));
    std::memcpy(irp + LONGENE_NT_IRP_USER_EVENT_OFFSET, &event, sizeof(event));
    uint8_t* next_stack = irp + LONGENE_NT_IRP_SIZE + LONGENE_NT_STACK_SIZE;
    next_stack[LONGENE_NT_STACK_MAJOR_OFFSET] = internal_flag
        ? LONGENE_IRP_MJ_INTERNAL_DEVICE_CONTROL
        : LONGENE_IRP_MJ_DEVICE_CONTROL;
    std::memcpy(next_stack + LONGENE_NT_STACK_OUTPUT_LENGTH_OFFSET, &out_len, 4);
    std::memcpy(next_stack + LONGENE_NT_STACK_INPUT_LENGTH_OFFSET, &in_len, 4);
    std::memcpy(next_stack + LONGENE_NT_STACK_IOCTL_CODE_OFFSET, &ioctl_code, 4);
    return irp;
}
__attribute__((ms_abi)) void* shim_IoBuildAsynchronousFsdRequest(
    uint32_t major, void*, void* buf, uint32_t len, void*, void* iosb) {
    auto* irp = static_cast<uint8_t*>(shim_IoAllocateIrp(2, 0));
    if (!irp) return nullptr;
    std::memcpy(irp + LONGENE_NT_IRP_SYSTEM_BUFFER_OFFSET, &buf, sizeof(buf));
    std::memcpy(irp + LONGENE_NT_IRP_USER_IOSB_OFFSET, &iosb, sizeof(iosb));
    uint8_t* next_stack = irp + LONGENE_NT_IRP_SIZE + LONGENE_NT_STACK_SIZE;
    next_stack[LONGENE_NT_STACK_MAJOR_OFFSET] = static_cast<uint8_t>(major);
    std::memcpy(next_stack + LONGENE_NT_STACK_OUTPUT_LENGTH_OFFSET, &len, 4);
    return irp;
}
__attribute__((ms_abi)) void shim_IofCompleteRequest(void* irp_ptr,
                                                     int8_t /*boost*/) {
    if (!irp_ptr) return;
    auto* irp = static_cast<uint8_t*>(irp_ptr);
    void* user_iosb = nullptr;
    void* user_event = nullptr;
    std::memcpy(&user_iosb, irp + LONGENE_NT_IRP_USER_IOSB_OFFSET, sizeof(user_iosb));
    std::memcpy(&user_event, irp + LONGENE_NT_IRP_USER_EVENT_OFFSET, sizeof(user_event));
    if (user_iosb)
        std::memcpy(user_iosb, irp + LONGENE_NT_IRP_IO_STATUS_OFFSET, 16);
    if (user_event) shim_KeSetEvent(user_event, 0, 0);
}
__attribute__((ms_abi)) int32_t shim_IofCallDriver(void* device, void* irp_ptr) {
    if (!irp_ptr) return static_cast<int32_t>(NtStatus::InvalidParameter);
    auto* irp = static_cast<uint8_t*>(irp_ptr);
    uint8_t* cur_stack = nullptr;
    std::memcpy(&cur_stack, irp + LONGENE_NT_IRP_CURRENT_STACK_OFFSET, sizeof(cur_stack));
    if (!cur_stack) return 0;
    // Advance stack pointer down one slot (next -> current) as real IofCallDriver does.
    uint8_t* next_stack = cur_stack - LONGENE_NT_STACK_SIZE;
    std::memcpy(irp + LONGENE_NT_IRP_CURRENT_STACK_OFFSET, &next_stack, sizeof(next_stack));
    uint8_t major = next_stack[LONGENE_NT_STACK_MAJOR_OFFSET];
    uint32_t ioctl = 0;
    std::memcpy(&ioctl, next_stack + LONGENE_NT_STACK_IOCTL_CODE_OFFSET, 4);

    int32_t status = 0;
    if (major == LONGENE_IRP_MJ_INTERNAL_DEVICE_CONTROL &&
        ioctl == LONGENE_IOCTL_INTERNAL_USB_SUBMIT_URB) {
        uint8_t* urb = nullptr;
        std::memcpy(&urb, next_stack + 8, sizeof(urb));  // Parameters.Others.Argument1
        status = submit_windows_urb(urb);
    } else if (major == LONGENE_IRP_MJ_PNP || major == LONGENE_IRP_MJ_POWER) {
        status = 0;
    }
    std::memcpy(irp + LONGENE_NT_IRP_IO_STATUS_OFFSET, &status, 4);
    void* completion = nullptr;
    void* ctx = nullptr;
    std::memcpy(&completion, cur_stack + LONGENE_NT_STACK_COMPLETION_OFFSET, sizeof(completion));
    std::memcpy(&ctx, cur_stack + LONGENE_NT_STACK_CONTEXT_OFFSET, sizeof(ctx));
    if (completion) {
        using CompFn = __attribute__((ms_abi)) int32_t (*)(void*, void*, void*);
        reinterpret_cast<CompFn>(completion)(device, irp_ptr, ctx);
    }
    shim_IofCompleteRequest(irp_ptr, 0);
    return status;
}
__attribute__((ms_abi)) void shim_PoStartNextPowerIrp(void*) {}
__attribute__((ms_abi)) int32_t shim_PoSetPowerState(void*, int, int state) {
    return state;
}
__attribute__((ms_abi)) int32_t shim_PoRequestPowerIrp(
    void*, uint8_t, int, void*, void*, void**) {
    return 0;
}
__attribute__((ms_abi)) void* shim_IoAllocateErrorLogEntry(void*, uint8_t size) {
    return shim_pool().allocate(PoolType::NonPagedNx, size ? size : 64, 0x474f4c4c);
}
__attribute__((ms_abi)) void shim_IoWriteErrorLogEntry(void* entry) {
    if (entry) shim_pool().free(entry);
}
__attribute__((ms_abi)) void shim_ObfReferenceObject(void*) {}
__attribute__((ms_abi)) void shim_ObfDereferenceObject(void*) {}
__attribute__((ms_abi)) int32_t shim_ObReferenceObjectByHandle(
    void* handle, uint32_t, void*, int8_t, void** obj_out, void*) {
    if (obj_out) *obj_out = handle ? handle : reinterpret_cast<void*>(0x4001);
    return 0;
}
__attribute__((ms_abi)) void shim_IoAcquireVpbSpinLock(uint8_t* irql) {
    if (irql) *irql = rt().current_irql;
}
__attribute__((ms_abi)) void shim_IoReleaseVpbSpinLock(uint8_t irql) {
    rt().current_irql = irql;
}
__attribute__((ms_abi)) int32_t shim_IoGetDeviceObjectPointer(
    LONGENE_UNICODE_STRING*, uint32_t, void** file_out, void** dev_out) {
    if (file_out) *file_out = nullptr;
    if (dev_out) *dev_out = nullptr;
    return static_cast<int32_t>(NtStatus::ObjectNameNotFound);
}
struct WinObjectAttributes {
    uint32_t Length;
    void* RootDirectory;
    LONGENE_UNICODE_STRING* ObjectName;
    uint32_t Attributes;
    void* SecurityDescriptor;
    void* SecurityQualityOfService;
};

static std::mutex g_reg_handles_mu;
static uintptr_t g_next_reg_handle = 0x52454700u;
static std::unordered_map<void*, std::string> g_reg_handles;

static std::string resolve_reg_oa(void* oa_ptr) {
    if (!oa_ptr) return "";
    auto* oa = static_cast<WinObjectAttributes*>(oa_ptr);
    std::string sub = utf16_to_ascii(oa->ObjectName);
    if (oa->RootDirectory) {
        std::lock_guard<std::mutex> lk(g_reg_handles_mu);
        if (auto it = g_reg_handles.find(oa->RootDirectory); it != g_reg_handles.end())
            return sub.empty() ? it->second : it->second + "\\" + sub;
    }
    return sub;
}

__attribute__((ms_abi)) int32_t shim_ZwOpenKey(void** handle_out, uint32_t, void* oa) {
    if (handle_out) *handle_out = nullptr;
    std::string key = resolve_reg_oa(oa);
    if (key.empty() || !active_driver_registry().has_key(key))
        return static_cast<int32_t>(NtStatus::ObjectNameNotFound);
    std::lock_guard<std::mutex> lk(g_reg_handles_mu);
    void* h = reinterpret_cast<void*>(++g_next_reg_handle);
    g_reg_handles[h] = DriverRegistry::normalize_key(key);
    if (handle_out) *handle_out = h;
    return 0;
}
__attribute__((ms_abi)) int32_t shim_ZwCreateKey(
    void** handle_out, uint32_t, void* oa, uint32_t, LONGENE_UNICODE_STRING*,
    uint32_t, uint32_t* disposition) {
    std::string key = resolve_reg_oa(oa);
    if (key.empty()) return static_cast<int32_t>(NtStatus::InvalidParameter);
    bool existed = active_driver_registry().has_key(key);
    std::lock_guard<std::mutex> lk(g_reg_handles_mu);
    void* h = reinterpret_cast<void*>(++g_next_reg_handle);
    g_reg_handles[h] = DriverRegistry::normalize_key(key);
    if (handle_out) *handle_out = h;
    if (disposition) *disposition = existed ? 2u /* REG_OPENED_EXISTING_KEY */ : 1u /* REG_CREATED_NEW_KEY */;
    return 0;
}
__attribute__((ms_abi)) int32_t shim_ZwQueryValueKey(
    void* handle, LONGENE_UNICODE_STRING* value_name, int info_class,
    void* out_buf, uint32_t out_len, uint32_t* res_len) {
    if (res_len) *res_len = 0;
    std::string key;
    {
        std::lock_guard<std::mutex> lk(g_reg_handles_mu);
        auto it = g_reg_handles.find(handle);
        if (it == g_reg_handles.end())
            return static_cast<int32_t>(NtStatus::InvalidHandle);
        key = it->second;
    }
    std::string name = utf16_to_ascii(value_name);
    auto val = active_driver_registry().query(key, name);
    if (!val) return static_cast<int32_t>(NtStatus::ObjectNameNotFound);

    if (info_class == 2 /* KeyValuePartialInformation */) {
        // Layout: TitleIndex(u32), Type(u32), DataLength(u32), Data[...]
        uint32_t needed = 12u + static_cast<uint32_t>(val->data.size());
        if (res_len) *res_len = needed;
        if (!out_buf || out_len < needed)
            return static_cast<int32_t>(NtStatus::BufferTooSmall);
        auto* p = static_cast<uint8_t*>(out_buf);
        uint32_t zero = 0;
        uint32_t type = static_cast<uint32_t>(val->type);
        uint32_t dlen = static_cast<uint32_t>(val->data.size());
        std::memcpy(p + 0, &zero, 4);
        std::memcpy(p + 4, &type, 4);
        std::memcpy(p + 8, &dlen, 4);
        if (!val->data.empty()) std::memcpy(p + 12, val->data.data(), val->data.size());
        return 0;
    }
    // KeyValueFullInformation (class 1) or Basic
    uint32_t needed = 20u + static_cast<uint32_t>(val->data.size());
    if (res_len) *res_len = needed;
    if (!out_buf || out_len < needed)
        return static_cast<int32_t>(NtStatus::BufferTooSmall);
    auto* p = static_cast<uint8_t*>(out_buf);
    std::memset(p, 0, 20);
    uint32_t type = static_cast<uint32_t>(val->type);
    uint32_t data_off = 20u;
    uint32_t dlen = static_cast<uint32_t>(val->data.size());
    std::memcpy(p + 4, &type, 4);
    std::memcpy(p + 8, &data_off, 4);
    std::memcpy(p + 12, &dlen, 4);
    if (!val->data.empty()) std::memcpy(p + 20, val->data.data(), val->data.size());
    return 0;
}
__attribute__((ms_abi)) int32_t shim_ZwSetValueKey(
    void* handle, LONGENE_UNICODE_STRING* value_name, uint32_t, uint32_t type,
    void* data, uint32_t data_len) {
    std::string key;
    {
        std::lock_guard<std::mutex> lk(g_reg_handles_mu);
        auto it = g_reg_handles.find(handle);
        if (it == g_reg_handles.end())
            return static_cast<int32_t>(NtStatus::InvalidHandle);
        key = it->second;
    }
    std::string name = utf16_to_ascii(value_name);
    if (type == 4 && data && data_len >= 4) {
        uint32_t dv = 0;
        std::memcpy(&dv, data, 4);
        active_driver_registry().set_dword(key, name, dv);
    } else if (data && data_len > 0) {
        std::vector<uint8_t> bytes(static_cast<uint8_t*>(data),
                                   static_cast<uint8_t*>(data) + data_len);
        active_driver_registry().set_binary(key, name, std::move(bytes));
    }
    return 0;
}
__attribute__((ms_abi)) int32_t shim_ZwClose(void* handle) {
    std::lock_guard<std::mutex> lk(g_reg_handles_mu);
    g_reg_handles.erase(handle);
    return 0;
}
__attribute__((ms_abi)) int32_t shim_RtlQueryRegistryValues(
    uint32_t, const uint16_t*, void*, void*, void*) {
    return static_cast<int32_t>(NtStatus::ObjectNameNotFound);
}
__attribute__((ms_abi)) int32_t shim_ZwCreateFile(
    void** handle_out, uint32_t, void*, void*, void*, uint32_t, uint32_t,
    uint32_t, uint32_t, void*, uint32_t) {
    if (handle_out) *handle_out = nullptr;
    return static_cast<int32_t>(NtStatus::ObjectNameNotFound);
}
__attribute__((ms_abi)) int32_t shim_ZwReadFile(
    void*, void*, void*, void*, void*, void*, uint32_t, void*, void*) {
    return static_cast<int32_t>(NtStatus::NotSupported);
}
__attribute__((ms_abi)) int32_t shim_ZwWriteFile(
    void*, void*, void*, void*, void*, void*, uint32_t, void*, void*) {
    return static_cast<int32_t>(NtStatus::NotSupported);
}
__attribute__((ms_abi)) int32_t shim_ZwDeleteFile(void*) {
    return static_cast<int32_t>(NtStatus::ObjectNameNotFound);
}
__attribute__((ms_abi)) int32_t shim_ZwQueryInformationFile(
    void*, void*, void*, uint32_t, int) {
    return static_cast<int32_t>(NtStatus::NotSupported);
}
__attribute__((ms_abi)) int32_t shim_ZwOpenSymbolicLinkObject(
    void** handle_out, uint32_t, void*) {
    if (handle_out) *handle_out = nullptr;
    return static_cast<int32_t>(NtStatus::ObjectNameNotFound);
}
__attribute__((ms_abi)) int32_t shim_ZwQuerySymbolicLinkObject(
    void*, LONGENE_UNICODE_STRING*, uint32_t*) {
    return static_cast<int32_t>(NtStatus::ObjectNameNotFound);
}
__attribute__((ms_abi)) int32_t shim_RtlVolumeDeviceToDosName(
    void*, LONGENE_UNICODE_STRING*) {
    return static_cast<int32_t>(NtStatus::NotSupported);
}
__attribute__((ms_abi)) int32_t shim_RtlCreateSecurityDescriptor(void* sd,
                                                                 uint32_t) {
    if (sd) std::memset(sd, 0, 40);
    return 0;
}
__attribute__((ms_abi)) int32_t shim_RtlSetDaclSecurityDescriptor(
    void*, uint8_t, void*, uint8_t) {
    return 0;
}
__attribute__((ms_abi)) uint8_t shim_RtlValidSecurityDescriptor(void* sd) {
    return sd != nullptr ? 1 : 0;
}
__attribute__((ms_abi)) int32_t shim_RtlCreateAcl(void* acl, uint32_t len,
                                                  uint32_t) {
    if (acl && len) std::memset(acl, 0, len);
    return 0;
}
__attribute__((ms_abi)) int32_t shim_RtlAddAccessAllowedAce(
    void*, uint32_t, uint32_t, void*) {
    return 0;
}
__attribute__((ms_abi)) int32_t shim_RtlInitializeSid(void* sid, void*,
                                                      uint8_t count) {
    if (sid) std::memset(sid, 0, 8 + count * 4);
    return 0;
}
__attribute__((ms_abi)) uint8_t shim_RtlValidSid(void* sid) {
    return sid != nullptr ? 1 : 0;
}
__attribute__((ms_abi)) uint32_t shim_RtlLengthSid(void*) { return 16; }

// --- USBD.SYS clean-room descriptor parser & URB builders ---
__attribute__((ms_abi)) void shim_USBD_GetUSBDIVersion(uint32_t* ver_info) {
    if (!ver_info) return;
    ver_info[0] = 0x00000600u;  // USBDI_Version (Win7+/Win10)
    ver_info[1] = 0x00000200u;  // Supported_USB_Version (USB 2.0)
}
__attribute__((ms_abi)) void* shim_USBD_ParseConfigurationDescriptorEx(
    const uint8_t* cfg_desc, const uint8_t* start_pos, int32_t iface_num,
    int32_t alt_setting, int32_t iface_class, int32_t iface_subclass,
    int32_t iface_proto) {
    if (!cfg_desc) return nullptr;
    uint16_t total_len = static_cast<uint16_t>(cfg_desc[2] | (cfg_desc[3] << 8));
    const uint8_t* end = cfg_desc + total_len;
    const uint8_t* p = start_pos ? start_pos : cfg_desc;
    while (p + 2 <= end) {
        uint8_t blen = p[0];
        uint8_t btype = p[1];
        if (blen < 2 || p + blen > end) break;
        if (btype == 4 /* USB_INTERFACE_DESCRIPTOR_TYPE */ && blen >= 9) {
            bool match = true;
            if (iface_num != -1 && p[2] != iface_num) match = false;
            if (alt_setting != -1 && p[3] != alt_setting) match = false;
            if (iface_class != -1 && p[5] != iface_class) match = false;
            if (iface_subclass != -1 && p[6] != iface_subclass) match = false;
            if (iface_proto != -1 && p[7] != iface_proto) match = false;
            if (match) return const_cast<uint8_t*>(p);
        }
        p += blen;
    }
    return nullptr;
}
__attribute__((ms_abi)) void* shim_USBD_ParseConfigurationDescriptor(
    const uint8_t* cfg_desc, uint8_t iface_num, uint8_t alt_setting) {
    return shim_USBD_ParseConfigurationDescriptorEx(
        cfg_desc, cfg_desc, iface_num, alt_setting, -1, -1, -1);
}
__attribute__((ms_abi)) void* shim_USBD_CreateConfigurationRequestEx(
    void* cfg_desc, void* /*iface_list*/) {
    auto* urb = static_cast<uint8_t*>(shim_pool().allocate(
        PoolType::NonPagedNx, 256, 0x4252554c /*'LURB'*/));
    if (!urb) return nullptr;
    uint16_t len = 256;
    uint16_t fn = 0;  // URB_FUNCTION_SELECT_CONFIGURATION
    std::memcpy(urb + 0, &len, 2);
    std::memcpy(urb + 2, &fn, 2);
    std::memcpy(urb + 0x18, &cfg_desc, sizeof(cfg_desc));
    return urb;
}
__attribute__((ms_abi)) void* shim_USBD_CreateConfigurationRequest(
    void* cfg_desc, uint16_t* size_out) {
    if (size_out) *size_out = 256;
    return shim_USBD_CreateConfigurationRequestEx(cfg_desc, nullptr);
}

// --- KMDF shims + WDFLDR function-table binding wired to KmdfDriver ---
__attribute__((ms_abi)) int32_t shim_WdfDriverCreate(
    void*, void*, void* config, void** out_driver) {
    if (!out_driver) return static_cast<int32_t>(NtStatus::InvalidParameter);
    void* handle = shim_pool().allocate(PoolType::NonPagedNx, 256,
                                        0x4644574c /*'LWDF'*/);
    if (!handle) return static_cast<int32_t>(NtStatus::InsufficientResources);
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        rt().kmdf_driver_handle = handle;
        if (config) {
            // WDF_DRIVER_CONFIG: Size(u32)+pad at 0, EvtDriverDeviceAdd at +8.
            void* dev_add = nullptr;
            std::memcpy(&dev_add, static_cast<uint8_t*>(config) + 8, sizeof(dev_add));
            if (dev_add) rt().kmdf_device_add_cb = dev_add;
        }
    }
    *out_driver = handle;
    return 0;
}
__attribute__((ms_abi)) int32_t shim_WdfDeviceCreate(void** device_init,
                                                     void*, void** out_device) {
    (void)device_init;
    if (!out_device) return static_cast<int32_t>(NtStatus::InvalidParameter);
    void* handle = shim_pool().allocate(PoolType::NonPagedNx, 256,
                                        0x5644574c /*'LWDV'*/);
    if (!handle) return static_cast<int32_t>(NtStatus::InsufficientResources);
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        rt().kmdf_driver.add_device("KmdfDevice");
    }
    *out_device = handle;
    return 0;
}
__attribute__((ms_abi)) int32_t shim_WdfIoQueueCreate(
    void*, void* config, void*, void** out_queue) {
    if (!out_queue) return static_cast<int32_t>(NtStatus::InvalidParameter);
    void* handle = shim_pool().allocate(PoolType::NonPagedNx, 256,
                                        0x5144574c /*'LWDQ'*/);
    if (!handle) return static_cast<int32_t>(NtStatus::InsufficientResources);
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        rt().kmdf_queue_handle = handle;
        if (config) {
            // WDF_IO_QUEUE_CONFIG (x64): EvtIoDeviceControl at offset 0x28.
            void* ioctl_cb = nullptr;
            std::memcpy(&ioctl_cb, static_cast<uint8_t*>(config) + 0x28, sizeof(ioctl_cb));
            if (ioctl_cb) rt().kmdf_ioctl_cb = ioctl_cb;
        }
        if (!rt().kmdf_driver.devices.empty())
            rt().kmdf_driver.devices.back()->create_queue(true, false);
    }
    *out_queue = handle;
    return 0;
}

// WDFLDR table shims (first parameter is PWDF_DRIVER_GLOBALS).
__attribute__((ms_abi)) int32_t tbl_WdfDriverCreate(
    void* /*globals*/, void* drv_obj, void* reg_path, void* /*attrs*/,
    void* config, void** out) {
    void* handle = nullptr;
    int32_t rc = shim_WdfDriverCreate(drv_obj, reg_path, config, &handle);
    if (out) *out = handle;
    return rc;
}
__attribute__((ms_abi)) int32_t tbl_WdfDeviceCreate(
    void* /*globals*/, void** device_init, void* attrs, void** out) {
    return shim_WdfDeviceCreate(device_init, attrs, out);
}
__attribute__((ms_abi)) int32_t tbl_WdfDeviceCreateSymbolicLink(
    void*, void*, void*) {
    return 0;
}
__attribute__((ms_abi)) int32_t tbl_WdfDeviceCreateDeviceInterface(
    void*, void*, const void*, const void*) {
    return 0;
}
__attribute__((ms_abi)) int32_t tbl_WdfIoQueueCreate(
    void* /*globals*/, void* dev, void* config, void* attrs, void** out) {
    void* handle = nullptr;
    int32_t rc = shim_WdfIoQueueCreate(dev, config, attrs, &handle);
    if (out) *out = handle;
    return rc;
}
__attribute__((ms_abi)) void tbl_WdfRequestComplete(void*, void*,
                                                    int32_t status) {
    std::lock_guard<std::mutex> lk(rt().mu);
    if (rt().active_kmdf_io) {
        rt().active_kmdf_io->completion_status = status;
        rt().active_kmdf_io->completed = true;
    }
}
__attribute__((ms_abi)) void tbl_WdfRequestCompleteWithInformation(
    void*, void*, int32_t status, size_t info) {
    std::lock_guard<std::mutex> lk(rt().mu);
    if (rt().active_kmdf_io) {
        rt().active_kmdf_io->completion_status = status;
        rt().active_kmdf_io->completion_info = info;
        rt().active_kmdf_io->completed = true;
    }
}
__attribute__((ms_abi)) int32_t tbl_WdfRequestRetrieveInputBuffer(
    void* /*globals*/, void*, size_t min_len, void** out_buffer,
    size_t* out_length) {
    if (!out_buffer)
        return static_cast<int32_t>(NtStatus::InvalidParameter);
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        if (rt().active_kmdf_io && rt().active_kmdf_io->input) {
            auto& buf = *rt().active_kmdf_io->input;
            if (buf.size() < min_len)
                return static_cast<int32_t>(NtStatus::BufferTooSmall);
            *out_buffer = buf.empty() ? nullptr : buf.data();
            if (out_length) *out_length = buf.size();
            return 0;
        }
    }
    size_t size = min_len ? min_len : 4096;
    *out_buffer = shim_pool().allocate(PoolType::NonPagedNx, size,
                                       0x5244574c /*'LWDR'*/);
    if (!*out_buffer)
        return static_cast<int32_t>(NtStatus::InsufficientResources);
    if (out_length) *out_length = size;
    return 0;
}
__attribute__((ms_abi)) int32_t tbl_WdfRequestRetrieveOutputBuffer(
    void* /*globals*/, void*, size_t min_len, void** out_buffer,
    size_t* out_length) {
    if (!out_buffer)
        return static_cast<int32_t>(NtStatus::InvalidParameter);
    {
        std::lock_guard<std::mutex> lk(rt().mu);
        if (rt().active_kmdf_io && rt().active_kmdf_io->output) {
            auto& buf = *rt().active_kmdf_io->output;
            if (buf.size() < min_len)
                return static_cast<int32_t>(NtStatus::BufferTooSmall);
            *out_buffer = buf.empty() ? nullptr : buf.data();
            if (out_length) *out_length = buf.size();
            return 0;
        }
    }
    size_t size = min_len ? min_len : 4096;
    *out_buffer = shim_pool().allocate(PoolType::NonPagedNx, size,
                                       0x5244574c /*'LWDR'*/);
    if (!*out_buffer)
        return static_cast<int32_t>(NtStatus::InsufficientResources);
    if (out_length) *out_length = size;
    return 0;
}
__attribute__((ms_abi)) void* tbl_WdfObjectGetTypedContextWorker(
    void* /*globals*/, void* handle, const uint8_t* type_info) {
    size_t ctx_size = 256;
    if (type_info) {
        size_t s = 0;
        std::memcpy(&s, type_info + 16, sizeof(s));
        if (s > 0 && s <= 65536) ctx_size = s;
    }
    std::lock_guard<std::mutex> lk(rt().mu);
    auto& storage = rt().object_contexts[handle];
    if (storage.size() < ctx_size) storage.resize(ctx_size, 0);
    return storage.data();
}
__attribute__((ms_abi)) int32_t shim_WdfVersionBind(void*, void*,
                                                    void* bind_info,
                                                    void* out_globals) {
    if (!bind_info)
        return static_cast<int32_t>(NtStatus::InvalidParameter);
    auto* info = static_cast<uint8_t*>(bind_info);
    uint32_t struct_size = 0, major = 0, minor = 0, func_count = 0;
    void** func_table_slot = nullptr;
    std::memcpy(&struct_size, info + 0, 4);
    std::memcpy(&major, info + 16, 4);
    std::memcpy(&minor, info + 20, 4);
    if (struct_size == 48) {
        // Genuine Windows x64 WDF_BIND_INFO layout (sizeof == 0x30):
        // Size(0), Component(8), Version{Major(16),Minor(20),Build(24)},
        // FuncCount(28), FuncTable(32), Module(40).
        std::memcpy(&func_count, info + 28, 4);
        std::memcpy(&func_table_slot, info + 32, sizeof(func_table_slot));
    } else {
        std::memcpy(&func_count, info + 32, 4);
        std::memcpy(&func_table_slot, info + 40, sizeof(func_table_slot));
    }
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
    // Public KMDF 1.x wdffuncenum table indices.
    set(75, reinterpret_cast<void*>(&tbl_WdfDeviceCreate));
    set(77, reinterpret_cast<void*>(&tbl_WdfDeviceCreateSymbolicLink));
    set(78, reinterpret_cast<void*>(&tbl_WdfDeviceCreateDeviceInterface));
    set(116, reinterpret_cast<void*>(&tbl_WdfDriverCreate));
    set(152, reinterpret_cast<void*>(&tbl_WdfIoQueueCreate));
    set(201, reinterpret_cast<void*>(&tbl_WdfObjectGetTypedContextWorker));
    set(209, reinterpret_cast<void*>(&tbl_WdfObjectGetTypedContextWorker));
    set(263, reinterpret_cast<void*>(&tbl_WdfRequestComplete));
    set(265, reinterpret_cast<void*>(&tbl_WdfRequestCompleteWithInformation));
    set(269, reinterpret_cast<void*>(&tbl_WdfRequestRetrieveInputBuffer));
    set(270, reinterpret_cast<void*>(&tbl_WdfRequestRetrieveOutputBuffer));
    if (func_table_slot) {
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
__attribute__((ms_abi)) int32_t shim_WdfVersionBindClass(void*, void*, void*) {
    return 0;
}
__attribute__((ms_abi)) void shim_WdfVersionUnbindClass(void*, void*, void*) {}

// --- Extended WDK CRT, Version, I/O, Memory, and HAL shims ---
__attribute__((ms_abi)) size_t shim_strlen(const char* s) {
    return s ? std::strlen(s) : 0;
}
__attribute__((ms_abi)) size_t shim_strnlen(const char* s, size_t max_len) {
    if (!s) return 0;
    size_t n = 0;
    while (n < max_len && s[n] != '\0') ++n;
    return n;
}
__attribute__((ms_abi)) char* shim_strcpy(char* dst, const char* src) {
    if (!dst || !src) return dst;
    return std::strcpy(dst, src);
}
__attribute__((ms_abi)) const char* shim_strchr(const char* s, int ch) {
    return s ? std::strchr(s, ch) : nullptr;
}
__attribute__((ms_abi)) size_t shim_mbstowcs(char16_t* dst, const char* src,
                                             size_t max_chars) {
    if (!src) return 0;
    size_t i = 0;
    while (src[i] != '\0' && (!dst || i < max_chars)) {
        if (dst) dst[i] = static_cast<unsigned char>(src[i]);
        ++i;
    }
    if (dst && i < max_chars) dst[i] = 0;
    return i;
}
__attribute__((ms_abi)) int32_t shim_RtlAppendUnicodeToString(
    LONGENE_UNICODE_STRING* dst, const char16_t* src) {
    if (!dst) return static_cast<int32_t>(NtStatus::InvalidParameter);
    if (!src) return 0;
    size_t add_chars = 0;
    while (src[add_chars] != 0) ++add_chars;
    size_t add_bytes = add_chars * 2;
    if (static_cast<size_t>(dst->Length) + add_bytes > dst->MaximumLength)
        return static_cast<int32_t>(NtStatus::BufferTooSmall);
    if (dst->Buffer && add_bytes > 0) {
        std::memcpy(reinterpret_cast<uint8_t*>(dst->Buffer) + dst->Length, src,
                    add_bytes);
        dst->Length = static_cast<uint16_t>(dst->Length + add_bytes);
        if (dst->Length + 2 <= dst->MaximumLength)
            dst->Buffer[dst->Length / 2] = 0;
    }
    return 0;
}
__attribute__((ms_abi)) int32_t shim_RtlIntegerToUnicodeString(
    uint32_t value, uint32_t base, LONGENE_UNICODE_STRING* dst) {
    if (!dst || !dst->Buffer) return static_cast<int32_t>(NtStatus::InvalidParameter);
    if (base == 0) base = 10;
    if (base != 2 && base != 8 && base != 10 && base != 16)
        return static_cast<int32_t>(NtStatus::InvalidParameter);
    char tmp[40];
    size_t n = 0;
    if (value == 0) {
        tmp[n++] = '0';
    } else {
        static const char kDigits[] = "0123456789ABCDEF";
        while (value > 0 && n < sizeof(tmp)) {
            tmp[n++] = kDigits[value % base];
            value /= base;
        }
    }
    if (n * 2 > dst->MaximumLength)
        return static_cast<int32_t>(NtStatus::BufferTooSmall);
    for (size_t i = 0; i < n; ++i)
        dst->Buffer[i] = static_cast<char16_t>(tmp[n - 1 - i]);
    dst->Length = static_cast<uint16_t>(n * 2);
    if (dst->Length + 2 <= dst->MaximumLength) dst->Buffer[n] = 0;
    return 0;
}
__attribute__((ms_abi)) int32_t shim_RtlGetVersion(void* version_info) {
    if (!version_info) return static_cast<int32_t>(NtStatus::InvalidParameter);
    // RTL_OSVERSIONINFOW: dwOSVersionInfoSize(+0), Major(+4), Minor(+8),
    // BuildNumber(+12), PlatformId(+16), szCSDVersion[128](+20).
    auto* u32 = static_cast<uint32_t*>(version_info);
    uint32_t sz = u32[0];
    u32[1] = 10;     // Windows 10
    u32[2] = 0;      // Minor 0
    u32[3] = 19045;  // Build 19045
    u32[4] = 2;      // VER_PLATFORM_WIN32_NT
    if (sz >= 276) std::memset(static_cast<uint8_t*>(version_info) + 20, 0, 256);
    return 0;
}
__attribute__((ms_abi)) int32_t shim_IoGetDeviceProperty(
    void* /*pdo*/, uint32_t /*prop*/, uint32_t buf_len, void* prop_buf,
    uint32_t* result_len) {
    const char16_t fallback[] = u"LongeneDevice";
    uint32_t need = static_cast<uint32_t>(sizeof(fallback));
    if (result_len) *result_len = need;
    if (!prop_buf || buf_len < need)
        return static_cast<int32_t>(NtStatus::BufferTooSmall);
    std::memcpy(prop_buf, fallback, need);
    return 0;
}
__attribute__((ms_abi)) void* shim_IoBuildSynchronousFsdRequest(
    uint32_t major, void* /*device*/, void* buffer, uint32_t length,
    void* /*offset*/, void* /*event*/, void* io_status) {
    auto* irp = static_cast<uint8_t*>(shim_pool().allocate(
        PoolType::NonPagedNx, LONGENE_NT_IRP_SIZE + 96, 0x5052494c));
    if (!irp) return nullptr;
    uint16_t type = LONGENE_NT_IRP_TYPE;
    uint16_t sz = LONGENE_NT_IRP_SIZE;
    std::memcpy(irp + 0, &type, 2);
    std::memcpy(irp + 2, &sz, 2);
    std::memcpy(irp + LONGENE_NT_IRP_SYSTEM_BUFFER_OFFSET, &buffer, sizeof(buffer));
    std::memcpy(irp + LONGENE_NT_IRP_USER_IOSB_OFFSET, &io_status, sizeof(io_status));
    auto* slot = irp + LONGENE_NT_IRP_SIZE;
    slot[0] = static_cast<uint8_t>(major);
    std::memcpy(slot + 8, &length, 4);
    void* next_sp = slot;
    std::memcpy(irp + LONGENE_NT_IRP_CURRENT_STACK_OFFSET, &next_sp, sizeof(next_sp));
    irp[LONGENE_NT_IRP_STACK_COUNT_OFFSET] = 1;
    irp[LONGENE_NT_IRP_CURRENT_LOC_OFFSET] = 1;
    return irp;
}
static uint8_t g_configuration_information[64] = {0};
__attribute__((ms_abi)) void* shim_IoGetConfigurationInformation() {
    return g_configuration_information;
}
__attribute__((ms_abi)) int32_t shim_IoQueryDeviceDescription(
    void*, void*, void*, void*, void*, void*, void*, void*) {
    return static_cast<int32_t>(NtStatus::ObjectNameNotFound);
}
__attribute__((ms_abi)) void* shim_MmMapIoSpace(uint64_t /*phys*/, size_t bytes,
                                                uint32_t /*cache*/) {
    if (bytes == 0 || bytes > 16 * 1024 * 1024) return nullptr;
    return shim_pool().allocate(PoolType::NonPagedNx, bytes, 0x4F494D4D /*'MMIO'*/);
}
__attribute__((ms_abi)) void shim_MmUnmapIoSpace(void* base, size_t) {
    if (base) shim_pool().free(base);
}
__attribute__((ms_abi)) uint8_t shim_MmIsAddressValid(void* addr) {
    return addr != nullptr ? 1 : 0;
}
__attribute__((ms_abi)) uint8_t shim_HalTranslateBusAddress(
    int /*iface*/, uint32_t /*bus*/, uint64_t bus_addr, uint32_t* addr_space,
    uint64_t* translated) {
    if (addr_space) *addr_space = 0;  // memory space
    if (translated) *translated = bus_addr;
    return 1;
}

}  // extern "C"

}  // namespace

void set_runtime_usb_backend(IUsbBackend* backend) {
    std::lock_guard<std::mutex> lk(rt().mu);
    rt().usb_backend = backend;
}
IUsbBackend* get_runtime_usb_backend() {
    std::lock_guard<std::mutex> lk(rt().mu);
    return rt().usb_backend;
}
void* get_runtime_last_device() {
    std::lock_guard<std::mutex> lk(rt().mu);
    return rt().last_device;
}
void reset_runtime_driver_state() {
    std::lock_guard<std::mutex> lk(rt().mu);
    rt().last_device = nullptr;
    rt().kmdf_driver = KmdfDriver{};
    rt().kmdf_driver_handle = nullptr;
    rt().kmdf_device_add_cb = nullptr;
    rt().kmdf_queue_handle = nullptr;
    rt().kmdf_ioctl_cb = nullptr;
    rt().active_kmdf_io = nullptr;
    rt().object_contexts.clear();
}
KmdfDriver* get_runtime_kmdf_driver() { return &rt().kmdf_driver; }
void set_active_kmdf_io(ActiveKmdfIo* io) {
    std::lock_guard<std::mutex> lk(rt().mu);
    rt().active_kmdf_io = io;
}
void* get_registered_kmdf_ioctl_callback() {
    std::lock_guard<std::mutex> lk(rt().mu);
    return rt().kmdf_ioctl_cb;
}
void* get_registered_kmdf_device_add_callback() {
    std::lock_guard<std::mutex> lk(rt().mu);
    return rt().kmdf_device_add_cb;
}
void* get_registered_kmdf_queue_handle() {
    std::lock_guard<std::mutex> lk(rt().mu);
    return rt().kmdf_queue_handle;
}
void* get_registered_kmdf_driver_handle() {
    std::lock_guard<std::mutex> lk(rt().mu);
    return rt().kmdf_driver_handle;
}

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

    // Pool, memory, MDL
    add("ExAllocatePool", reinterpret_cast<void*>(&shim_ExAllocatePool));
    add("ExAllocatePoolWithTag", reinterpret_cast<void*>(&shim_ExAllocatePoolWithTag));
    add("ExAllocatePool2", reinterpret_cast<void*>(&shim_ExAllocatePool2));
    add("ExFreePool", reinterpret_cast<void*>(&shim_ExFreePool));
    add("ExFreePoolWithTag", reinterpret_cast<void*>(&shim_ExFreePoolWithTag));
    add("IoAllocateMdl", reinterpret_cast<void*>(&shim_IoAllocateMdl));
    add("IoFreeMdl", reinterpret_cast<void*>(&shim_IoFreeMdl));
    add("MmProbeAndLockPages", reinterpret_cast<void*>(&shim_MmProbeAndLockPages));
    add("MmUnlockPages", reinterpret_cast<void*>(&shim_MmUnlockPages));
    add("MmMapLockedPages", reinterpret_cast<void*>(&shim_MmMapLockedPages));
    add("MmMapLockedPagesSpecifyCache",
        reinterpret_cast<void*>(&shim_MmMapLockedPagesSpecifyCache));
    add("MmUnmapLockedPages", reinterpret_cast<void*>(&shim_MmUnmapLockedPages));
    add("MmLockPagableDataSection",
        reinterpret_cast<void*>(&shim_MmLockPagableDataSection));
    add("MmUnlockPagableImageSection",
        reinterpret_cast<void*>(&shim_MmUnlockPagableImageSection));
    add("MmGetSystemRoutineAddress",
        reinterpret_cast<void*>(&shim_MmGetSystemRoutineAddress));
    add("ProbeForRead", reinterpret_cast<void*>(&shim_ProbeForRead));
    add("ProbeForWrite", reinterpret_cast<void*>(&shim_ProbeForWrite));

    // Strings, debug, CRT, time, version
    add("DbgPrint", reinterpret_cast<void*>(&shim_DbgPrint));
    add("DbgPrintEx", reinterpret_cast<void*>(&shim_DbgPrintEx));
    add("_vsnprintf", reinterpret_cast<void*>(&shim_vsnprintf));
    add("sprintf", reinterpret_cast<void*>(&shim_sprintf));
    add("_itoa", reinterpret_cast<void*>(&shim_itoa));
    add("RtlZeroMemory", reinterpret_cast<void*>(&shim_RtlZeroMemory));
    add("RtlCopyMemory", reinterpret_cast<void*>(&shim_RtlCopyMemory));
    add("RtlCompareMemory", reinterpret_cast<void*>(&shim_RtlCompareMemory));
    add("RtlInitUnicodeString", reinterpret_cast<void*>(&shim_RtlInitUnicodeString));
    add("RtlCopyUnicodeString", reinterpret_cast<void*>(&shim_RtlCopyUnicodeString));
    add("RtlAppendUnicodeStringToString",
        reinterpret_cast<void*>(&shim_RtlAppendUnicodeStringToString));
    add("RtlCompareUnicodeString",
        reinterpret_cast<void*>(&shim_RtlCompareUnicodeString));
    add("RtlFreeUnicodeString", reinterpret_cast<void*>(&shim_RtlFreeUnicodeString));
    add("RtlUnicodeStringToInteger",
        reinterpret_cast<void*>(&shim_RtlUnicodeStringToInteger));
    add("RtlInitAnsiString", reinterpret_cast<void*>(&shim_RtlInitAnsiString));
    add("RtlUnicodeStringToAnsiString",
        reinterpret_cast<void*>(&shim_RtlUnicodeStringToAnsiString));
    add("RtlFreeAnsiString", reinterpret_cast<void*>(&shim_RtlFreeAnsiString));
    add("KeQuerySystemTime", reinterpret_cast<void*>(&shim_KeQuerySystemTime));
    add("KeQuerySystemTimePrecise",
        reinterpret_cast<void*>(&shim_KeQuerySystemTime));
    add("RtlTimeToTimeFields", reinterpret_cast<void*>(&shim_RtlTimeToTimeFields));
    add("KeStallExecutionProcessor",
        reinterpret_cast<void*>(&shim_KeStallExecutionProcessor));
    add("KeDelayExecutionThread",
        reinterpret_cast<void*>(&shim_KeDelayExecutionThread));
    add("IoIsWdmVersionAvailable",
        reinterpret_cast<void*>(&shim_IoIsWdmVersionAvailable));
    add("IoIs32bitProcess", reinterpret_cast<void*>(&shim_IoIs32bitProcess));
    add("PsGetVersion", reinterpret_cast<void*>(&shim_PsGetVersion));
    add("__C_specific_handler", reinterpret_cast<void*>(&shim_C_specific_handler));
    add("KeBugCheckEx", reinterpret_cast<void*>(&shim_KeBugCheckEx));

    // Sync, IRQL, DPC, timers, threads
    add("KeInitializeEvent", reinterpret_cast<void*>(&shim_KeInitializeEvent));
    add("KeSetEvent", reinterpret_cast<void*>(&shim_KeSetEvent));
    add("KeClearEvent", reinterpret_cast<void*>(&shim_KeClearEvent));
    add("KeResetEvent", reinterpret_cast<void*>(&shim_KeResetEvent));
    add("KeWaitForSingleObject",
        reinterpret_cast<void*>(&shim_KeWaitForSingleObject));
    add("KeInitializeMutex", reinterpret_cast<void*>(&shim_KeInitializeMutex));
    add("KeReleaseMutex", reinterpret_cast<void*>(&shim_KeReleaseMutex));
    add("KeInitializeSemaphore",
        reinterpret_cast<void*>(&shim_KeInitializeSemaphore));
    add("KeReleaseSemaphore", reinterpret_cast<void*>(&shim_KeReleaseSemaphore));
    add("ExAcquireFastMutex", reinterpret_cast<void*>(&shim_ExAcquireFastMutex));
    add("ExReleaseFastMutex", reinterpret_cast<void*>(&shim_ExReleaseFastMutex));
    add("KeInitializeSpinLock", reinterpret_cast<void*>(&shim_KeInitializeSpinLock));
    add("KeAcquireSpinLockRaiseToDpc",
        reinterpret_cast<void*>(&shim_KeAcquireSpinLockRaiseToDpc));
    add("KeReleaseSpinLock", reinterpret_cast<void*>(&shim_KeReleaseSpinLock));
    add("KfRaiseIrql", reinterpret_cast<void*>(&shim_KfRaiseIrql));
    add("KeLowerIrql", reinterpret_cast<void*>(&shim_KeLowerIrql));
    add("KeEnterCriticalRegion",
        reinterpret_cast<void*>(&shim_KeEnterCriticalRegion));
    add("KeLeaveCriticalRegion",
        reinterpret_cast<void*>(&shim_KeLeaveCriticalRegion));
    add("KeInitializeDpc", reinterpret_cast<void*>(&shim_KeInitializeDpc));
    add("KeInitializeTimer", reinterpret_cast<void*>(&shim_KeInitializeTimer));
    add("KeSetTimer", reinterpret_cast<void*>(&shim_KeSetTimer));
    add("KeSetTimerEx", reinterpret_cast<void*>(&shim_KeSetTimerEx));
    add("KeCancelTimer", reinterpret_cast<void*>(&shim_KeCancelTimer));
    add("KeSetPriorityThread", reinterpret_cast<void*>(&shim_KeSetPriorityThread));
    add("IoAcquireCancelSpinLock",
        reinterpret_cast<void*>(&shim_IoAcquireCancelSpinLock));
    add("IoReleaseCancelSpinLock",
        reinterpret_cast<void*>(&shim_IoReleaseCancelSpinLock));
    add("PsCreateSystemThread", reinterpret_cast<void*>(&shim_PsCreateSystemThread));
    add("PsTerminateSystemThread",
        reinterpret_cast<void*>(&shim_PsTerminateSystemThread));

    // I/O Manager, PnP, Power, RemoveLock, Objects, Registry, Security
    add("IoCreateDevice", reinterpret_cast<void*>(&shim_IoCreateDevice));
    add("IoDeleteDevice", reinterpret_cast<void*>(&shim_IoDeleteDevice));
    add("IoCreateSymbolicLink",
        reinterpret_cast<void*>(&shim_IoCreateSymbolicLink));
    add("IoCreateUnprotectedSymbolicLink",
        reinterpret_cast<void*>(&shim_IoCreateSymbolicLink));
    add("IoDeleteSymbolicLink",
        reinterpret_cast<void*>(&shim_IoDeleteSymbolicLink));
    add("IoAttachDeviceToDeviceStack",
        reinterpret_cast<void*>(&shim_IoAttachDeviceToDeviceStack));
    add("IoDetachDevice", reinterpret_cast<void*>(&shim_IoDetachDevice));
    add("IoRegisterDeviceInterface",
        reinterpret_cast<void*>(&shim_IoRegisterDeviceInterface));
    add("IoSetDeviceInterfaceState",
        reinterpret_cast<void*>(&shim_IoSetDeviceInterfaceState));
    add("IoGetDeviceInterfaces",
        reinterpret_cast<void*>(&shim_IoGetDeviceInterfaces));
    add("IoRegisterPlugPlayNotification",
        reinterpret_cast<void*>(&shim_IoRegisterPlugPlayNotification));
    add("IoUnregisterPlugPlayNotification",
        reinterpret_cast<void*>(&shim_IoUnregisterPlugPlayNotification));
    add("IoInitializeRemoveLockEx",
        reinterpret_cast<void*>(&shim_IoInitializeRemoveLockEx));
    add("IoAcquireRemoveLockEx",
        reinterpret_cast<void*>(&shim_IoAcquireRemoveLockEx));
    add("IoReleaseRemoveLockEx",
        reinterpret_cast<void*>(&shim_IoReleaseRemoveLockEx));
    add("IoReleaseRemoveLockAndWaitEx",
        reinterpret_cast<void*>(&shim_IoReleaseRemoveLockAndWaitEx));
    add("IoAllocateIrp", reinterpret_cast<void*>(&shim_IoAllocateIrp));
    add("IoInitializeIrp", reinterpret_cast<void*>(&shim_IoInitializeIrp));
    add("IoFreeIrp", reinterpret_cast<void*>(&shim_IoFreeIrp));
    add("IoCancelIrp", reinterpret_cast<void*>(&shim_IoCancelIrp));
    add("IoBuildDeviceIoControlRequest",
        reinterpret_cast<void*>(&shim_IoBuildDeviceIoControlRequest));
    add("IoBuildAsynchronousFsdRequest",
        reinterpret_cast<void*>(&shim_IoBuildAsynchronousFsdRequest));
    add("IofCompleteRequest", reinterpret_cast<void*>(&shim_IofCompleteRequest));
    add("IoCompleteRequest", reinterpret_cast<void*>(&shim_IofCompleteRequest));
    add("IofCallDriver", reinterpret_cast<void*>(&shim_IofCallDriver));
    add("IoCallDriver", reinterpret_cast<void*>(&shim_IofCallDriver));
    add("PoCallDriver", reinterpret_cast<void*>(&shim_IofCallDriver));
    add("PoStartNextPowerIrp", reinterpret_cast<void*>(&shim_PoStartNextPowerIrp));
    add("PoSetPowerState", reinterpret_cast<void*>(&shim_PoSetPowerState));
    add("PoRequestPowerIrp", reinterpret_cast<void*>(&shim_PoRequestPowerIrp));
    add("IoAllocateErrorLogEntry",
        reinterpret_cast<void*>(&shim_IoAllocateErrorLogEntry));
    add("IoWriteErrorLogEntry",
        reinterpret_cast<void*>(&shim_IoWriteErrorLogEntry));
    add("ObfReferenceObject", reinterpret_cast<void*>(&shim_ObfReferenceObject));
    add("ObfDereferenceObject",
        reinterpret_cast<void*>(&shim_ObfDereferenceObject));
    add("ObReferenceObjectByHandle",
        reinterpret_cast<void*>(&shim_ObReferenceObjectByHandle));
    add("IoAcquireVpbSpinLock",
        reinterpret_cast<void*>(&shim_IoAcquireVpbSpinLock));
    add("IoReleaseVpbSpinLock",
        reinterpret_cast<void*>(&shim_IoReleaseVpbSpinLock));
    add("IoFileObjectType", &g_io_file_object_type);
    add("IoGetDeviceObjectPointer",
        reinterpret_cast<void*>(&shim_IoGetDeviceObjectPointer));
    add("ZwOpenKey", reinterpret_cast<void*>(&shim_ZwOpenKey));
    add("ZwCreateKey", reinterpret_cast<void*>(&shim_ZwCreateKey));
    add("ZwQueryValueKey", reinterpret_cast<void*>(&shim_ZwQueryValueKey));
    add("ZwSetValueKey", reinterpret_cast<void*>(&shim_ZwSetValueKey));
    add("ZwClose", reinterpret_cast<void*>(&shim_ZwClose));
    add("RtlQueryRegistryValues",
        reinterpret_cast<void*>(&shim_RtlQueryRegistryValues));
    add("ZwCreateFile", reinterpret_cast<void*>(&shim_ZwCreateFile));
    add("ZwReadFile", reinterpret_cast<void*>(&shim_ZwReadFile));
    add("ZwWriteFile", reinterpret_cast<void*>(&shim_ZwWriteFile));
    add("ZwDeleteFile", reinterpret_cast<void*>(&shim_ZwDeleteFile));
    add("ZwQueryInformationFile",
        reinterpret_cast<void*>(&shim_ZwQueryInformationFile));
    add("ZwOpenSymbolicLinkObject",
        reinterpret_cast<void*>(&shim_ZwOpenSymbolicLinkObject));
    add("ZwQuerySymbolicLinkObject",
        reinterpret_cast<void*>(&shim_ZwQuerySymbolicLinkObject));
    add("RtlVolumeDeviceToDosName",
        reinterpret_cast<void*>(&shim_RtlVolumeDeviceToDosName));
    add("RtlCreateSecurityDescriptor",
        reinterpret_cast<void*>(&shim_RtlCreateSecurityDescriptor));
    add("RtlSetDaclSecurityDescriptor",
        reinterpret_cast<void*>(&shim_RtlSetDaclSecurityDescriptor));
    add("RtlValidSecurityDescriptor",
        reinterpret_cast<void*>(&shim_RtlValidSecurityDescriptor));
    add("RtlCreateAcl", reinterpret_cast<void*>(&shim_RtlCreateAcl));
    add("RtlAddAccessAllowedAce",
        reinterpret_cast<void*>(&shim_RtlAddAccessAllowedAce));
    add("RtlInitializeSid", reinterpret_cast<void*>(&shim_RtlInitializeSid));
    add("RtlValidSid", reinterpret_cast<void*>(&shim_RtlValidSid));
    add("RtlLengthSid", reinterpret_cast<void*>(&shim_RtlLengthSid));
    add("strlen", reinterpret_cast<void*>(&shim_strlen));
    add("strnlen", reinterpret_cast<void*>(&shim_strnlen));
    add("strcpy", reinterpret_cast<void*>(&shim_strcpy));
    add("strchr", reinterpret_cast<void*>(&shim_strchr));
    add("mbstowcs", reinterpret_cast<void*>(&shim_mbstowcs));
    add("RtlAppendUnicodeToString",
        reinterpret_cast<void*>(&shim_RtlAppendUnicodeToString));
    add("RtlIntegerToUnicodeString",
        reinterpret_cast<void*>(&shim_RtlIntegerToUnicodeString));
    add("RtlGetVersion", reinterpret_cast<void*>(&shim_RtlGetVersion));
    add("IoGetDeviceProperty",
        reinterpret_cast<void*>(&shim_IoGetDeviceProperty));
    add("IoBuildSynchronousFsdRequest",
        reinterpret_cast<void*>(&shim_IoBuildSynchronousFsdRequest));
    add("IoGetConfigurationInformation",
        reinterpret_cast<void*>(&shim_IoGetConfigurationInformation));
    add("IoQueryDeviceDescription",
        reinterpret_cast<void*>(&shim_IoQueryDeviceDescription));
    add("MmMapIoSpace", reinterpret_cast<void*>(&shim_MmMapIoSpace));
    add("MmUnmapIoSpace", reinterpret_cast<void*>(&shim_MmUnmapIoSpace));
    add("MmIsAddressValid", reinterpret_cast<void*>(&shim_MmIsAddressValid));
    add("HalTranslateBusAddress",
        reinterpret_cast<void*>(&shim_HalTranslateBusAddress));

    // USBD.SYS
    r.add("usbd.sys", "USBD_GetUSBDIVersion",
          reinterpret_cast<void*>(&shim_USBD_GetUSBDIVersion));
    r.add("usbd.sys", "USBD_ParseConfigurationDescriptor",
          reinterpret_cast<void*>(&shim_USBD_ParseConfigurationDescriptor));
    r.add("usbd.sys", "USBD_ParseConfigurationDescriptorEx",
          reinterpret_cast<void*>(&shim_USBD_ParseConfigurationDescriptorEx));
    r.add("usbd.sys", "USBD_CreateConfigurationRequest",
          reinterpret_cast<void*>(&shim_USBD_CreateConfigurationRequest));
    r.add("usbd.sys", "USBD_CreateConfigurationRequestEx",
          reinterpret_cast<void*>(&shim_USBD_CreateConfigurationRequestEx));

    // KMDF / WDFLDR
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
        r.add(dll, "WdfVersionBindClass",
              reinterpret_cast<void*>(&shim_WdfVersionBindClass));
        r.add(dll, "WdfVersionUnbindClass",
              reinterpret_cast<void*>(&shim_WdfVersionUnbindClass));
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

    // Initialize PE Load Config SecurityCookie (Data Directory 10), just like
    // the real Windows kernel loader. Real /GS-compiled drivers check that the
    // cookie no longer equals the default sentinel (0x2B992DDFA232) and
    // otherwise fast-fail (int 0x29) or read KUSER_SHARED_DATA.
    auto make_cookie = [&]() -> uint64_t {
        uint64_t cookie =
            (static_cast<uint64_t>(reinterpret_cast<uintptr_t>(base)) ^
             static_cast<uint64_t>(::getpid()) ^ 0x4c4f4e47454e45ULL) &
            0x0000ffffffffffffULL;
        if (cookie == 0 || cookie == 0x2b992ddfa232ULL)
            cookie = 0x123456789abcULL;
        return cookie;
    };
    bool cookie_initialized = false;
    uint32_t loadcfg_rva = 0, loadcfg_size = 0;
    directory(10, loadcfg_rva, loadcfg_size);
    if (loadcfg_rva && pe32_plus && in_image(loadcfg_rva, 0x60)) {
        uint32_t cfg_struct_size = 0;
        std::memcpy(&cfg_struct_size, image + loadcfg_rva, 4);
        if (cfg_struct_size >= 0x60) {
            uint64_t cookie_va = 0;
            std::memcpy(&cookie_va, image + loadcfg_rva + 0x58, 8);
            uintptr_t base_addr = reinterpret_cast<uintptr_t>(base);
            if (cookie_va >= base_addr &&
                cookie_va + 8 <= base_addr + driver.image_size_) {
                uint64_t cookie = make_cookie();
                std::memcpy(reinterpret_cast<void*>(cookie_va), &cookie, 8);
                cookie_initialized = true;
            }
        }
    }
    // Older WDK drivers omit LoadConfig and store the default x64 /GS cookie
    // sentinel (0x00002B992DDFA232) in .data; initializing it prevents their
    // __security_init_cookie stub from touching kernel-only KUSER_SHARED_DATA.
    if (!cookie_initialized && pe32_plus) {
        constexpr uint64_t kDefaultGsCookie = 0x00002b992ddfa232ULL;
        for (const auto& sec : sections) {
            if ((sec.characteristics & 0x80000000) == 0) continue;
            if (sec.characteristics & 0x20000000) continue;
            size_t span = sec.virtual_size ? sec.virtual_size : sec.raw_size;
            if (sec.virtual_address + span > driver.image_size_) continue;
            for (size_t off = 0; off + 8 <= span; off += 8) {
                uint64_t v = 0;
                std::memcpy(&v, image + sec.virtual_address + off, 8);
                if (v == kDefaultGsCookie) {
                    uint64_t cookie = make_cookie();
                    std::memcpy(image + sec.virtual_address + off, &cookie, 8);
                    if (off + 16 <= span) {
                        uint64_t comp = ~cookie;
                        uint64_t next_v = 0;
                        std::memcpy(&next_v, image + sec.virtual_address + off + 8, 8);
                        if (next_v == 0 || next_v == ~kDefaultGsCookie)
                            std::memcpy(image + sec.virtual_address + off + 8, &comp, 8);
                    }
                    break;
                }
            }
        }
    }

    if (!cookie_initialized && !pe32_plus) {
        constexpr uint32_t kDefaultGsCookie32 = 0xbb40e64eU;
        uint32_t cookie32 = static_cast<uint32_t>(make_cookie());
        if (cookie32 == 0 || cookie32 == kDefaultGsCookie32) cookie32 = 0x50574c4eU;
        for (const auto& sec : sections) {
            if ((sec.characteristics & 0x80000000) == 0) continue;
            if (sec.characteristics & 0x20000000) continue;
            size_t span = sec.virtual_size ? sec.virtual_size : sec.raw_size;
            if (sec.virtual_address + span > driver.image_size_) continue;
            for (size_t off = 0; off + 4 <= span; off += 4) {
                uint32_t v = 0;
                std::memcpy(&v, image + sec.virtual_address + off, 4);
                if (v == kDefaultGsCookie32) {
                    std::memcpy(image + sec.virtual_address + off, &cookie32, 4);
                    if (off + 8 <= span) {
                        uint32_t comp = ~cookie32;
                        uint32_t next_v = 0;
                        std::memcpy(&next_v, image + sec.virtual_address + off + 4, 4);
                        if (next_v == 0 || next_v == ~kDefaultGsCookie32)
                            std::memcpy(image + sec.virtual_address + off + 4, &comp, 4);
                    }
                    break;
                }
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
    // Build a genuine Windows UNICODE_STRING for RegistryPath so real
    // drivers reading RegistryPath->Length / RegistryPath->Buffer succeed.
    LONGENE_UNICODE_STRING reg_us{};
    std::vector<uint16_t> reg_buf;
    if (registry_path) {
        size_t len = 0;
        while (registry_path[len] && len < 32766) ++len;
        reg_buf.resize(len + 1, 0);
        for (size_t i = 0; i < len; ++i)
            reg_buf[i] = static_cast<uint16_t>(registry_path[i]);
        reg_us.Length = static_cast<uint16_t>(len * 2);
        reg_us.MaximumLength = static_cast<uint16_t>((len + 1) * 2);
        reg_us.Buffer = reg_buf.data();
    }
#if defined(__x86_64__)
    if (!base_ || machine_ != 0x8664 || !is_pe32_plus_) return std::nullopt;
    using TlsCallback = __attribute__((ms_abi)) void (*)(void*, uint32_t, void*);
    for (uint32_t rva : tls_callbacks_) {
        auto cb = reinterpret_cast<TlsCallback>(
            static_cast<uint8_t*>(base_) + rva);
        cb(base_, 1 /*DLL_PROCESS_ATTACH*/, nullptr);
    }
    using DriverEntry =
        __attribute__((ms_abi)) int32_t (*)(void*, LONGENE_UNICODE_STRING*);
    auto entry = reinterpret_cast<DriverEntry>(
        static_cast<uint8_t*>(base_) + entry_rva_);
    return entry(driver_object, &reg_us);
#elif defined(__i386__)
    if (!base_ || machine_ != 0x014c || is_pe32_plus_) return std::nullopt;
    using TlsCallback32 = __attribute__((stdcall)) void (*)(void*, uint32_t, void*);
    for (uint32_t rva : tls_callbacks_) {
        auto cb = reinterpret_cast<TlsCallback32>(
            static_cast<uint8_t*>(base_) + rva);
        cb(base_, 1 /*DLL_PROCESS_ATTACH*/, nullptr);
    }
    using DriverEntry32 =
        __attribute__((stdcall)) int32_t (*)(void*, LONGENE_UNICODE_STRING*);
    auto entry = reinterpret_cast<DriverEntry32>(
        static_cast<uint8_t*>(base_) + entry_rva_);
    return entry(driver_object, &reg_us);
#else
    (void)driver_object; (void)registry_path;
    return std::nullopt;
#endif
}

}  // namespace longene
