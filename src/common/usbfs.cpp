#include "longene/usbfs.hpp"

#include <cerrno>
#include <chrono>
#include <vector>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <linux/usbdevice_fs.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace fs = std::filesystem;
namespace longene {
namespace {
std::string read_trim(const fs::path& p) {
    std::ifstream in(p);
    std::string s;
    std::getline(in, s);
    return s;
}
std::string plain_errno(const std::string& what) {
    if (errno == EACCES || errno == EPERM)
        return what + ": permission denied. Your user may need a udev "
                      "rule for this device (plugdev group), or run once "
                      "with sudo to check.";
    if (errno == EBUSY)
        return what + ": the device is already in use by another program "
                      "or kernel driver.";
    if (errno == ENODEV || errno == ENOENT)
        return what + ": the device is not there anymore -- was it unplugged?";
    if (errno == ETIMEDOUT)
        return what + ": the device did not answer in time.";
    return what + ": " + std::strerror(errno);
}
}  // namespace

std::optional<UsbfsBackend> UsbfsBackend::open(uint16_t vid, uint16_t pid,
                                               std::string& error) {
    std::error_code ec;
    char want_vid[8], want_pid[8];
    std::snprintf(want_vid, sizeof(want_vid), "%04x", vid);
    std::snprintf(want_pid, sizeof(want_pid), "%04x", pid);
    for (const auto& e : fs::directory_iterator("/sys/bus/usb/devices", ec)) {
        if (read_trim(e.path() / "idVendor") != want_vid) continue;
        if (read_trim(e.path() / "idProduct") != want_pid) continue;
        int bus = std::stoi(read_trim(e.path() / "busnum"));
        int dev = std::stoi(read_trim(e.path() / "devnum"));
        char node[64];
        std::snprintf(node, sizeof(node), "/dev/bus/usb/%03d/%03d", bus, dev);
        return open_node(node, error);
    }
    error = "that USB device is not plugged in (or not visible to Linux)";
    return std::nullopt;
}

std::optional<UsbfsBackend> UsbfsBackend::open_node(const fs::path& node,
                                                    std::string& error) {
    UsbfsBackend backend;
    backend.fd_ = ::open(node.c_str(), O_RDWR);
    if (backend.fd_ < 0) {
        error = plain_errno("could not open " + node.string());
        return std::nullopt;
    }
    backend.description_ = "USB device at " + node.string();
    error.clear();
    return backend;
}

UsbfsBackend::~UsbfsBackend() {
    if (fd_ >= 0) {
        if (claimed_interface_ >= 0) {
            int iface = claimed_interface_;
            ioctl(fd_, USBDEVFS_RELEASEINTERFACE, &iface);
        }
        ::close(fd_);
    }
}
UsbfsBackend::UsbfsBackend(UsbfsBackend&& other) noexcept
    : fd_(other.fd_), claimed_interface_(other.claimed_interface_),
      description_(std::move(other.description_)) {
    other.fd_ = -1;
    other.claimed_interface_ = -1;
}

bool UsbfsBackend::claim_interface(int interface_number, std::string& error) {
    if (ioctl(fd_, USBDEVFS_CLAIMINTERFACE, &interface_number) < 0) {
        error = plain_errno("could not claim the device interface");
        return false;
    }
    claimed_interface_ = interface_number;
    error.clear();
    return true;
}

UrbResult UsbfsBackend::submit(Urb& urb) {
    if (auto valid = validate_urb(urb); !valid.ok()) return valid;
    if (urb.function == UrbFunction::ControlTransfer) {
        usbdevfs_ctrltransfer ctrl{};
        ctrl.bRequestType = urb.setup.request_type;
        ctrl.bRequest = urb.setup.request;
        ctrl.wValue = urb.setup.value;
        ctrl.wIndex = urb.setup.index;
        ctrl.wLength = urb.setup.length;
        ctrl.timeout = urb.timeout_ms;
        ctrl.data = urb.buffer.empty() ? nullptr : urb.buffer.data();
        int rc = ioctl(fd_, USBDEVFS_CONTROL, &ctrl);
        if (rc < 0)
            return UrbResult{NtStatus::DeviceNotConnected, 0,
                             plain_errno("control transfer failed")};
        return UrbResult{NtStatus::Success, static_cast<size_t>(rc), ""};
    }
    if (urb.function == UrbFunction::BulkOrInterruptTransfer) {
        usbdevfs_bulktransfer bulk{};
        bulk.ep = urb.endpoint;
        bulk.len = static_cast<unsigned int>(urb.buffer.size());
        bulk.timeout = urb.timeout_ms;
        bulk.data = urb.buffer.data();
        int rc = ioctl(fd_, USBDEVFS_BULK, &bulk);
        if (rc < 0) {
            NtStatus status = errno == ETIMEDOUT ? NtStatus::Timeout
                                                 : NtStatus::DeviceNotConnected;
            return UrbResult{status, 0, plain_errno("data transfer failed")};
        }
        if (!urb.short_packet_ok &&
            static_cast<size_t>(rc) < urb.buffer.size())
            return UrbResult{NtStatus::InvalidParameter,
                             static_cast<size_t>(rc),
                             "device sent less data than expected"};
        return UrbResult{NtStatus::Success, static_cast<size_t>(rc), ""};
    }

    if (urb.function == UrbFunction::IsochronousTransfer) {
        // usbfs async URB: one iso packet descriptor per packet.
        size_t packets = urb.packet_count();
        size_t header = sizeof(usbdevfs_urb) +
                        packets * sizeof(usbdevfs_iso_packet_desc);
        std::vector<uint8_t> storage(header, 0);
        auto* raw = reinterpret_cast<usbdevfs_urb*>(storage.data());
        raw->type = USBDEVFS_URB_TYPE_ISO;
        raw->endpoint = urb.endpoint;
        raw->flags = USBDEVFS_URB_ISO_ASAP;
        raw->buffer = urb.buffer.data();
        raw->buffer_length = static_cast<int>(urb.buffer.size());
        raw->number_of_packets = static_cast<int>(packets);
        for (size_t i = 0; i < packets; ++i)
            raw->iso_frame_desc[i].length =
                static_cast<unsigned int>(urb.packet_size);
        if (ioctl(fd_, USBDEVFS_SUBMITURB, raw) < 0)
            return UrbResult{NtStatus::DeviceNotConnected, 0,
                             plain_errno("isochronous transfer failed")};
        // Reap with the URB timeout.
        usbdevfs_urb* done = nullptr;
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(urb.timeout_ms);
        for (;;) {
            if (ioctl(fd_, USBDEVFS_REAPURBNDELAY, &done) == 0 && done)
                break;
            if (std::chrono::steady_clock::now() > deadline) {
                ioctl(fd_, USBDEVFS_DISCARDURB, raw);
                return UrbResult{NtStatus::Timeout, 0,
                                 "the streaming device did not answer "
                                 "in time"};
            }
            ::usleep(1000);
        }
        size_t actual = 0;
        for (size_t i = 0; i < packets; ++i)
            if (raw->iso_frame_desc[i].status == 0)
                actual += raw->iso_frame_desc[i].actual_length;
        if (raw->status != 0 && actual == 0)
            return UrbResult{NtStatus::DeviceNotConnected, 0,
                             "the streaming device reported an error"};
        return UrbResult{NtStatus::Success, actual, ""};
    }
    if (urb.function == UrbFunction::ResetPipe) {
        unsigned int ep = urb.endpoint;
        if (ioctl(fd_, USBDEVFS_CLEAR_HALT, &ep) < 0)
            return UrbResult{NtStatus::DeviceNotConnected, 0,
                             plain_errno("could not reset the pipe")};
        return UrbResult{};
    }
    return UrbResult{NtStatus::NotSupported, 0,
                     "that USB operation is not supported by this backend yet"};
}

}  // namespace longene
