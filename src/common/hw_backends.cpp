#include "longene/hw_backends.hpp"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <linux/hidraw.h>
#include <linux/ppdev.h>
#include <linux/serial.h>
#include <poll.h>
#include <sstream>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace longene {

// ---- 1. Linux hidraw ----

std::vector<HidrawInfo> enumerate_hidraw(const fs::path& sys_hidraw) {
    std::vector<HidrawInfo> out;
    std::error_code ec;
    if (!fs::exists(sys_hidraw, ec)) return out;
    for (const auto& entry : fs::directory_iterator(sys_hidraw, ec)) {
        std::string node = entry.path().filename().string();
        if (node.rfind("hidraw", 0) != 0) continue;
        HidrawInfo info;
        info.dev_path = "/dev/" + node;
        std::ifstream uev(entry.path() / "device" / "uevent");
        std::string line;
        while (std::getline(uev, line)) {
            if (line.rfind("HID_NAME=", 0) == 0) {
                info.name = line.substr(9);
            } else if (line.rfind("HID_ID=", 0) == 0) {
                // Format: BUS:VID:PID (hex)
                unsigned int bus = 0, vid = 0, pid = 0;
                if (std::sscanf(line.c_str() + 7, "%x:%x:%x", &bus, &vid, &pid) == 3) {
                    info.vendor_id = static_cast<uint16_t>(vid);
                    info.product_id = static_cast<uint16_t>(pid);
                }
            }
        }
        out.push_back(std::move(info));
    }
    return out;
}

HidrawHandle::~HidrawHandle() { close(); }

bool HidrawHandle::open(const std::string& dev_path, std::string& err) {
    close();
    fd_ = ::open(dev_path.c_str(), O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd_ < 0) {
        err = "Could not open " + dev_path + ": " + std::strerror(errno);
        return false;
    }
    return true;
}

void HidrawHandle::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool HidrawHandle::write_report(const std::vector<uint8_t>& data, size_t& written,
                                std::string& err) {
    written = 0;
    if (fd_ < 0) { err = "hidraw device is not open"; return false; }
    ssize_t n = ::write(fd_, data.data(), data.size());
    if (n < 0) { err = std::strerror(errno); return false; }
    written = static_cast<size_t>(n);
    return true;
}

bool HidrawHandle::read_report(std::vector<uint8_t>& out, size_t max_len,
                               int timeout_ms, std::string& err) {
    out.clear();
    if (fd_ < 0) { err = "hidraw device is not open"; return false; }
    pollfd pfd{fd_, POLLIN, 0};
    int pr = ::poll(&pfd, 1, timeout_ms);
    if (pr == 0) { err = "timeout waiting for HID report"; return false; }
    if (pr < 0) { err = std::strerror(errno); return false; }
    out.resize(max_len);
    ssize_t n = ::read(fd_, out.data(), max_len);
    if (n < 0) { out.clear(); err = std::strerror(errno); return false; }
    out.resize(static_cast<size_t>(n));
    return true;
}

bool HidrawHandle::set_feature(const std::vector<uint8_t>& data, std::string& err) {
    if (fd_ < 0 || data.empty()) { err = "invalid hidraw feature request"; return false; }
    std::vector<uint8_t> buf = data;
    if (::ioctl(fd_, HIDIOCSFEATURE(buf.size()), buf.data()) < 0) {
        err = std::strerror(errno);
        return false;
    }
    return true;
}

bool HidrawHandle::get_feature(uint8_t report_id, std::vector<uint8_t>& out,
                               size_t max_len, std::string& err) {
    if (fd_ < 0 || max_len == 0) { err = "invalid hidraw feature request"; return false; }
    out.assign(max_len, 0);
    out[0] = report_id;
    int r = ::ioctl(fd_, HIDIOCGFEATURE(out.size()), out.data());
    if (r < 0) { out.clear(); err = std::strerror(errno); return false; }
    out.resize(static_cast<size_t>(r));
    return true;
}

// ---- 2. Linux tty serial ----

namespace {
speed_t map_baud(uint32_t baud) {
    switch (baud) {
        case 1200: return B1200;
        case 2400: return B2400;
        case 4800: return B4800;
        case 9600: return B9600;
        case 19200: return B19200;
        case 38400: return B38400;
        case 57600: return B57600;
        case 115200: return B115200;
        case 230400: return B230400;
        default: return B9600;
    }
}
}  // namespace

SerialHandle::~SerialHandle() { close(); }

bool SerialHandle::open(const std::string& tty_path, const SerialConfig& cfg,
                        std::string& err) {
    close();
    fd_ = ::open(tty_path.c_str(), O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd_ < 0) {
        err = "Could not open serial port " + tty_path + ": " + std::strerror(errno);
        return false;
    }
    struct termios tio{};
    if (::tcgetattr(fd_, &tio) == 0) {
        ::cfmakeraw(&tio);
        speed_t spd = map_baud(cfg.baud);
        ::cfsetispeed(&tio, spd);
        ::cfsetospeed(&tio, spd);
        tio.c_cflag &= ~CSIZE;
        tio.c_cflag |= (cfg.data_bits == 7) ? CS7 : CS8;
        if (cfg.stop_bits == 2) tio.c_cflag |= CSTOPB;
        else tio.c_cflag &= ~CSTOPB;
        if (cfg.parity == 'E') { tio.c_cflag |= PARENB; tio.c_cflag &= ~PARODD; }
        else if (cfg.parity == 'O') { tio.c_cflag |= PARENB | PARODD; }
        else { tio.c_cflag &= ~PARENB; }
        if (cfg.rts_cts) tio.c_cflag |= CRTSCTS;
        else tio.c_cflag &= ~CRTSCTS;
        tio.c_cflag |= (CLOCAL | CREAD);
        ::tcsetattr(fd_, TCSANOW, &tio);
    }
    if (cfg.rs485) {
        struct serial_rs485 rs{};
        rs.flags = SER_RS485_ENABLED | SER_RS485_RTS_ON_SEND;
        ::ioctl(fd_, TIOCSRS485, &rs);
    }
    return true;
}

void SerialHandle::close() {
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool SerialHandle::write_bytes(const std::vector<uint8_t>& data, size_t& written,
                               std::string& err) {
    written = 0;
    if (fd_ < 0) { err = "serial port is not open"; return false; }
    ssize_t n = ::write(fd_, data.data(), data.size());
    if (n < 0) { err = std::strerror(errno); return false; }
    written = static_cast<size_t>(n);
    return true;
}

bool SerialHandle::read_bytes(std::vector<uint8_t>& out, size_t max_len,
                              int timeout_ms, std::string& err) {
    out.clear();
    if (fd_ < 0) { err = "serial port is not open"; return false; }
    pollfd pfd{fd_, POLLIN, 0};
    int pr = ::poll(&pfd, 1, timeout_ms);
    if (pr == 0) { err = "timeout waiting for serial data"; return false; }
    if (pr < 0) { err = std::strerror(errno); return false; }
    out.resize(max_len);
    ssize_t n = ::read(fd_, out.data(), max_len);
    if (n < 0) { out.clear(); err = std::strerror(errno); return false; }
    out.resize(static_cast<size_t>(n));
    return true;
}

bool SerialHandle::set_modem_lines(bool dtr, bool rts, std::string& err) {
    if (fd_ < 0) { err = "serial port is not open"; return false; }
    int bits = 0;
    if (::ioctl(fd_, TIOCMGET, &bits) < 0) { err = std::strerror(errno); return false; }
    if (dtr) bits |= TIOCM_DTR; else bits &= ~TIOCM_DTR;
    if (rts) bits |= TIOCM_RTS; else bits &= ~TIOCM_RTS;
    if (::ioctl(fd_, TIOCMSET, &bits) < 0) { err = std::strerror(errno); return false; }
    return true;
}

// ---- 3. Linux parport ----

std::vector<ParportInfo> enumerate_parports(const fs::path& dev_root) {
    std::vector<ParportInfo> out;
    std::error_code ec;
    if (!fs::exists(dev_root, ec)) return out;
    for (const auto& entry : fs::directory_iterator(dev_root, ec)) {
        std::string name = entry.path().filename().string();
        if (name.rfind("parport", 0) == 0)
            out.push_back({entry.path().string(), name});
    }
    return out;
}

ParportHandle::~ParportHandle() { close(); }

bool ParportHandle::open_and_claim(const std::string& dev_path, std::string& err) {
    close();
    fd_ = ::open(dev_path.c_str(), O_RDWR | O_CLOEXEC);
    if (fd_ < 0) {
        err = "Could not open " + dev_path + ": " + std::strerror(errno);
        return false;
    }
    if (::ioctl(fd_, PPCLAIM) < 0) {
        err = "Could not claim parallel port " + dev_path + ": " + std::strerror(errno);
        ::close(fd_);
        fd_ = -1;
        return false;
    }
    claimed_ = true;
    return true;
}

void ParportHandle::close() {
    if (fd_ >= 0) {
        if (claimed_) { ::ioctl(fd_, PPRELEASE); claimed_ = false; }
        ::close(fd_);
        fd_ = -1;
    }
}

bool ParportHandle::write_data(uint8_t value, std::string& err) {
    if (fd_ < 0) { err = "parport is not open"; return false; }
    if (::ioctl(fd_, PPWDATA, &value) < 0) { err = std::strerror(errno); return false; }
    return true;
}

bool ParportHandle::read_data(uint8_t& out, std::string& err) {
    if (fd_ < 0) { err = "parport is not open"; return false; }
    if (::ioctl(fd_, PPRDATA, &out) < 0) { err = std::strerror(errno); return false; }
    return true;
}

bool ParportHandle::read_status(uint8_t& out, std::string& err) {
    if (fd_ < 0) { err = "parport is not open"; return false; }
    if (::ioctl(fd_, PPRSTATUS, &out) < 0) { err = std::strerror(errno); return false; }
    return true;
}

bool ParportHandle::write_control(uint8_t value, std::string& err) {
    if (fd_ < 0) { err = "parport is not open"; return false; }
    if (::ioctl(fd_, PPWCONTROL, &value) < 0) { err = std::strerror(errno); return false; }
    return true;
}

// ---- 4. USB Descriptor & URB Replay Backend ----

void ReplayUsbBackend::add_rule(UrbReplayRule rule) {
    rules_.push_back(std::move(rule));
}

void ReplayUsbBackend::add_standard_dongle_descriptors(uint16_t vid, uint16_t pid,
                                                       const std::string& product) {
    // USB 2.0 Device Descriptor (18 bytes) for GET_DESCRIPTOR (0x06), wValue 0x0100.
    std::vector<uint8_t> dev = {
        18, 0x01, 0x00, 0x02, 0xff, 0x00, 0x00, 64,
        static_cast<uint8_t>(vid & 0xff), static_cast<uint8_t>(vid >> 8),
        static_cast<uint8_t>(pid & 0xff), static_cast<uint8_t>(pid >> 8),
        0x00, 0x01, 0x01, 0x02, 0x03, 0x01
    };
    add_rule({UrbFunction::ControlTransfer, 0, 0x06, 0x0100, std::move(dev), NtStatus::Success});

    // USB Configuration + 1 Interface + 2 Bulk Endpoints (32 bytes) for wValue 0x0200.
    std::vector<uint8_t> cfg = {
        9, 0x02, 32, 0, 1, 1, 0, 0x80, 50,
        9, 0x04, 0, 0, 2, 0xff, 0x00, 0x00, 0,
        7, 0x05, 0x81, 0x02, 64, 0, 0,
        7, 0x05, 0x01, 0x02, 64, 0, 0
    };
    add_rule({UrbFunction::ControlTransfer, 0, 0x06, 0x0200, std::move(cfg), NtStatus::Success});

    // UTF-16LE Product String Descriptor for wValue 0x0302.
    std::vector<uint8_t> str = {static_cast<uint8_t>(2 + product.size() * 2), 0x03};
    for (unsigned char c : product) { str.push_back(c); str.push_back(0); }
    add_rule({UrbFunction::ControlTransfer, 0, 0x06, 0x0302, std::move(str), NtStatus::Success});
}

UrbResult ReplayUsbBackend::submit(Urb& urb) {
    history_.push_back(urb);
    for (const auto& r : rules_) {
        if (r.function != urb.function) continue;
        if (r.function == UrbFunction::ControlTransfer) {
            if (r.request != urb.setup.request) continue;
            if (r.value != 0 && r.value != urb.setup.value) continue;
        } else if (r.endpoint != 0 && r.endpoint != urb.endpoint) {
            continue;
        }
        size_t copy = std::min(urb.buffer.size(), r.reply.size());
        if (copy > 0) std::memcpy(urb.buffer.data(), r.reply.data(), copy);
        return {r.status, copy, ""};
    }
    if (urb.function == UrbFunction::BulkOrInterruptTransfer) {
        if ((urb.endpoint & 0x80) == 0) {
            last_bulk_out_ = urb.buffer;
            return {NtStatus::Success, urb.buffer.size(), ""};
        }
        size_t copy = std::min(urb.buffer.size(), last_bulk_out_.size());
        if (copy > 0) std::memcpy(urb.buffer.data(), last_bulk_out_.data(), copy);
        return {NtStatus::Success, copy, ""};
    }
    return {NtStatus::NotSupported, 0, "no replay rule matched"};
}

}  // namespace longene
