#pragma once
// M2/M3: URB layer -- how a hosted driver (or a WinUSB-style app)
// actually talks to USB hardware. A URB (USB Request Block) is one
// transfer: control, bulk, or interrupt. Backends: usbfs (real
// hardware, no libusb dependency) and a scripted fake for tests.
//
// Beginner translation: this is the post office between the Windows
// driver and your real dongle. Every message is checked, timed out
// if the device stops answering, and reported in plain language.
#include "longene/irp.hpp"
#include <cstdint>
#include <string>
#include <vector>

namespace longene {

enum class UrbFunction {
    ControlTransfer,
    BulkOrInterruptTransfer,
    IsochronousTransfer,  // streaming (audio/video), packetised
    SelectConfiguration,
    SelectInterface,
    AbortPipe,
    ResetPipe,
};

struct UsbSetupPacket {
    uint8_t request_type = 0;  // bmRequestType
    uint8_t request = 0;       // bRequest
    uint16_t value = 0;        // wValue
    uint16_t index = 0;        // wIndex
    uint16_t length = 0;      // wLength
};

struct Urb {
    UrbFunction function = UrbFunction::BulkOrInterruptTransfer;
    uint8_t endpoint = 0;      // endpoint address incl. direction bit
    UsbSetupPacket setup;      // control transfers only
    std::vector<uint8_t> buffer;  // OUT data, or sized for IN data
    uint32_t timeout_ms = 5000;
    bool short_packet_ok = true;
    // Isochronous only: size of each packet (one per interval).
    // Buffer must hold a whole number of packets.
    uint32_t packet_size = 0;
    size_t packet_count() const {
        return packet_size ? buffer.size() / packet_size : 0;
    }

    bool direction_in() const { return (endpoint & 0x80) != 0; }
};

struct UrbResult {
    NtStatus status = NtStatus::Success;
    size_t actual_length = 0;  // bytes really transferred
    std::string message;       // plain language when status != Success
    bool ok() const { return status == NtStatus::Success; }
};

// Validate a URB before it reaches hardware. Returns Success or a
// plain-language reason the transfer makes no sense.
UrbResult validate_urb(const Urb& urb);

class IUsbBackend {
  public:
    virtual ~IUsbBackend() = default;
    virtual UrbResult submit(Urb& urb) = 0;
    virtual std::string describe() const = 0;
};

// Scripted backend for tests and the beginner demo: queue expected
// responses; IN transfers fill the buffer from the script.
class FakeUsbBackend : public IUsbBackend {
  public:
    struct Scripted {
        NtStatus status = NtStatus::Success;
        std::vector<uint8_t> in_data;  // returned for IN transfers
    };
    void queue(Scripted response) { script_.push_back(std::move(response)); }
    UrbResult submit(Urb& urb) override;
    std::string describe() const override { return "fake USB device (test/demo)"; }
    const std::vector<Urb>& seen() const { return seen_; }

  private:
    std::vector<Scripted> script_;
    std::vector<Urb> seen_;
    size_t next_ = 0;
};

}  // namespace longene
