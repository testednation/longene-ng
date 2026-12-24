#include "longene/urb.hpp"
#include "longene/wine_gaps.hpp"
#include <cassert>
#include <iostream>
using namespace longene;

void test_urb() {
    // Validation catches nonsense before hardware sees it.
    Urb bad;
    bad.function = UrbFunction::BulkOrInterruptTransfer;
    bad.endpoint = 0x80;  // endpoint 0 bulk: nonsense
    bad.buffer = {1};
    assert(!validate_urb(bad).ok());
    bad.endpoint = 0x81;
    bad.buffer.clear();
    assert(!validate_urb(bad).ok());

    // Fake backend round-trip: control IN, bulk OUT, bulk IN.
    FakeUsbBackend fake;
    fake.queue({NtStatus::Success, {0x12, 0x01, 0x00, 0x02}});
    fake.queue({NtStatus::Success, {}});
    fake.queue({NtStatus::Success, {0xde, 0xad, 0xbe, 0xef}});
    wine::WinUsb winusb(fake);

    std::vector<uint8_t> descriptor(4);
    auto r = winusb.control_transfer(0x80, 0x06, 0x0100, 0, descriptor);
    assert(r.ok() && r.actual_length == 4 && descriptor[0] == 0x12);

    assert(winusb.write_pipe(0x02, {0x01, 0x02, 0x03}).ok());
    std::vector<uint8_t> reply(64);
    r = winusb.read_pipe(0x82, reply);
    assert(r.ok() && reply.size() == 4 && reply[0] == 0xde);

    // Unscripted transfer: clean "did not answer", not a crash.
    std::vector<uint8_t> more(8);
    assert(!winusb.read_pipe(0x82, more).ok());

    // HID feature report goes out as the right control transfer.
    FakeUsbBackend hid_fake;
    hid_fake.queue({NtStatus::Success, {0x03, 0xaa}});
    std::vector<uint8_t> report(2);
    r = wine::hid_get_report(hid_fake, 3, 0x03, report);
    assert(r.ok() && report[1] == 0xaa);
    assert(hid_fake.seen()[0].setup.request_type == 0xa1);
    assert(hid_fake.seen()[0].setup.value == 0x0303);

    // Serial DCB translation.
    std::string error;
    wine::DcbConfig dcb;
    dcb.baud_rate = 115200;
    dcb.parity = 2;       // even
    dcb.stop_bits = 2;    // 2 stop bits
    dcb.rts_cts_flow = true;
    auto settings = wine::translate_dcb(dcb, error);
    assert(settings && settings->parity_enable && !settings->parity_odd);
    assert(settings->two_stop_bits && settings->hardware_flow);
    dcb.baud_rate = 12345;
    assert(!wine::translate_dcb(dcb, error) && !error.empty());
    dcb.baud_rate = 9600;
    dcb.stop_bits = 1;    // 1.5: approximated with a warning
    settings = wine::translate_dcb(dcb, error);
    assert(settings && !settings->warning.empty());


    // Isochronous (streaming) transfers.
    {
        Urb iso;
        iso.function = UrbFunction::IsochronousTransfer;
        iso.endpoint = 0x81;
        iso.packet_size = 192;
        iso.buffer.assign(192 * 4, 0);
        assert(iso.packet_count() == 4);
        assert(validate_urb(iso).ok());
        FakeUsbBackend fake;
        fake.queue({NtStatus::Success,
                    std::vector<uint8_t>(192 * 4, 0x5a)});
        auto result = fake.submit(iso);
        assert(result.ok() && result.actual_length == 192 * 4);
        assert(iso.buffer[0] == 0x5a);
        iso.buffer.assign(100, 0);  // not a whole number of packets
        assert(!validate_urb(iso).ok());
        iso.buffer.assign(192, 0);
        iso.packet_size = 0;
        assert(!validate_urb(iso).ok());
        iso.packet_size = 192;
        iso.endpoint = 0x80;  // endpoint 0
        assert(!validate_urb(iso).ok());
    }

    // Standardized WinUSB/HID Wine-shim IOCTL dispatcher against FakeUsbBackend.
    {
        FakeUsbBackend dfake;
        dfake.queue({NtStatus::Success, {0x12, 0x01, 0x00, 0x02}});
        dfake.queue({NtStatus::Success, {}});
        dfake.queue({NtStatus::Success, {0xca, 0xfe}});
        dfake.queue({NtStatus::Success, {}});
        dfake.queue({NtStatus::Success, {}});
        dfake.queue({NtStatus::Success, {0x05, 0x42}});

        std::vector<uint8_t> out;
        NtStatus st = NtStatus::NotSupported;
        // WinUSB Control IN (8-byte setup packet, wLength=4).
        std::vector<uint8_t> ctrl_in = {0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x04, 0x00};
        assert(wine::dispatch_winusb_hid_ioctl(
            dfake, wine::kIoctlWinUsbControl, ctrl_in, out, st));
        assert(st == NtStatus::Success && out.size() == 4 && out[0] == 0x12);

        // WinUSB WritePipe (ep 0x02 + payload).
        assert(wine::dispatch_winusb_hid_ioctl(
            dfake, wine::kIoctlWinUsbWritePipe, {0x02, 'A', 'B'}, out, st));
        assert(st == NtStatus::Success);

        // WinUSB ReadPipe (ep 0x82 + u32 len=16).
        assert(wine::dispatch_winusb_hid_ioctl(
            dfake, wine::kIoctlWinUsbReadPipe, {0x82, 16, 0, 0, 0}, out, st));
        assert(st == NtStatus::Success && out.size() == 2 && out[0] == 0xca);

        // WinUSB ResetPipe.
        assert(wine::dispatch_winusb_hid_ioctl(
            dfake, wine::kIoctlWinUsbResetPipe, {0x82}, out, st));
        assert(st == NtStatus::Success);

        // HID SetFeature + GetFeature.
        assert(wine::dispatch_winusb_hid_ioctl(
            dfake, wine::kIoctlHidSetFeature, {0x05, 0x42}, out, st));
        assert(st == NtStatus::Success);
        assert(wine::dispatch_winusb_hid_ioctl(
            dfake, wine::kIoctlHidGetFeature, {0x05}, out, st));
        assert(st == NtStatus::Success && out.size() >= 2 && out[1] == 0x42);

        // Non-WinUSB/HID IOCTL is ignored (returns false).
        assert(!wine::dispatch_winusb_hid_ioctl(dfake, 0x00220000u, {}, out, st));
    }
    std::cout << "urb/wine-gaps: ok\n";
}
