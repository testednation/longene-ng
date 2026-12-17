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
    std::cout << "urb/wine-gaps: ok\n";
}
