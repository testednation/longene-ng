#include "longene/classify.hpp"
#include <cassert>
#include <iostream>
using namespace longene;

void test_classify() {
    DeviceInfo hid; hid.usb_class = 0x03;
    assert(classify(hid).tier == Tier::Native);

    DeviceInfo dongle; dongle.usb_class = 0xff; dongle.has_vendor_sys = true;
    assert(classify(dongle).tier == Tier::HostedDriver);

    DeviceInfo kmdf = dongle; kmdf.is_kmdf = true;
    assert(classify(kmdf).tier == Tier::HostedDriver);

    DeviceInfo pci = dongle; pci.needs_dma = true; pci.needs_irq = true;
    assert(classify(pci).tier == Tier::KernelAssisted);

    DeviceInfo storage = dongle; storage.is_storage_filter = true;
    assert(classify(storage).tier == Tier::MicroVm);

    DeviceInfo tamper = dongle; tamper.anti_tamper = true;
    assert(classify(tamper).tier == Tier::MicroVm);

    DeviceInfo cheat = dongle; cheat.is_whole_machine_filter = true;
    assert(classify(cheat).tier == Tier::Unsupported);

    DeviceInfo winusb; winusb.is_winusb = true;
    assert(classify(winusb).tier == Tier::ApiShim);
    std::cout << "classify: ok\n";
}
