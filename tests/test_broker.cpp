#include "longene/broker.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <thread>
using namespace longene;
namespace fs = std::filesystem;

static StoredDriver fake_driver(const std::string& version, bool kmdf = false,
                                bool coinstaller = false) {
    StoredDriver d;
    d.id = "synthetic-" + version;
    d.info.provider = "Synthetic Devices Ltd";
    d.info.driver_version = version;
    d.info.is_kmdf = kmdf;
    d.info.has_coinstaller = coinstaller;
    InfModel model;
    model.description = "Synthetic Licence Dongle";
    model.hardware_ids = {"USB\\VID_0529&PID_0001"};
    d.info.models = {model};
    return d;
}
static DeviceInfo dongle() {
    DeviceInfo d;
    d.vendor_id = 0x0529;
    d.product_id = 0x0001;
    d.usb_class = 0xff;
    d.product = "Synthetic Licence Dongle";
    return d;
}

void test_broker() {
    Policy policy;
    // No driver installed yet -> plain-language install step.
    auto plan = plan_for_device(dongle(), {}, policy);
    assert(plan.action == PlanAction::InstallDriverFirst);
    assert(plan.explanation.find("longenectl install") != std::string::npos);

    // Installed driver -> ready; newest version wins.
    plan = plan_for_device(dongle(),
                           {fake_driver("1.0"), fake_driver("2.4.1.0")}, policy);
    assert(plan.action == PlanAction::UseInstalledDriver);
    assert(plan.driver && plan.driver->info.driver_version == "2.4.1.0");

    // Policy can turn Tier 2 off; explanation says how to enable.
    Policy no_tier2 = policy;
    no_tier2.allow_hosted_driver = false;
    plan = plan_for_device(dongle(), {fake_driver("2.4.1.0")}, no_tier2);
    assert(plan.action == PlanAction::Blocked);
    assert(plan.explanation.find("allow_tier2=true") != std::string::npos);

    // Deny list wins over everything.
    Policy deny = policy;
    deny.denied_devices.insert({0x0529, 0x0001});
    assert(plan_for_device(dongle(), {fake_driver("2.4.1.0")}, deny).action ==
           PlanAction::Blocked);

    // Co-installer -> Tier 4, blocked until policy allows micro-VM.
    plan = plan_for_device(dongle(), {fake_driver("2.4.1.0", false, true)}, policy);
    assert(plan.action == PlanAction::Blocked && plan.tier == Tier::MicroVm);
    Policy allow_vm = policy;
    allow_vm.allow_micro_vm = true;
    plan = plan_for_device(dongle(), {fake_driver("2.4.1.0", false, true)}, allow_vm);
    assert(plan.action == PlanAction::NeedsMicroVm);

    // Native HID device needs nothing.
    DeviceInfo keyboard;
    keyboard.usb_class = 0x03;
    assert(plan_for_device(keyboard, {}, policy).action == PlanAction::UseNative);

    // Whole-machine filter honestly refused.
    DeviceInfo anticheat = dongle();
    anticheat.is_whole_machine_filter = true;
    assert(plan_for_device(anticheat, {}, policy).action == PlanAction::Unsupported);

    // Policy file parsing.
    fs::path dir = fs::temp_directory_path() / "longene-test-policy";
    fs::create_directories(dir);
    { std::ofstream(dir / "policy.conf")
          << "# comment\nallow_tier4 = yes\ndeny=0529:0001\nunknown_key=1\n"; }
    Policy loaded = Policy::load(dir / "policy.conf");
    assert(loaded.allow_micro_vm);
    assert(loaded.denied_devices.count({0x0529, 0x0001}));
    assert(Policy::load(dir / "missing.conf").allow_hosted_driver);
    fs::remove_all(dir);

    // Claiming: exclusive, conflict names holder, release frees,
    // expiry frees a crashed owner's claim.
    ClaimManager claims(std::chrono::seconds(1));
    std::string held_by;
    auto key = ClaimManager::usb_key(0x0529, 0x0001, "serial-123");
    auto first = claims.claim(key, "host-a", held_by);
    assert(first.valid);
    auto second = claims.claim(key, "host-b", held_by);
    assert(!second.valid && held_by == "host-a");
    assert(claims.holder(key) == std::optional<std::string>("host-a"));
    assert(!claims.release(second));
    assert(claims.release(first));
    assert(claims.claim(key, "host-b", held_by).valid);
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    assert(!claims.holder(key).has_value());
    assert(claims.active_claims() == 0);

    std::cout << "broker: ok\n";
}
