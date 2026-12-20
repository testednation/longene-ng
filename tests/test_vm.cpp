#include "longene/vm.hpp"
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
using namespace longene;
namespace fs = std::filesystem;

void test_vm() {
    fs::path root = fs::temp_directory_path() / "longene-vm-test";
    fs::remove_all(root);
    fs::create_directories(root);
    fs::path iso = root / "windows.iso";
    std::ofstream(iso) << "fake iso for plan test";

    auto plan = plan_vm_provision(iso, root / "disk.qcow2", 32);
    assert(plan.problem.empty());
    assert(plan.steps.size() == 4);
    assert(plan.create_disk_command[0] == "qemu-img");
    assert(plan.create_disk_command.back() == "32G");
    bool cdrom = false;
    for (const auto& arg : plan.install_command)
        if (arg == iso.string()) cdrom = true;
    assert(cdrom);
    assert(plan.autounattend_xml.find("HideOnlineAccountScreens") !=
           std::string::npos);
    assert(plan.autounattend_xml.find("ProductKey") == std::string::npos);

    assert(write_autounattend(plan).empty());
    assert(fs::exists(root / "autounattend.xml"));

    // Missing ISO and tiny disk are plain problems, not crashes.
    assert(!plan_vm_provision(root / "nope.iso", root / "d.qcow2")
                .problem.empty());
    assert(!plan_vm_provision(iso, root / "d.qcow2", 4).problem.empty());

    // Existing disk is never overwritten.
    std::ofstream(root / "disk.qcow2") << "keep me";
    assert(create_vm_disk(plan).find("not overwriting") !=
           std::string::npos);


    // Tier 4 auto-routing decisions.
    {
        DeviceInfo device;
        device.vendor_id = 0x0529;
        device.product_id = 0x0001;
        DevicePlan plan{PlanAction::NeedsMicroVm, Tier::MicroVm,
                        std::nullopt, "needs Windows"};
        TierReadiness ready{true, {"ok: kvm"}, "ready"};
        fs::path disk = root / "disk.qcow2";  // created above
        auto route = plan_auto_route(device, plan, true, ready, disk);
        assert(route.route_to_vm && !route.command.empty());
        bool passthrough = false;
        for (auto& arg : route.command)
            if (arg.find("usb-host") != std::string::npos)
                passthrough = true;
        assert(passthrough);
        // Policy off / not ready / no disk: plain blockers.
        assert(!plan_auto_route(device, plan, false, ready, disk)
                    .route_to_vm);
        TierReadiness not_ready{false, {"missing: /dev/kvm"}, "no kvm"};
        auto blocked =
            plan_auto_route(device, plan, true, not_ready, disk);
        assert(!blocked.route_to_vm &&
               blocked.explanation.find("not ready") !=
                   std::string::npos);
        auto no_disk = plan_auto_route(device, plan, true, ready,
                                       root / "missing.qcow2");
        assert(!no_disk.route_to_vm &&
               no_disk.explanation.find("no Windows disk") !=
                   std::string::npos);
        // Non-VM plans never route.
        DevicePlan native{PlanAction::UseNative, Tier::Native,
                          std::nullopt, "linux handles it"};
        assert(!plan_auto_route(device, native, true, ready, disk)
                    .route_to_vm);
    }

    // RemoteApp presentation plan.
    {
        auto app = plan_remoteapp("C:\\Vendor\\app.exe");
        assert(app.problem.empty());
        bool saw_app = false;
        for (auto& arg : app.command)
            if (arg.find("/app:||") == 0) saw_app = true;
        assert(saw_app);
        assert(app.rdp_file.find("remoteapplicationmode:i:1") !=
               std::string::npos);
        assert(!plan_remoteapp("").problem.empty());
        assert(!plan_remoteapp("C:\\x.exe", "127.0.0.1", 99999)
                    .problem.empty());
    }
    fs::remove_all(root);
    std::cout << "vm: ok\n";
}
