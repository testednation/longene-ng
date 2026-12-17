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

    fs::remove_all(root);
    std::cout << "vm: ok\n";
}
