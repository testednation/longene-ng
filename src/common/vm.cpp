#include "longene/vm.hpp"
#include "longene/tiers.hpp"
#include <cerrno>
#include <cstring>
#include <fstream>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;
namespace longene {
namespace {

std::string autounattend() {
    // Minimal unattended answers: skip OOBE privacy screens, local
    // account named Longene (user sets password at first logon),
    // no product key (user activates their own licence).
    return R"(<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup"
               processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35"
               language="neutral" versionScope="nonSxS">
      <OOBE>
        <HideEULAPage>true</HideEULAPage>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
        <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts>
        <LocalAccounts>
          <LocalAccount wcm:action="add"
              xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
            <Name>Longene</Name>
            <Group>Administrators</Group>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
    </component>
  </settings>
</unattend>
)";
}

}  // namespace

VmProvisionPlan plan_vm_provision(const fs::path& iso, const fs::path& disk,
                                  int disk_gb, int memory_mb, int cpus) {
    VmProvisionPlan plan;
    plan.iso = iso;
    plan.disk = disk;
    plan.disk_gb = disk_gb;
    plan.memory_mb = memory_mb;
    plan.cpus = cpus;
    plan.autounattend_xml = autounattend();
    if (iso.empty() || !fs::exists(iso))
        plan.problem =
            "Windows ISO not found: " + iso.string() +
            ". Tier 4 needs your own licensed Windows ISO; "
            "Longene-ng does not download Windows.";
    else if (disk_gb < 16)
        plan.problem = "disk is too small for Windows (use at least 16 GB)";
    plan.create_disk_command = {"qemu-img", "create", "-f", "qcow2",
                                disk.string(),
                                std::to_string(disk_gb) + "G"};
    plan.install_command = {
        "qemu-system-x86_64", "-machine", "q35,accel=kvm",
        "-cpu", "host", "-m", std::to_string(memory_mb),
        "-smp", std::to_string(cpus),
        "-drive", "file=" + disk.string() + ",format=qcow2,if=virtio",
        "-cdrom", iso.string(), "-boot", "d",
        "-device", "qemu-xhci", "-display", "gtk"};
    plan.steps = {
        "Create a " + std::to_string(disk_gb) +
            " GB virtual disk at " + disk.string(),
        "Write autounattend.xml next to it (skips setup questions; "
        "you set the password and activate your own licence)",
        "Boot your Windows ISO once to install into the disk",
        "After that, longened starts the micro-VM only when a "
        "device needs Tier 4, with that device passed through",
    };
    return plan;
}

std::string write_autounattend(const VmProvisionPlan& plan) {
    fs::path out = plan.disk.parent_path() / "autounattend.xml";
    std::error_code ec;
    fs::create_directories(out.parent_path(), ec);
    std::ofstream file(out);
    if (!file) return "could not write " + out.string();
    file << plan.autounattend_xml;
    return file ? "" : "could not write " + out.string();
}

std::string create_vm_disk(const VmProvisionPlan& plan,
                           const std::string& qemu_img) {
    if (!plan.problem.empty()) return plan.problem;
    if (fs::exists(plan.disk))
        return "disk already exists, not overwriting: " +
               plan.disk.string();
    std::error_code ec;
    fs::create_directories(plan.disk.parent_path(), ec);
    pid_t pid = ::fork();
    if (pid < 0)
        return std::string("could not start qemu-img: ") +
               std::strerror(errno);
    if (pid == 0) {
        std::vector<std::string> argv_storage = plan.create_disk_command;
        argv_storage[0] = qemu_img;
        std::vector<char*> argv;
        for (auto& arg : argv_storage) argv.push_back(arg.data());
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        return "qemu-img failed (is QEMU installed?)";
    return fs::exists(plan.disk) ? "" : "disk was not created";
}

}  // namespace longene
