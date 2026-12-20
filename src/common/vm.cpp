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


AutoRoute plan_auto_route(const DeviceInfo& device,
                          const DevicePlan& plan, bool allow_tier4,
                          const TierReadiness& tier4,
                          const std::filesystem::path& vm_disk,
                          int memory_mb, int cpus) {
    AutoRoute route;
    if (plan.action != PlanAction::NeedsMicroVm) {
        route.explanation =
            "No micro-VM needed: " + plan.explanation;
        return route;
    }
    if (!allow_tier4) {
        route.explanation =
            "This device needs a real Windows kernel, but Tier 4 "
            "is off. Turn it on with allow_tier4=true in policy.conf "
            "and Longene-ng will route it to the micro-VM "
            "automatically.";
        route.steps = {"Add allow_tier4=true to policy.conf",
                       "Plug the device in again"};
        return route;
    }
    if (!tier4.ready) {
        route.explanation =
            "This device needs the micro-VM, but this computer is "
            "not ready for it yet: " + tier4.summary;
        route.steps = tier4.checks;
        route.steps.push_back(
            "Run 'longenectl doctor' after fixing the above");
        return route;
    }
    std::error_code ec;
    if (!fs::exists(vm_disk, ec)) {
        route.explanation =
            "This device needs the micro-VM, but no Windows disk "
            "exists yet at " + vm_disk.string() + ".";
        route.steps = {
            "Get your own licensed Windows ISO",
            "Run: longenectl vm create --iso <your.iso> --disk " +
                vm_disk.string(),
            "Install Windows once in the VM, then plug the device "
            "in again"};
        return route;
    }
    route.route_to_vm = true;
    route.command = micro_vm_command(vm_disk.string(), device.vendor_id,
                                     device.product_id, memory_mb, cpus);
    route.explanation =
        "Routing this device to the Windows micro-VM automatically "
        "(USB passthrough). Your program will see it inside Windows; "
        "nothing is emulated.";
    route.steps = {"Start the micro-VM with the device passed through",
                   "Open your program inside Windows"};
    return route;
}


RemoteAppPlan plan_remoteapp(const std::string& program_path,
                             const std::string& host, int port,
                             const std::string& user) {
    RemoteAppPlan plan;
    if (program_path.empty() ||
        program_path.find(".exe") == std::string::npos) {
        plan.problem =
            "Give the Windows program to present, for example "
            "'C:\\Program Files\\Vendor\\app.exe' inside the VM.";
        return plan;
    }
    if (port <= 0 || port > 65535) {
        plan.problem = "That port number is not usable.";
        return plan;
    }
    std::string server = host + ":" + std::to_string(port);
    plan.command = {"xfreerdp", "/v:" + server, "/u:" + user,
                    "/app:||" + program_path, "/clipboard",
                    "/dynamic-resolution", "/cert:ignore"};
    plan.rdp_file =
        "full address:s:" + server + "\r\n"
        "username:s:" + user + "\r\n"
        "remoteapplicationmode:i:1\r\n"
        "remoteapplicationprogram:s:||" + program_path + "\r\n"
        "remoteapplicationname:s:Longene-ng program\r\n"
        "redirectclipboard:i:1\r\n"
        "dynamic resolution:i:1\r\n";
    plan.steps = {
        "Start the Tier 4 micro-VM (longenectl vm / auto-routing)",
        "In Windows, allow Remote Desktop for user " + user,
        "Run the FreeRDP command below; the program opens in its "
        "own Linux window, dongle passed through"};
    return plan;
}

}  // namespace longene
