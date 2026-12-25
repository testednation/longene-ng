#include "longene/vm.hpp"
#include "longene/tiers.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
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
        "Start the Tier 4 micro-VM (plugwine vm quickstart)",
        "In Windows, allow Remote Desktop for user " + user,
        "Run the FreeRDP command below; the program opens in its "
        "own Linux window, dongle passed through"};
    return plan;
}

namespace {

bool vm_cmd_on_path(const char* prog) {
    const char* raw = std::getenv("PATH");
    if (!raw) return false;
    std::string p(raw);
    size_t pos = 0;
    while (pos <= p.size()) {
        size_t c = p.find(':', pos);
        std::string dir = p.substr(pos, c == std::string::npos ? std::string::npos : c - pos);
        if (!dir.empty() && ::access((fs::path(dir) / prog).c_str(), X_OK) == 0)
            return true;
        if (c == std::string::npos) break;
        pos = c + 1;
    }
    return false;
}

std::string format_hex4(uint16_t v) {
    char buf[8];
    std::snprintf(buf, sizeof(buf), "0x%04x", v);
    return buf;
}

}  // namespace

VmHostReadiness inspect_vm_host_readiness() {
    VmHostReadiness r;
    r.kvm_ok = (::access("/dev/kvm", R_OK | W_OK) == 0);
    r.qemu_ok = vm_cmd_on_path("qemu-system-x86_64");
    r.qemu_img_ok = vm_cmd_on_path("qemu-img");
    if (vm_cmd_on_path("xfreerdp3")) r.freerdp_bin = "xfreerdp3";
    else if (vm_cmd_on_path("xfreerdp")) r.freerdp_bin = "xfreerdp";
    else if (vm_cmd_on_path("wlfreerdp")) r.freerdp_bin = "wlfreerdp";
    r.freerdp_ok = !r.freerdp_bin.empty();
    r.swtpm_ok = vm_cmd_on_path("swtpm");

    const char* ovmf_candidates[] = {
        "/usr/share/OVMF/OVMF_CODE_4M.fd",
        "/usr/share/OVMF/OVMF_CODE.fd",
        "/usr/share/edk2/ovmf/OVMF_CODE.fd",
        "/usr/share/qemu/OVMF.fd",
    };
    for (const char* cand : ovmf_candidates) {
        if (::access(cand, R_OK) == 0) {
            r.ovmf_ok = true;
            r.ovmf_code_path = cand;
            break;
        }
    }
    const char* virtio_candidates[] = {
        "/usr/share/virtio-win/virtio-win.iso",
        "/usr/share/drivers/virtio-win.iso",
    };
    for (const char* cand : virtio_candidates) {
        if (::access(cand, R_OK) == 0) {
            r.virtio_iso_path = cand;
            break;
        }
    }

    if (r.kvm_ok && r.qemu_ok && r.qemu_img_ok && r.freerdp_ok) {
        r.summary = "Tier 4 Seamless Micro-VM READY (KVM + QEMU + " + r.freerdp_bin +
                    (r.ovmf_ok ? " + UEFI OVMF" : "") + ")";
    } else {
        std::vector<std::string> missing;
        if (!r.kvm_ok) missing.push_back("/dev/kvm");
        if (!r.qemu_ok) missing.push_back("qemu-system-x86_64");
        if (!r.qemu_img_ok) missing.push_back("qemu-img");
        if (!r.freerdp_ok) missing.push_back("xfreerdp");
        std::string m;
        for (size_t i = 0; i < missing.size(); ++i) {
            if (i) m += ", ";
            m += missing[i];
        }
        r.summary = "Tier 4 Micro-VM missing: " + m;
        r.install_hint =
            "Install on Debian/Ubuntu: sudo apt install qemu-system-x86 qemu-utils ovmf freerdp2-x11 (or freerdp3-x11)";
    }
    return r;
}

std::vector<std::string> build_vm_quickstart_command(
    const VmQuickstartConfig& cfg, const VmHostReadiness& host) {
    std::vector<std::string> cmd = {
        "qemu-system-x86_64",
        "-machine", host.kvm_ok ? "q35,accel=kvm" : "q35",
        "-cpu", host.kvm_ok ? "host" : "max",
        "-m", std::to_string(cfg.memory_mb > 0 ? cfg.memory_mb : 4096),
        "-smp", std::to_string(cfg.cpus > 0 ? cfg.cpus : 4),
    };
    if (host.ovmf_ok && !host.ovmf_code_path.empty()) {
        cmd.push_back("-drive");
        cmd.push_back("if=pflash,format=raw,readonly=on,file=" + host.ovmf_code_path);
    }
    cmd.push_back("-drive");
    cmd.push_back("file=" + cfg.disk.string() + ",format=qcow2,if=virtio");
    if (!cfg.iso.empty()) {
        cmd.push_back("-cdrom");
        cmd.push_back(cfg.iso.string());
        cmd.push_back("-boot");
        cmd.push_back("d");
    }
    std::string viso = cfg.virtio_iso.empty() ? host.virtio_iso_path : cfg.virtio_iso.string();
    if (!viso.empty()) {
        cmd.push_back("-drive");
        cmd.push_back("file=" + viso + ",media=cdrom,readonly=on");
    }
    // User-mode networking with localhost-only RDP forwarding for Seamless RemoteApp.
    uint16_t rdp = cfg.rdp_port ? cfg.rdp_port : 3389;
    cmd.push_back("-netdev");
    cmd.push_back("user,id=net0,hostfwd=tcp:127.0.0.1:" + std::to_string(rdp) + "-:3389");
    cmd.push_back("-device");
    cmd.push_back("virtio-net-pci,netdev=net0");
    cmd.push_back("-device");
    cmd.push_back("qemu-xhci");
    if (cfg.usb_vid != 0 && cfg.usb_pid != 0) {
        cmd.push_back("-device");
        cmd.push_back("usb-host,vendorid=" + format_hex4(cfg.usb_vid) +
                      ",productid=" + format_hex4(cfg.usb_pid));
    }
    cmd.push_back("-display");
    cmd.push_back(cfg.headless ? "none" : "gtk");
    return cmd;
}

VmQuickstartResult run_vm_quickstart(const VmQuickstartConfig& cfg, bool dry_run) {
    VmQuickstartResult res;
    res.dry_run = dry_run;
    auto host = inspect_vm_host_readiness();
    if (cfg.disk.empty()) {
        res.message = "Provide a --disk path (e.g. ~/plugwine-win11.qcow2).";
        return res;
    }
    res.command = build_vm_quickstart_command(cfg, host);

    if (dry_run) {
        res.ok = true;
        std::string line;
        for (size_t i = 0; i < res.command.size(); ++i) {
            if (i) line += ' ';
            line += res.command[i];
        }
        res.message = "[dry-run] " + host.summary + "\nCommand: " + line +
                      (host.install_hint.empty() ? "" : "\n" + host.install_hint);
        return res;
    }

    if (!host.qemu_ok) {
        res.message = "qemu-system-x86_64 not found. " + host.install_hint;
        return res;
    }
    std::error_code ec;
    if (!fs::exists(cfg.disk, ec)) {
        if (cfg.iso.empty() || !fs::exists(cfg.iso, ec)) {
            res.message = "VM disk does not exist yet (" + cfg.disk.string() +
                          ") and no licensed Windows ISO was provided to create it.";
            return res;
        }
        auto plan = plan_vm_provision(cfg.iso, cfg.disk, cfg.disk_gb, cfg.memory_mb, cfg.cpus);
        std::string derr = create_vm_disk(plan);
        if (!derr.empty()) {
            res.message = derr;
            return res;
        }
        (void)write_autounattend(plan);
    }

    pid_t pid = ::fork();
    if (pid < 0) {
        res.message = std::string("fork failed: ") + std::strerror(errno);
        return res;
    }
    if (pid == 0) {
        ::setsid();
        std::vector<char*> argv;
        for (auto& a : res.command) argv.push_back(a.data());
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    res.ok = true;
    res.pid = pid;
    res.message = "Started Tier 4 Micro-VM (PID " + std::to_string(pid) +
                  ", RDP on 127.0.0.1:" + std::to_string(cfg.rdp_port ? cfg.rdp_port : 3389) + ").";
    return res;
}

VmQuickstartResult launch_remoteapp(const std::string& program_path,
                                    const std::string& host, int port,
                                    const std::string& user, bool dry_run) {
    VmQuickstartResult res;
    res.dry_run = dry_run;
    auto plan = plan_remoteapp(program_path, host, port, user);
    if (!plan.problem.empty()) {
        res.message = plan.problem;
        return res;
    }
    auto readiness = inspect_vm_host_readiness();
    std::string bin = readiness.freerdp_bin.empty() ? "xfreerdp" : readiness.freerdp_bin;
    std::string server = host + ":" + std::to_string(port);
    res.command = {bin,
                   "/v:" + server,
                   "/u:" + user,
                   "/app:program:\"" + program_path + "\"",
                   "/clipboard",
                   "/dynamic-resolution",
                   "+fonts",
                   "/cert:tofu"};
    if (dry_run) {
        res.ok = true;
        std::string line;
        for (size_t i = 0; i < res.command.size(); ++i) {
            if (i) line += ' ';
            line += res.command[i];
        }
        res.message = "[dry-run] Seamless RemoteApp command: " + line;
        return res;
    }
    if (!readiness.freerdp_ok) {
        res.message = "FreeRDP client (xfreerdp / xfreerdp3 / wlfreerdp) is not installed. " +
                      readiness.install_hint;
        return res;
    }
    pid_t pid = ::fork();
    if (pid < 0) {
        res.message = std::string("fork failed: ") + std::strerror(errno);
        return res;
    }
    if (pid == 0) {
        ::setsid();
        std::vector<char*> argv;
        for (auto& a : res.command) argv.push_back(a.data());
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    res.ok = true;
    res.pid = pid;
    res.message = "Launched Seamless RemoteApp (" + bin + ", PID " + std::to_string(pid) + ").";
    return res;
}

}  // namespace longene
