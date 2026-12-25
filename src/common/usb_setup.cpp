#include "longene/usb_setup.hpp"
#include "longene/usb.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <grp.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace longene {
namespace {

std::string find_prog(const char* prog, const char* path_override) {
    const char* raw = path_override ? path_override : std::getenv("PATH");
    if (!raw || !*raw) return "";
    std::string p(raw);
    size_t start = 0;
    while (start <= p.size()) {
        size_t colon = p.find(':', start);
        std::string dir =
            p.substr(start, colon == std::string::npos ? std::string::npos
                                                       : colon - start);
        if (!dir.empty()) {
            fs::path cand = fs::path(dir) / prog;
            if (::access(cand.c_str(), X_OK) == 0) return cand.string();
        }
        if (colon == std::string::npos) break;
        start = colon + 1;
    }
    return "";
}

bool user_in_group(const char* group_name) {
    struct group* gr = ::getgrnam(group_name);
    if (!gr) return false;
    gid_t target = gr->gr_gid;
    if (::getgid() == target || ::getegid() == target) return true;
    int ng = ::getgroups(0, nullptr);
    if (ng <= 0) return false;
    std::vector<gid_t> groups(static_cast<size_t>(ng));
    ng = ::getgroups(ng, groups.data());
    for (int i = 0; i < ng; ++i)
        if (groups[static_cast<size_t>(i)] == target) return true;
    return false;
}

int run_argv(std::vector<std::string> argv) {
    if (argv.empty()) return -1;
    if (argv[0] == "sudo" && !::isatty(STDIN_FILENO))
        argv.insert(argv.begin() + 1, "-n");
    pid_t pid = ::fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (auto& a : argv) cargv.push_back(a.data());
        cargv.push_back(nullptr);
        ::execvp(cargv[0], cargv.data());
        ::_exit(127);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

bool is_ccid_or_smartcard_usb(const DeviceInfo& d) {
    if (d.usb_class == 0x0b) return true;
    // Known CCID / smart-card / token dongle vendors:
    // SafeNet/Aladdin (0529), Gemalto (08e6), Yubico (1050), Feitian (096e),
    // Identiv (04e6), ACS (072f), Cherry (046a).
    switch (d.vendor_id) {
        case 0x0529:
        case 0x08e6:
        case 0x1050:
        case 0x096e:
        case 0x04e6:
        case 0x072f:
            return true;
        default:
            return false;
    }
}

}  // namespace

std::string default_udev_rules_content() {
    return
        "# PlugWine / Longene-ng USB dongle & industrial serial rules\n"
        "# Grants active desktop sessions (uaccess) access without running Wine as root.\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"0529\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"064f\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"0a89\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"0d7a\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"07c4\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"04b9\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"096e\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"08e6\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"1050\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"usb\", ATTR{idVendor}==\"1209\", ATTR{idProduct}==\"4c4e\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"tty\", ATTRS{idVendor}==\"0403\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"tty\", ATTRS{idVendor}==\"10c4\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"tty\", ATTRS{idVendor}==\"1a86\", MODE=\"0660\", TAG+=\"uaccess\"\n"
        "SUBSYSTEM==\"tty\", ATTRS{idVendor}==\"067b\", MODE=\"0660\", TAG+=\"uaccess\"\n";
}

UsbSetupStatus inspect_usb_and_ccid_status(const char* path_override) {
    UsbSetupStatus st;
    st.udev_rule_installed =
        ::access("/etc/udev/rules.d/99-longene-ng.rules", F_OK) == 0 ||
        ::access("/etc/udev/rules.d/99-plugwine.rules", F_OK) == 0 ||
        ::access("/lib/udev/rules.d/99-longene-ng.rules", F_OK) == 0;
    st.in_plugdev = user_in_group("plugdev");
    st.in_dialout = user_in_group("dialout");
    st.pcscd_installed = !find_prog("pcscd", path_override).empty() ||
                         ::access("/usr/sbin/pcscd", X_OK) == 0;
    st.pcscd_running = ::access("/run/pcscd/pcscd.comm", F_OK) == 0;

    for (const auto& d : enumerate_usb_sysfs())
        if (is_ccid_or_smartcard_usb(d)) ++st.ccid_readers;

    std::string elev;
    if (!find_prog("pkexec", path_override).empty()) elev = "pkexec";
    else if (!find_prog("sudo", path_override).empty()) elev = "sudo";

    auto make_cmd = [&](std::initializer_list<std::string> args) {
        std::vector<std::string> v;
        if (!elev.empty()) v.push_back(elev);
        for (const auto& a : args) v.push_back(a);
        return v;
    };

    st.udev_fix_cmd = make_cmd({"install", "-m", "644",
                                "/tmp/99-plugwine.rules",
                                "/etc/udev/rules.d/99-longene-ng.rules"});

    if (!find_prog("apt-get", path_override).empty())
        st.pcscd_install_cmd = make_cmd({"apt-get", "install", "-y", "pcscd", "libccid"});
    else if (!find_prog("dnf", path_override).empty())
        st.pcscd_install_cmd = make_cmd({"dnf", "install", "-y", "pcsc-lite", "pcsc-lite-ccid"});
    else if (!find_prog("pacman", path_override).empty())
        st.pcscd_install_cmd = make_cmd({"pacman", "-S", "--noconfirm", "pcsclite", "ccid"});
    else if (!find_prog("zypper", path_override).empty())
        st.pcscd_install_cmd = make_cmd({"zypper", "--non-interactive", "install", "pcsc-lite", "pcsc-ccid"});

    if (st.udev_rule_installed) {
        st.usb_summary = "USB dongle udev rules are installed (no root needed for dongles).";
    } else {
        st.usb_summary = "USB dongle udev rules are not installed yet — click 'Fix USB Permissions' once so plugged-in dongles are accessible without sudo.";
    }

    if (st.pcscd_running) {
        st.pcscd_summary = "Smart Card (PC/SC CCID) service is running (" +
                           std::to_string(st.ccid_readers) + " reader(s) seen).";
    } else if (st.pcscd_installed) {
        st.pcscd_summary = "pcscd is installed but not running yet (start with: sudo systemctl start pcscd).";
    } else {
        st.pcscd_summary = "Smart Card (CCID/winscard) support is optional — install pcscd if you use SafeNet eToken, Gemalto, YubiKey, or Feitian smart-card dongles.";
    }
    return st;
}

SetupActionResult apply_usb_permissions_fix(bool dry_run) {
    auto st = inspect_usb_and_ccid_status();
    if (dry_run) {
        std::string cmd;
        for (const auto& a : st.udev_fix_cmd) cmd += a + " ";
        return {true, "Dry run: would write /tmp/99-plugwine.rules and run: " + cmd +
                          "then reload udevadm."};
    }
    fs::path tmp_rule = "/tmp/99-plugwine.rules";
    {
        std::ofstream out(tmp_rule, std::ios::trunc);
        if (!out) return {false, "Could not stage temporary udev rules file."};
        out << default_udev_rules_content();
    }
    int rc = run_argv(st.udev_fix_cmd);
    std::error_code ec;
    fs::remove(tmp_rule, ec);
    if (rc != 0) {
        return {false, "Could not install udev rules automatically (administrator approval required). You can run 'sudo longenectl fix-usb' in a terminal."};
    }
    std::string elev = (!st.udev_fix_cmd.empty() &&
                        (st.udev_fix_cmd[0] == "pkexec" || st.udev_fix_cmd[0] == "sudo"))
                           ? st.udev_fix_cmd[0]
                           : "";
    if (!find_prog("udevadm", nullptr).empty()) {
        std::vector<std::string> reload;
        if (!elev.empty()) reload.push_back(elev);
        reload.push_back("udevadm");
        reload.push_back("control");
        reload.push_back("--reload-rules");
        run_argv(reload);
    }
    return {true, "USB dongle & serial permissions installed! Unplug and replug your dongle once to apply."};
}

SetupActionResult install_pcscd_inline(bool dry_run) {
    auto st = inspect_usb_and_ccid_status();
    if (st.pcscd_running)
        return {true, "Smart Card service (pcscd) is already running."};
    if (st.pcscd_install_cmd.empty())
        return {false, "No supported Linux package manager detected to install pcscd automatically."};
    if (dry_run) {
        std::string cmd;
        for (const auto& a : st.pcscd_install_cmd) cmd += a + " ";
        return {true, "Dry run: would run: " + cmd};
    }
    int rc = run_argv(st.pcscd_install_cmd);
    if (rc != 0)
        return {false, "Could not install pcscd automatically (administrator approval required)."};
    return {true, "Smart Card (pcscd + CCID) packages installed!"};
}

}  // namespace longene
