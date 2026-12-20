#pragma once
// Tier 4 micro-VM provisioning: prepare everything a beginner
// needs, show the exact commands, and only run them on request.
// The Windows image/licence is always the user's own; Longene-ng
// never downloads or activates Windows.
#include <filesystem>
#include <string>
#include <vector>

#include "longene/broker.hpp"
#include "longene/tiers.hpp"

namespace longene {

struct VmProvisionPlan {
    std::filesystem::path iso;    // user's licensed Windows ISO
    std::filesystem::path disk;   // qcow2 to create
    int disk_gb = 32;
    int memory_mb = 4096;
    int cpus = 2;
    std::vector<std::string> steps;    // plain language, in order
    std::vector<std::string> create_disk_command;  // qemu-img argv
    std::vector<std::string> install_command;      // qemu argv w/ ISO
    std::string autounattend_xml;      // unattended install answers
    std::string problem;               // "" if plan is usable
};

VmProvisionPlan plan_vm_provision(const std::filesystem::path& iso,
                                  const std::filesystem::path& disk,
                                  int disk_gb = 32, int memory_mb = 4096,
                                  int cpus = 2);

// Write autounattend.xml next to the disk; "" or plain error.
std::string write_autounattend(const VmProvisionPlan& plan);

// Create the qcow2 disk by running qemu-img (argv, no shell).
// Refuses to overwrite an existing disk. "" or plain error.
std::string create_vm_disk(const VmProvisionPlan& plan,
                           const std::string& qemu_img = "qemu-img");


// Tier 4 auto-routing: when a device plan says only a real
// Windows kernel will do, decide automatically whether the
// micro-VM can take it now, and say exactly what is missing if
// not. Pure decision; running the command stays explicit.
struct AutoRoute {
    bool route_to_vm = false;
    std::vector<std::string> command;  // qemu argv when routing
    std::vector<std::string> steps;    // plain language, in order
    std::string explanation;
};

AutoRoute plan_auto_route(const DeviceInfo& device,
                          const DevicePlan& plan, bool allow_tier4,
                          const TierReadiness& tier4,
                          const std::filesystem::path& vm_disk,
                          int memory_mb = 4096, int cpus = 2);


// RemoteApp presentation: run one program from the Tier 4 VM in
// its own Linux window via FreeRDP, instead of a full desktop.
// Pure plan: exact command + .rdp file + plain steps.
struct RemoteAppPlan {
    std::vector<std::string> command;  // xfreerdp argv
    std::string rdp_file;              // .rdp contents
    std::vector<std::string> steps;
    std::string problem;  // "" if usable
};

RemoteAppPlan plan_remoteapp(const std::string& program_path,
                             const std::string& host = "127.0.0.1",
                             int port = 3389,
                             const std::string& user = "Longene");

}  // namespace longene
