#pragma once
// Tier 4 micro-VM provisioning: prepare everything a beginner
// needs, show the exact commands, and only run them on request.
// The Windows image/licence is always the user's own; Longene-ng
// never downloads or activates Windows.
#include <filesystem>
#include <string>
#include <vector>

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

}  // namespace longene
