#include "longene/sandbox.hpp"
#include "longene/loader.hpp"
#include "../../headers/longene/driver_abi.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

namespace longene {
namespace {

struct ChildReport {
    int32_t loaded;
    int32_t entry_status;
    int32_t magic_ok;
};

// Deny the syscalls a hosted driver must never need. Everything else
// (memory, file IO on already-open fds, usbfs ioctls) stays allowed
// so legitimate drivers keep working.
bool install_seccomp() {
    static const int denied[] = {
        __NR_execve, __NR_execveat, __NR_socket, __NR_connect,
        __NR_ptrace, __NR_mount, __NR_umount2, __NR_init_module,
        __NR_finit_module, __NR_delete_module, __NR_kexec_load,
        __NR_reboot, __NR_swapon, __NR_swapoff, __NR_setns,
        __NR_unshare, __NR_keyctl, __NR_add_key, __NR_request_key,
        __NR_bpf, __NR_perf_event_open, __NR_open_by_handle_at,
    };
    std::vector<sock_filter> filter;
    // Load syscall number.
    filter.push_back(BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                              offsetof(seccomp_data, nr)));
    for (int nr : denied) {
        // if (nr == denied) return KILL_PROCESS
        filter.push_back(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                  static_cast<uint32_t>(nr), 0, 1));
        filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
    }
    filter.push_back(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    sock_fprog prog{static_cast<unsigned short>(filter.size()), filter.data()};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    return syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) == 0;
}

void apply_limits(uint32_t cpu_seconds) {
    if (cpu_seconds > 0) {
        struct rlimit cpu{cpu_seconds, cpu_seconds};
        setrlimit(RLIMIT_CPU, &cpu);
    }
#if defined(__SANITIZE_ADDRESS__)
    // ASan reserves a huge shadow region; an address-space cap breaks it.
#else
    struct rlimit mem{1024ull * 1024 * 1024,      // 1 GiB address space
                      1024ull * 1024 * 1024};
    setrlimit(RLIMIT_AS, &mem);
#endif
    struct rlimit files{64, 64};
    setrlimit(RLIMIT_NOFILE, &files);
    struct rlimit procs{0, 0};  // no forking new processes
    setrlimit(RLIMIT_NPROC, &procs);
}

}  // namespace

bool enter_host_sandbox(uint32_t cpu_seconds) {
    apply_limits(cpu_seconds);
    return install_seccomp();
}

SandboxResult run_driver_sandboxed(const std::filesystem::path& sys_path,
                                   uint32_t timeout_ms) {
    SandboxResult result;
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        result.message = "could not create the sandbox channel";
        return result;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        result.message = "could not start the sandbox process";
        return result;
    }
    if (pid == 0) {
        // Child: the only place vendor code ever runs.
        close(pipefd[0]);
        apply_limits(10);
        install_seccomp();
        ChildReport report{0, 0, 0};
        std::ifstream in(sys_path, std::ios::binary);
        std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(in)),
                                   std::istreambuf_iterator<char>());
        auto shims = ShimRegistry::with_builtins();
        std::string error;
        auto driver = LoadedDriver::load(bytes, shims, error);
        if (driver) {
            report.loaded = 1;
            // Genuine x64 DRIVER_OBJECT (0x150) + DRIVER_EXTENSION (0x40),
            // overlapping LONGENE_DRIVER_OBJECT for synthetic drivers.
            alignas(8) uint8_t drv_buf[LONGENE_NT_DRIVER_OBJECT_SIZE] = {};
            alignas(8) uint8_t ext_buf[LONGENE_NT_DRIVER_EXTENSION_SIZE] = {};
            uint16_t drv_type = LONGENE_NT_DRIVER_TYPE;
            uint16_t drv_size = LONGENE_NT_DRIVER_OBJECT_SIZE;
            void* ext_ptr = ext_buf;
            void* drv_ptr = drv_buf;
            std::memcpy(drv_buf + 0, &drv_type, 2);
            std::memcpy(drv_buf + 2, &drv_size, 2);
            std::memcpy(drv_buf + LONGENE_NT_DRIVER_OBJECT_EXTENSION_OFFSET,
                        &ext_ptr, sizeof(void*));
            std::memcpy(ext_buf + 0, &drv_ptr, sizeof(void*));
            auto status = driver->call_driver_entry(
                drv_buf,
                u"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Longene");
            if (status) {
                report.entry_status = *status;
                auto* simp = reinterpret_cast<LONGENE_DRIVER_OBJECT*>(drv_buf);
                report.magic_ok =
                    simp->magic_out == LONGENE_DRIVER_MAGIC ? 1 : 0;
            } else {
                report.entry_status = static_cast<int32_t>(0xC00000BB);
            }
        }
        ssize_t written = write(pipefd[1], &report, sizeof(report));
        (void)written;
        _exit(report.loaded ? 0 : 2);
    }
    // Parent: wait with timeout, collect report.
    close(pipefd[1]);
    result.started = true;
    int flags = fcntl(pipefd[0], F_GETFL, 0);
    fcntl(pipefd[0], F_SETFL, flags | O_NONBLOCK);
    ChildReport report{0, 0, 0};
    size_t got = 0;
    uint32_t waited = 0;
    int status = 0;
    bool exited = false;
    while (waited < timeout_ms) {
        ssize_t n = read(pipefd[0], reinterpret_cast<char*>(&report) + got,
                         sizeof(report) - got);
        if (n > 0) got += static_cast<size_t>(n);
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) { exited = true; break; }
        usleep(10000);
        waited += 10;
    }
    if (!exited) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        result.timed_out = true;
        result.message = "the driver did not finish starting in time and "
                         "was stopped. Your computer is unaffected.";
        close(pipefd[0]);
        return result;
    }
    // Drain any final report bytes.
    ssize_t n = read(pipefd[0], reinterpret_cast<char*>(&report) + got,
                     sizeof(report) - got);
    if (n > 0) got += static_cast<size_t>(n);
    close(pipefd[0]);

    if (WIFSIGNALED(status)) {
        result.crashed = true;
        result.message = "the driver crashed inside its sandbox (signal " +
                         std::to_string(WTERMSIG(status)) +
                         "). Only the sandbox was affected.";
        return result;
    }
    result.exit_code = WEXITSTATUS(status);
    if (got == sizeof(report) && report.loaded) {
        result.driver_loaded = true;
        result.entry_called = true;
        result.entry_status = report.entry_status;
        result.message = report.entry_status == 0
            ? "the driver started successfully inside its sandbox."
            : "the driver loaded but refused to start (status reported).";
    } else {
        result.message = "the driver file could not be loaded in the sandbox.";
    }
    return result;
}

}  // namespace longene
