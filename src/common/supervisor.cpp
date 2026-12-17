#include "longene/supervisor.hpp"
#include <cerrno>
#include <csignal>
#include <cstring>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace longene {

HostSupervisor::HostSupervisor(Log log) : log_(std::move(log)) {}
HostSupervisor::~HostSupervisor() { stop_all(); }

void HostSupervisor::log_line(const std::string& line) {
    if (log_) log_(line);
}

std::string HostSupervisor::spawn(Host& host) {
    if (host.spec.command.empty()) return "no host command given";
    pid_t pid = ::fork();
    if (pid < 0)
        return std::string("could not start driver host: ") +
               std::strerror(errno);
    if (pid == 0) {
        std::vector<char*> argv;
        for (auto& arg : host.spec.command)
            argv.push_back(arg.data());
        argv.push_back(nullptr);
        ::execvp(argv[0], argv.data());
        _exit(127);
    }
    host.pid = static_cast<int>(pid);
    host.waiting_restart = false;
    log_line("driver host started for " + host.spec.device_key +
             " (pid " + std::to_string(host.pid) + ")");
    return "";
}

std::string HostSupervisor::start(const HostSpec& spec) {
    stop(spec.device_key);
    Host host;
    host.spec = spec;
    auto& stored = hosts_[spec.device_key] = std::move(host);
    std::string error = spawn(stored);
    if (!error.empty()) hosts_.erase(spec.device_key);
    return error;
}

void HostSupervisor::stop(const std::string& device_key) {
    auto it = hosts_.find(device_key);
    if (it == hosts_.end()) return;
    if (it->second.pid > 0) {
        ::kill(it->second.pid, SIGTERM);
        for (int i = 0; i < 50; ++i) {
            int status = 0;
            pid_t done = ::waitpid(it->second.pid, &status, WNOHANG);
            if (done == it->second.pid) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            if (i == 49) {
                ::kill(it->second.pid, SIGKILL);
                ::waitpid(it->second.pid, &status, 0);
            }
        }
        log_line("driver host stopped for " + device_key);
    }
    hosts_.erase(it);
}

void HostSupervisor::stop_all() {
    while (!hosts_.empty()) stop(hosts_.begin()->first);
}

std::vector<std::string> HostSupervisor::poll() {
    std::vector<std::string> events;
    auto now = std::chrono::steady_clock::now();
    for (auto& [key, host] : hosts_) {
        if (host.pid > 0) {
            int status = 0;
            pid_t done = ::waitpid(host.pid, &status, WNOHANG);
            if (done == host.pid) {
                host.pid = -1;
                if (WIFEXITED(status))
                    host.last_exit = "exited with code " +
                                     std::to_string(WEXITSTATUS(status));
                else if (WIFSIGNALED(status))
                    host.last_exit = "killed by signal " +
                                     std::to_string(WTERMSIG(status));
                else
                    host.last_exit = "exited";
                if (host.restarts < host.spec.max_restarts) {
                    ++host.restarts;
                    // Backoff: 1s, 2s, 4s... a crashing driver must
                    // not spin the CPU or flood the log.
                    host.restart_at = now + std::chrono::seconds(
                                                1 << (host.restarts - 1));
                    host.waiting_restart = true;
                    events.push_back("driver host for " + key + " " +
                                     host.last_exit + "; restarting (" +
                                     std::to_string(host.restarts) + "/" +
                                     std::to_string(host.spec.max_restarts) +
                                     ")");
                } else {
                    events.push_back(
                        "driver host for " + key + " " + host.last_exit +
                        " and has used up its restarts. Unplug and "
                        "replug the device to try again; if it keeps "
                        "crashing, the vendor driver may need the "
                        "micro-VM (Tier 4).");
                }
            }
        } else if (host.waiting_restart && now >= host.restart_at) {
            std::string error = spawn(host);
            if (!error.empty()) {
                host.waiting_restart = false;
                host.last_exit = error;
                events.push_back("driver host for " + key +
                                 " could not restart: " + error);
            }
        }
    }
    for (const auto& event : events) log_line(event);
    return events;
}

std::vector<HostStatus> HostSupervisor::status() const {
    std::vector<HostStatus> out;
    for (const auto& [key, host] : hosts_)
        out.push_back({key, host.pid > 0, host.pid, host.restarts,
                       host.last_exit});
    return out;
}

size_t HostSupervisor::running() const {
    size_t count = 0;
    for (const auto& [key, host] : hosts_)
        if (host.pid > 0) ++count;
    return count;
}

}  // namespace longene
