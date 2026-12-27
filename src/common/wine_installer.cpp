#include "longene/wine_installer.hpp"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

namespace fs = std::filesystem;

namespace longene {
namespace {

std::string find_in_path(const char* prog, const char* path_override) {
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

// Run a command safely via fork/execvp (never through a shell) and stream output lines.
int run_argv_logged(const std::vector<std::string>& argv,
                    const WineLogCallback& on_log, std::string& last_line) {
    if (argv.empty()) return -1;
    int pipefd[2];
    if (::pipe(pipefd) != 0) return -1;
    pid_t pid = ::fork();
    if (pid < 0) {
        ::close(pipefd[0]);
        ::close(pipefd[1]);
        return -1;
    }
    if (pid == 0) {
        ::close(pipefd[0]);
        ::dup2(pipefd[1], STDOUT_FILENO);
        ::dup2(pipefd[1], STDERR_FILENO);
        ::close(pipefd[1]);
        std::vector<char*> cargv;
        cargv.reserve(argv.size() + 1);
        for (const auto& a : argv) cargv.push_back(const_cast<char*>(a.c_str()));
        cargv.push_back(nullptr);
        ::execvp(cargv[0], cargv.data());
        ::_exit(127);
    }
    ::close(pipefd[1]);
    std::string acc;
    char buf[512];
    ssize_t n;
    while ((n = ::read(pipefd[0], buf, sizeof(buf))) > 0) {
        acc.append(buf, static_cast<size_t>(n));
        size_t nl;
        while ((nl = acc.find('\n')) != std::string::npos) {
            std::string line = acc.substr(0, nl);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (!line.empty()) {
                last_line = line;
                if (on_log) on_log(line);
            }
            acc.erase(0, nl + 1);
        }
    }
    if (!acc.empty()) {
        last_line = acc;
        if (on_log) on_log(acc);
    }
    ::close(pipefd[0]);
    int status = 0;
    ::waitpid(pid, &status, 0);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

std::string default_portable_wine_url() {
#if defined(__i386__)
    return "https://github.com/Kron4ek/Wine-Builds/releases/download/11.23/"
           "wine-11.23-x86.tar.xz";
#else
    return "https://github.com/Kron4ek/Wine-Builds/releases/download/11.23/"
           "wine-11.23-amd64-wow64.tar.xz";
#endif
}

}  // namespace

fs::path default_portable_wine_dir() {
    if (const char* lh = std::getenv("LONGENE_HOME"); lh && *lh)
        return fs::path(lh) / "wine";
    const char* home = std::getenv("HOME");
    return fs::path(home && *home ? home : ".") / ".local" / "share" /
           "longene-ng" / "wine";
}

std::string find_wine_binary(const fs::path& portable_dir,
                             const char* path_override) {
    // 1. Check portable Wine first if user explicitly installed it for Longene.
    for (const char* name : {"wine", "wine64"}) {
        fs::path p = portable_dir / "bin" / name;
        if (::access(p.c_str(), X_OK) == 0) return p.string();
    }
    // 2. Fall back to system PATH.
    for (const char* name : {"wine", "wine64"}) {
        std::string found = find_in_path(name, path_override);
        if (!found.empty()) return found;
    }
    return "";
}

WineInstallPlan detect_wine_install_plan(const fs::path& portable_dir,
                                         const char* path_override) {
    WineInstallPlan plan;
    plan.portable_dir = portable_dir;
    plan.portable_url = default_portable_wine_url();
    plan.wine_path = find_wine_binary(portable_dir, path_override);
    plan.wine_installed = !plan.wine_path.empty();

    std::string elev;
    if (!find_in_path("pkexec", path_override).empty())
        elev = "pkexec";
    else if (!find_in_path("sudo", path_override).empty())
        elev = "sudo";

    auto make_cmd = [&](std::initializer_list<std::string> args) {
        std::vector<std::string> v;
        if (!elev.empty()) v.push_back(elev);
        for (const auto& a : args) v.push_back(a);
        return v;
    };

    if (!find_in_path("apt-get", path_override).empty()) {
        plan.distro_manager = "apt";
        plan.system_cmd = make_cmd({"apt-get", "install", "-y", "wine"});
    } else if (!find_in_path("dnf", path_override).empty()) {
        plan.distro_manager = "dnf";
        plan.system_cmd = make_cmd({"dnf", "install", "-y", "wine"});
    } else if (!find_in_path("pacman", path_override).empty()) {
        plan.distro_manager = "pacman";
        plan.system_cmd = make_cmd({"pacman", "-S", "--noconfirm", "wine"});
    } else if (!find_in_path("zypper", path_override).empty()) {
        plan.distro_manager = "zypper";
        plan.system_cmd = make_cmd({"zypper", "--non-interactive", "install", "wine"});
    }

    if (plan.wine_installed) {
        plan.summary = "Wine is already installed at " + plan.wine_path + ".";
    } else if (!plan.distro_manager.empty()) {
        plan.summary = "Can install Wine automatically using " +
                       plan.distro_manager +
                       " (or download a portable Wine copy with no password).";
    } else {
        plan.summary = "Can download a portable Wine copy directly into " +
                       plan.portable_dir.string() + " (no password needed).";
    }
    return plan;
}

WineInstallResult install_wine_system(const WineInstallPlan& plan,
                                      WineLogCallback on_log) {
    WineInstallResult res;
    if (plan.system_cmd.empty()) {
        res.message = "No supported Linux package manager (apt/dnf/pacman/zypper) was found.";
        return res;
    }
    if (on_log) on_log("Starting system Wine installation via " + plan.distro_manager + "...");
    auto adapt_elev = [](std::vector<std::string> cmd) {
        if (!cmd.empty() && cmd[0] == "sudo" && !::isatty(STDIN_FILENO))
            cmd.insert(cmd.begin() + 1, "-n");
        return cmd;
    };
    std::string last;
    // For apt, refresh package lists if possible before installing.
    if (plan.distro_manager == "apt" && !plan.system_cmd.empty()) {
        std::vector<std::string> upd;
        if (plan.system_cmd[0] == "pkexec" || plan.system_cmd[0] == "sudo")
            upd.push_back(plan.system_cmd[0]);
        upd.push_back("apt-get");
        upd.push_back("update");
        upd.push_back("-qq");
        run_argv_logged(adapt_elev(upd), on_log, last);
    }
    int rc = run_argv_logged(adapt_elev(plan.system_cmd), on_log, last);
    std::string found = find_wine_binary(plan.portable_dir);
    if (rc == 0 && !found.empty()) {
        res.ok = true;
        res.wine_path = found;
        res.message = "Wine installed cleanly at " + found + ".";
        return res;
    }
    res.message = "System Wine installation did not complete" +
                  (last.empty() ? "" : " (" + last + ")") +
                  ". Try the portable download (no password required).";
    return res;
}

WineInstallResult install_wine_portable(const WineInstallPlan& plan,
                                        WineLogCallback on_log) {
    WineInstallResult res;
    std::string curl = find_in_path("curl", nullptr);
    std::string wget = curl.empty() ? find_in_path("wget", nullptr) : "";
    std::string tar = find_in_path("tar", nullptr);
    if ((curl.empty() && wget.empty()) || tar.empty()) {
        res.message = "Portable Wine download needs 'curl' (or 'wget') and 'tar' installed.";
        return res;
    }
    std::error_code ec;
    fs::create_directories(plan.portable_dir, ec);
    if (ec) {
        res.message = "Could not create folder " + plan.portable_dir.string() +
                      ": " + ec.message();
        return res;
    }
    fs::path archive = plan.portable_dir / "wine-portable.tar.xz";
    fs::remove(archive, ec);

    if (on_log) on_log("Downloading portable Wine runtime (no password needed)...");
    std::string last;
    std::vector<std::string> dl_cmd =
        !curl.empty()
            ? std::vector<std::string>{curl, "-fSsL", "--retry", "2",
                                       "--connect-timeout", "15", "-o",
                                       archive.string(), plan.portable_url}
            : std::vector<std::string>{wget, "-q", "--tries=2", "--timeout=15",
                                       "-O", archive.string(), plan.portable_url};
    int rc = run_argv_logged(dl_cmd, on_log, last);
    if (rc != 0 || !fs::exists(archive, ec) || fs::file_size(archive, ec) < 1024 * 1024) {
        fs::remove(archive, ec);
        res.message = "Could not download portable Wine (" +
                      (last.empty() ? "network error" : last) + ").";
        return res;
    }

    if (on_log) on_log("Unpacking portable Wine into " + plan.portable_dir.string() + "...");
    rc = run_argv_logged(
        {tar, "-xJf", archive.string(), "--strip-components=1", "-C",
         plan.portable_dir.string()},
        on_log, last);
    fs::remove(archive, ec);
    if (rc != 0) {
        res.message = "Downloaded Wine archive could not be unpacked (" +
                      (last.empty() ? "tar error" : last) + ").";
        return res;
    }

    std::string found = find_wine_binary(plan.portable_dir);
    if (found.empty()) {
        res.message = "Portable Wine unpacked, but no 'wine' binary was found inside " +
                      plan.portable_dir.string() + "/bin.";
        return res;
    }
    res.ok = true;
    res.wine_path = found;
    res.message = "Portable Wine installed cleanly at " + found + " (no password needed)!";
    return res;
}

WineInstallResult install_wine_auto(bool prefer_portable,
                                    WineLogCallback on_log) {
    auto plan = detect_wine_install_plan();
    if (plan.wine_installed) {
        return {true, plan.wine_path,
                "Wine is already installed at " + plan.wine_path + "."};
    }
    if (!prefer_portable && !plan.system_cmd.empty()) {
        auto sys = install_wine_system(plan, on_log);
        if (sys.ok) return sys;
        if (on_log) on_log("System install unavailable; switching to portable Wine download...");
    }
    return install_wine_portable(plan, on_log);
}

}  // namespace longene
