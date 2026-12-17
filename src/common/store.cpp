#include "longene/store.hpp"
#include "longene/sha256.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>

namespace fs = std::filesystem;
namespace longene {
namespace {

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return std::tolower(c); });
    return s;
}
std::vector<uint8_t> read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}
std::string sanitize_id_part(std::string s) {
    for (auto& c : s)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '-')
            c = '-';
    while (!s.empty() && s.front() == '-') s.erase(s.begin());
    return s.empty() ? "driver" : lower(s);
}
constexpr const char* kManifest = "longene-manifest.txt";
constexpr uintmax_t kMaxPackageBytes = 512ull * 1024 * 1024;

bool write_manifest(const StoredDriver& d) {
    std::ofstream out(d.path / kManifest);
    if (!out) return false;
    out << "id=" << d.id << "\n"
        << "provider=" << d.info.provider << "\n"
        << "version=" << d.info.driver_version << "\n"
        << "package_hash=" << d.package_hash << "\n";
    for (const auto& [name, hash] : d.file_hashes)
        out << "file " << hash << "  " << name << "\n";
    return static_cast<bool>(out);
}

std::optional<StoredDriver> load_stored(const fs::path& dir) {
    std::ifstream in(dir / kManifest);
    if (!in) return std::nullopt;
    StoredDriver d;
    d.path = dir;
    d.id = dir.filename().string();
    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("package_hash=", 0) == 0)
            d.package_hash = line.substr(13);
        else if (line.rfind("file ", 0) == 0 && line.size() > 5 + 64 + 2)
            d.file_hashes[line.substr(5 + 64 + 2)] = line.substr(5, 64);
    }
    // Re-describe from the stored INF so matching uses real models.
    std::error_code ec;
    for (const auto& e : fs::recursive_directory_iterator(dir, ec)) {
        if (e.is_regular_file() && lower(e.path().extension().string()) == ".inf") {
            std::vector<std::string> errors;
            if (auto inf = InfFile::parse_bytes(read_file(e.path()), errors)) {
                d.info = describe_package(*inf);
                break;
            }
        }
    }
    return d;
}
}  // namespace

fs::path default_store_path() {
    if (const char* home = std::getenv("LONGENE_HOME"); home && *home)
        return fs::path(home) / "driver-store";
    if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg && *xdg)
        return fs::path(xdg) / "longene-ng" / "driver-store";
    const char* home = std::getenv("HOME");
    return fs::path(home ? home : ".") / ".local" / "share" / "longene-ng" /
           "driver-store";
}

DriverStore::InstallResult DriverStore::install(const fs::path& source_dir,
                                                bool force) {
    InstallResult result;
    std::error_code ec;
    if (!fs::is_directory(source_dir, ec)) {
        result.message = "That folder does not exist: " + source_dir.string();
        return result;
    }
    // Collect package files (relative paths preserved).
    std::map<std::string, fs::path> files;
    uintmax_t total = 0;
    for (const auto& e : fs::recursive_directory_iterator(source_dir, ec)) {
        if (!e.is_regular_file()) continue;
        std::string rel = fs::relative(e.path(), source_dir, ec).string();
        if (rel == kManifest) continue;
        total += e.file_size(ec);
        files[rel] = e.path();
    }
    if (files.empty()) {
        result.message = "That folder is empty -- it should contain the driver "
                         "files (.inf, .sys) from the vendor.";
        return result;
    }
    if (total > kMaxPackageBytes) {
        result.message = "That package is unusually large; refusing to install it.";
        return result;
    }

    // Find and parse the INF; require models + a .sys it references.
    std::optional<DriverPackageInfo> info;
    for (const auto& [rel, path] : files) {
        if (lower(fs::path(rel).extension().string()) != ".inf") continue;
        std::vector<std::string> errors;
        auto inf = InfFile::parse_bytes(read_file(path), errors);
        if (!inf) continue;
        auto described = describe_package(*inf);
        if (!described.models.empty()) { info = std::move(described); break; }
    }
    if (!info) {
        result.message = "No usable driver instruction file (.inf) found in that "
                         "folder. Make sure it is the extracted vendor driver "
                         "folder, not an installer .exe.";
        return result;
    }
    bool has_sys = false;
    for (const auto& [rel, path] : files)
        if (lower(fs::path(rel).extension().string()) == ".sys") has_sys = true;
    if (!has_sys) {
        result.message = "The instruction file is there, but the driver itself "
                         "(.sys) is missing from that folder.";
        return result;
    }

    // Hash everything; package hash pins the whole set.
    StoredDriver driver;
    driver.info = *info;
    std::string hash_input;
    for (const auto& [rel, path] : files) {
        std::string hash = sha256_hex(read_file(path));
        driver.file_hashes[rel] = hash;
        hash_input += hash + "  " + rel + "\n";
    }
    driver.package_hash = sha256_hex(hash_input);
    driver.id = sanitize_id_part(info->provider) + "-" +
                sanitize_id_part(info->driver_version.empty()
                                     ? "noversion" : info->driver_version) +
                "-" + driver.package_hash.substr(0, 12);
    driver.path = root_ / driver.id;

    // Same identity, different contents: refuse silently replacing it.
    for (const auto& existing : list()) {
        if (existing.id == driver.id) {
            result.ok = true;
            result.already_installed = true;
            result.driver = existing;
            result.message = "Already installed: " + info->provider + " " +
                             info->driver_version + " (unchanged).";
            return result;
        }
        if (existing.info.provider == info->provider &&
            existing.info.driver_version == info->driver_version && !force) {
            result.message =
                "A driver from " + info->provider + " version " +
                info->driver_version +
                " is already installed, but this copy's files are different. "
                "That can happen with a re-download -- or with tampering. "
                "Re-run with --force only if you trust this copy.";
            return result;
        }
    }

    fs::create_directories(driver.path, ec);
    for (const auto& [rel, path] : files) {
        fs::path dest = driver.path / rel;
        fs::create_directories(dest.parent_path(), ec);
        fs::copy_file(path, dest, fs::copy_options::overwrite_existing, ec);
        if (ec) {
            result.message = "Could not copy " + rel + ": " + ec.message();
            fs::remove_all(driver.path, ec);
            return result;
        }
    }
    if (!write_manifest(driver)) {
        result.message = "Could not write the driver-store record.";
        fs::remove_all(driver.path, ec);
        return result;
    }
    result.ok = true;
    result.driver = driver;
    result.message = "Installed " + info->provider + " " + info->driver_version +
                     " for " + std::to_string(info->models.size()) +
                     " device model(s). Plug the device in and run "
                     "'longenectl probe' to see it matched.";
    return result;
}

std::vector<StoredDriver> DriverStore::list() const {
    std::vector<StoredDriver> out;
    std::error_code ec;
    if (!fs::is_directory(root_, ec)) return out;
    for (const auto& e : fs::directory_iterator(root_, ec))
        if (e.is_directory())
            if (auto d = load_stored(e.path())) out.push_back(*d);
    std::sort(out.begin(), out.end(),
              [](const StoredDriver& a, const StoredDriver& b) { return a.id < b.id; });
    return out;
}

std::vector<StoredDriver> DriverStore::find_for_usb(uint16_t vid,
                                                    uint16_t pid) const {
    std::vector<StoredDriver> out;
    for (const auto& d : list()) {
        for (const auto& model : d.info.models) {
            bool match = false;
            for (const auto& hwid : model.hardware_ids)
                if (auto parsed = parse_usb_hardware_id(hwid);
                    parsed && parsed->first == vid && parsed->second == pid)
                    match = true;
            if (match) { out.push_back(d); break; }
        }
    }
    return out;
}

bool DriverStore::verify(const StoredDriver& driver, std::string& problem) const {
    for (const auto& [rel, expected] : driver.file_hashes) {
        fs::path p = driver.path / rel;
        std::error_code ec;
        if (!fs::exists(p, ec)) {
            problem = "missing file: " + rel;
            return false;
        }
        if (sha256_hex(read_file(p)) != expected) {
            problem = "file changed since install: " + rel;
            return false;
        }
    }
    problem.clear();
    return true;
}

}  // namespace longene
