#include "longene/app_library.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;

namespace longene {
namespace {

std::string sanitize_field(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\t' || c == '\n' || c == '\r') out.push_back(' ');
        else out.push_back(c);
    }
    return out;
}

std::string slugify(const std::string& s) {
    std::string out;
    for (unsigned char c : s) {
        if (std::isalnum(c)) out.push_back(static_cast<char>(std::tolower(c)));
        else if (c == '-' || c == '_' || c == ' ') {
            if (!out.empty() && out.back() != '-') out.push_back('-');
        }
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    if (out.empty()) out = "windows-app";
    return out;
}

std::string desktop_quote(const std::string& s) {
    std::string out = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\' || c == '$' || c == '`') out.push_back('\\');
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

}  // namespace

fs::path default_app_library_path() {
    if (const char* lh = std::getenv("LONGENE_HOME"); lh && *lh)
        return fs::path(lh) / "apps.tsv";
    const char* home = std::getenv("HOME");
    return fs::path(home && *home ? home : ".") / ".config" / "longene-ng" /
           "apps.tsv";
}

AppLibrary::AppLibrary(fs::path db_path) : path_(std::move(db_path)) {}

std::vector<SavedApp> AppLibrary::list() const {
    std::vector<SavedApp> out;
    std::ifstream in(path_);
    if (!in) return out;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        std::vector<std::string> cols;
        size_t start = 0;
        while (start <= line.size()) {
            size_t tab = line.find('\t', start);
            cols.push_back(line.substr(
                start, tab == std::string::npos ? std::string::npos : tab - start));
            if (tab == std::string::npos) break;
            start = tab + 1;
        }
        if (cols.size() < 3) continue;
        SavedApp app;
        app.id = cols[0];
        app.name = cols[1];
        app.exe_path = cols[2];
        if (cols.size() > 3) app.wine_prefix = cols[3];
        if (cols.size() > 4) app.bridge_dlls = (cols[4] != "0");
        if (cols.size() > 5) app.extra_args = cols[5];
        if (!app.id.empty() && !app.exe_path.empty()) out.push_back(std::move(app));
    }
    return out;
}

std::optional<SavedApp> AppLibrary::find(const std::string& id) const {
    for (const auto& a : list())
        if (a.id == id) return a;
    return std::nullopt;
}

bool AppLibrary::write_all(const std::vector<SavedApp>& apps) const {
    std::error_code ec;
    fs::create_directories(path_.parent_path(), ec);
    std::ofstream out(path_, std::ios::trunc);
    if (!out) return false;
    out << "# id\tname\texe_path\twine_prefix\tbridge_dlls\textra_args\n";
    for (const auto& a : apps) {
        out << sanitize_field(a.id) << '\t'
            << sanitize_field(a.name) << '\t'
            << sanitize_field(a.exe_path) << '\t'
            << sanitize_field(a.wine_prefix) << '\t'
            << (a.bridge_dlls ? "1" : "0") << '\t'
            << sanitize_field(a.extra_args) << '\n';
    }
    return true;
}

SavedApp AppLibrary::save(SavedApp app) {
    if (app.name.empty()) {
        app.name = fs::path(app.exe_path).stem().string();
        if (app.name.empty()) app.name = "Windows App";
    }
    if (app.id.empty()) app.id = slugify(app.name);
    auto apps = list();
    bool replaced = false;
    for (auto& existing : apps) {
        if (existing.id == app.id || existing.exe_path == app.exe_path) {
            app.id = existing.id;
            existing = app;
            replaced = true;
            break;
        }
    }
    if (!replaced) apps.push_back(app);
    write_all(apps);
    return app;
}

bool AppLibrary::remove(const std::string& id) {
    auto apps = list();
    auto it = std::remove_if(apps.begin(), apps.end(),
                             [&](const SavedApp& a) { return a.id == id; });
    if (it == apps.end()) return false;
    apps.erase(it, apps.end());
    return write_all(apps);
}

fs::path create_app_desktop_shortcut(const SavedApp& app,
                                     const std::string& plugwine_bin,
                                     std::string& err,
                                     const fs::path& applications_dir) {
    fs::path dir = applications_dir;
    if (dir.empty()) {
        const char* home = std::getenv("HOME");
        dir = fs::path(home && *home ? home : ".") / ".local" / "share" /
              "applications";
    }
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) {
        err = "Could not create applications folder: " + ec.message();
        return {};
    }
    fs::path out_file = dir / ("plugwine-app-" + slugify(app.id.empty() ? app.name : app.id) + ".desktop");
    std::ofstream out(out_file, std::ios::trunc);
    if (!out) {
        err = "Could not write desktop shortcut: " + out_file.string();
        return {};
    }
    std::string exec_cmd = desktop_quote(plugwine_bin) + " run";
    if (app.bridge_dlls) exec_cmd += " --bridge-dlls";
    if (!app.wine_prefix.empty())
        exec_cmd += " --prefix " + desktop_quote(app.wine_prefix);
    exec_cmd += " " + desktop_quote(app.exe_path);

    out << "[Desktop Entry]\n"
        << "Type=Application\n"
        << "Version=1.0\n"
        << "Name=" << sanitize_field(app.name) << " (PlugWine)\n"
        << "Comment=Launch " << sanitize_field(app.name)
        << " via PlugWine hardware & dongle bridge\n"
        << "Exec=" << exec_cmd << "\n"
        << "Icon=plugwine\n"
        << "Terminal=false\n"
        << "Categories=Utility;System;\n";
    return out_file;
}

}  // namespace longene
