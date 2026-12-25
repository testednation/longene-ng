#include "longene/registry.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;

namespace longene {
namespace {

std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::string unquote(const std::string& s) {
    std::string t = trim(s);
    if (t.size() >= 2 && t.front() == '"' && t.back() == '"')
        return t.substr(1, t.size() - 2);
    return t;
}

std::vector<std::string> split_csv(const std::string& line) {
    std::vector<std::string> out;
    std::string cur;
    bool in_q = false;
    for (char c : line) {
        if (c == '"') { in_q = !in_q; cur.push_back(c); }
        else if (c == ',' && !in_q) { out.push_back(trim(cur)); cur.clear(); }
        else cur.push_back(c);
    }
    out.push_back(trim(cur));
    return out;
}

std::string hex_encode(const std::vector<uint8_t>& b) {
    static const char* kHex = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (uint8_t v : b) { s.push_back(kHex[v >> 4]); s.push_back(kHex[v & 0xf]); }
    return s;
}

std::vector<uint8_t> hex_decode(const std::string& s) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        char buf[3] = {s[i], s[i + 1], 0};
        out.push_back(static_cast<uint8_t>(std::strtoul(buf, nullptr, 16)));
    }
    return out;
}

}  // namespace

std::string DriverRegistry::normalize_key(const std::string& key) {
    std::string k = to_lower(trim(key));
    for (char& c : k) if (c == '/') c = '\\';
    // Strip common Windows kernel prefixes so \Registry\Machine\... matches HKLM\...
    if (k.rfind(R"(\registry\machine\)", 0) == 0) k = "hklm\\" + k.substr(18);
    if (k.rfind("hkey_local_machine\\", 0) == 0) k = "hklm\\" + k.substr(19);
    while (!k.empty() && k.back() == '\\') k.pop_back();
    return k;
}

DriverRegistry::DriverRegistry(fs::path store_file) : file_(std::move(store_file)) {
    if (!file_.empty()) load();
}

void DriverRegistry::set_dword(const std::string& key, const std::string& name, uint32_t v) {
    RegValue rv;
    rv.type = RegValueType::Dword;
    rv.data.resize(4);
    std::memcpy(rv.data.data(), &v, 4);
    keys_[normalize_key(key)][to_lower(name)] = std::move(rv);
}

void DriverRegistry::set_sz(const std::string& key, const std::string& name, const std::string& v) {
    RegValue rv;
    rv.type = RegValueType::Sz;
    rv.data.reserve((v.size() + 1) * 2);
    for (unsigned char c : v) { rv.data.push_back(c); rv.data.push_back(0); }
    rv.data.push_back(0); rv.data.push_back(0);
    keys_[normalize_key(key)][to_lower(name)] = std::move(rv);
}

void DriverRegistry::set_binary(const std::string& key, const std::string& name,
                                std::vector<uint8_t> bytes) {
    RegValue rv;
    rv.type = RegValueType::Binary;
    rv.data = std::move(bytes);
    keys_[normalize_key(key)][to_lower(name)] = std::move(rv);
}

std::optional<RegValue> DriverRegistry::query(const std::string& key,
                                              const std::string& name) const {
    auto kit = keys_.find(normalize_key(key));
    if (kit == keys_.end()) return std::nullopt;
    auto vit = kit->second.find(to_lower(name));
    if (vit == kit->second.end()) return std::nullopt;
    return vit->second;
}

bool DriverRegistry::has_key(const std::string& key) const {
    std::string nk = normalize_key(key);
    if (keys_.count(nk)) return true;
    std::string prefix = nk + "\\";
    for (const auto& [k, _] : keys_)
        if (k.rfind(prefix, 0) == 0) return true;
    return false;
}

size_t DriverRegistry::import_inf_addreg(const std::string& inf_text,
                                         const std::string& service_name) {
    std::istringstream in(inf_text);
    std::string line, section;
    size_t count = 0;
    std::string base_hkr = "HKLM\\System\\CurrentControlSet\\Services\\" + service_name;

    while (std::getline(in, line)) {
        if (size_t semi = line.find(';'); semi != std::string::npos)
            line = line.substr(0, semi);
        line = trim(line);
        if (line.empty()) continue;
        if (line.front() == '[' && line.back() == ']') {
            section = to_lower(line.substr(1, line.size() - 2));
            continue;
        }
        // Only parse sections that look like AddReg / HW.AddReg / Service.AddReg
        if (section.find("addreg") == std::string::npos &&
            section.find("reg") == std::string::npos)
            continue;

        auto cols = split_csv(line);
        if (cols.size() < 5) continue;
        std::string root = to_lower(cols[0]);
        if (root != "hkr" && root != "hklm") continue;
        std::string sub = unquote(cols[1]);
        std::string val_name = unquote(cols[2]);
        std::string flags_str = unquote(cols[3]);
        if (val_name.empty()) continue;

        uint32_t flags = 0;
        try { flags = static_cast<uint32_t>(std::stoul(flags_str, nullptr, 0)); }
        catch (...) { flags = 0; }

        std::string full_key = (root == "hkr")
                                   ? (sub.empty() ? base_hkr : base_hkr + "\\" + sub)
                                   : ("HKLM\\" + sub);

        if ((flags & 0x00010001u) == 0x00010001u) {
            // FLG_ADDREG_TYPE_DWORD
            uint32_t dv = 0;
            try { dv = static_cast<uint32_t>(std::stoul(unquote(cols[4]), nullptr, 0)); }
            catch (...) { dv = 0; }
            set_dword(full_key, val_name, dv);
            ++count;
        } else if ((flags & 0x00000001u) == 0x00000001u) {
            // FLG_ADDREG_BINVALUETYPE
            std::vector<uint8_t> bin;
            for (size_t i = 4; i < cols.size(); ++i) {
                try {
                    bin.push_back(static_cast<uint8_t>(std::stoul(cols[i], nullptr, 16)));
                } catch (...) {}
            }
            set_binary(full_key, val_name, std::move(bin));
            ++count;
        } else {
            set_sz(full_key, val_name, unquote(cols[4]));
            ++count;
        }
    }
    return count;
}

bool DriverRegistry::save() const {
    if (file_.empty()) return false;
    std::error_code ec;
    fs::create_directories(file_.parent_path(), ec);
    std::ofstream out(file_, std::ios::trunc);
    if (!out) return false;
    for (const auto& [k, vals] : keys_) {
        for (const auto& [n, rv] : vals) {
            out << k << '\t' << n << '\t' << static_cast<uint32_t>(rv.type)
                << '\t' << hex_encode(rv.data) << '\n';
        }
    }
    return true;
}

bool DriverRegistry::load() {
    if (file_.empty()) return false;
    std::ifstream in(file_);
    if (!in) return false;
    keys_.clear();
    std::string line;
    while (std::getline(in, line)) {
        size_t t1 = line.find('\t');
        if (t1 == std::string::npos) continue;
        size_t t2 = line.find('\t', t1 + 1);
        if (t2 == std::string::npos) continue;
        size_t t3 = line.find('\t', t2 + 1);
        if (t3 == std::string::npos) continue;
        std::string k = line.substr(0, t1);
        std::string n = line.substr(t1 + 1, t2 - t1 - 1);
        uint32_t type = static_cast<uint32_t>(std::strtoul(line.substr(t2 + 1, t3 - t2 - 1).c_str(), nullptr, 10));
        auto data = hex_decode(line.substr(t3 + 1));
        keys_[k][n] = RegValue{static_cast<RegValueType>(type), std::move(data)};
    }
    return true;
}

DriverRegistry& active_driver_registry() {
    static DriverRegistry reg;
    return reg;
}

}  // namespace longene
