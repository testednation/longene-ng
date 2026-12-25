#pragma once
// Persistent Windows-style driver parameter registry (populated from INF AddReg
// sections and exposed to hosted .sys drivers via ZwOpenKey / ZwQueryValueKey /
// ZwSetValueKey).
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace longene {

enum class RegValueType : uint32_t {
    Sz = 1,       // REG_SZ (stored as UTF-16LE when queried by Windows drivers)
    Binary = 3,   // REG_BINARY
    Dword = 4,    // REG_DWORD (4-byte LE)
};

struct RegValue {
    RegValueType type = RegValueType::Sz;
    std::vector<uint8_t> data;
};

class DriverRegistry {
  public:
    DriverRegistry() = default;
    explicit DriverRegistry(std::filesystem::path store_file);

    void set_dword(const std::string& key, const std::string& name, uint32_t v);
    void set_sz(const std::string& key, const std::string& name, const std::string& v);
    void set_binary(const std::string& key, const std::string& name, std::vector<uint8_t> bytes);

    std::optional<RegValue> query(const std::string& key, const std::string& name) const;
    bool has_key(const std::string& key) const;

    // Parse INF AddReg lines (e.g. `HKR,Parameters,Timeout,0x00010001,5000`)
    // under `HKLM\System\CurrentControlSet\Services\<service>`.
    size_t import_inf_addreg(const std::string& inf_text, const std::string& service_name);

    bool save() const;
    bool load();

    static std::string normalize_key(const std::string& key);

  private:
    std::filesystem::path file_;
    // normalized key -> (lowercase value name -> RegValue)
    std::map<std::string, std::map<std::string, RegValue>> keys_;
};

// Process-local active registry used by loader.cpp ZwOpenKey/ZwQueryValueKey shims.
DriverRegistry& active_driver_registry();

}  // namespace longene
