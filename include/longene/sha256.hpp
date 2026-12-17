#pragma once
// Minimal SHA-256 (FIPS 180-4) for driver-store hash pinning.
// No external crypto dependency for one hash function.
#include <cstdint>
#include <string>
#include <vector>

namespace longene {
std::string sha256_hex(const uint8_t* data, size_t len);
inline std::string sha256_hex(const std::vector<uint8_t>& data) {
    return sha256_hex(data.data(), data.size());
}
inline std::string sha256_hex(const std::string& text) {
    return sha256_hex(reinterpret_cast<const uint8_t*>(text.data()), text.size());
}
}  // namespace longene
