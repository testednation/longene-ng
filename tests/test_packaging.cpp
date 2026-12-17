// Packaging/licensing files must ship and stay consistent.
#include <cassert>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>

namespace {
std::string read(const std::string& rel) {
  std::ifstream in(std::string(LONGENE_SOURCE_DIR) + "/" + rel);
  assert(in.good());
  std::ostringstream ss; ss << in.rdbuf(); return ss.str();
}
bool has(const std::string& s, const std::string& needle) {
  return s.find(needle) != std::string::npos;
}
}  // namespace

void test_packaging() {
  using std::filesystem::exists;
  const std::string root = LONGENE_SOURCE_DIR;
  for (const char* f : {"COPYING.LGPL-2.1", "COPYING.GPL-2.0",
                        "packaging/longened.service",
                        "packaging/99-longene-ng.rules",
                        "docs/PACKAGING.md"})
    assert(exists(root + "/" + f));
  assert(has(read("LICENSES.md"), "LGPL-2.1-or-later"));
  assert(has(read("LICENSES.md"), "GPL-2.0"));
  assert(has(read("COPYING.LGPL-2.1"), "GNU LESSER GENERAL PUBLIC LICENSE"));
  assert(has(read("COPYING.GPL-2.0"), "GNU GENERAL PUBLIC LICENSE"));
  assert(has(read("packaging/longened.service"), "ExecStart=/usr/bin/longened"));
  assert(has(read("packaging/99-longene-ng.rules"), "uaccess"));
  assert(has(read("CMakeLists.txt"), "include(CPack)"));
  assert(has(read("docs/PACKAGING.md"), "longenectl start"));
}
