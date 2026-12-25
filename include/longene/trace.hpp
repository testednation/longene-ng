#pragma once
// PlugWine / Longene-ng sanitized diagnostic bundle builder (`longenectl trace`
// and GUI "Export Support Report"). Collects hardware/driver/service readiness
// without ever including licence keys or private user files.
#include <string>

namespace longene {

std::string build_diagnostic_report();

}  // namespace longene
