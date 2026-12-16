#pragma once
#include "longene/device.hpp"

namespace longene {

// Assign exactly one compatibility tier. Start low, escalate only on
// evidence; never silently escalate privilege. See docs/DESIGN.md §5.
Classification classify(const DeviceInfo& info);

}  // namespace longene
