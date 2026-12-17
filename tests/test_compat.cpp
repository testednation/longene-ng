#include "longene/compat.hpp"
#include <cassert>
#include <iostream>
using namespace longene;

void test_compat() {
    auto db = parse_compat_db(
        "# comment\n"
        "0529:0001 2 test dongle\n"
        "garbage line\n"
        "zzzz:yyyy 9 bad hex\n"
        "1234:abcd unsupported whole-machine filter\n");
    assert(db.size() == 2);
    auto hit = lookup_compat(db, 0x0529, 0x0001);
    assert(hit && hit->tier == "2" && hit->note == "test dongle");
    assert(!lookup_compat(db, 0x9999, 0x9999));
    assert(!builtin_compat_db().empty());
    std::cout << "compat: ok\n";
}
