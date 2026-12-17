#include "longene/inf.hpp"
#include "longene/ipc.hpp"
#include "longene/loader.hpp"
#include "longene/pe.hpp"
#include <cassert>
#include <iostream>
#include <random>
using namespace longene;

// M7 hardening: parsers must never crash on hostile/corrupt input.
// Deterministic mutation fuzzing of INF, PE and IPC inputs.
void test_fuzz() {
    std::mt19937 rng(0x1000 ^ 0x5eed);
    auto mutate = [&](std::vector<uint8_t> bytes) {
        for (int i = 0; i < 32; ++i) {
            if (bytes.empty()) break;
            size_t pos = rng() % bytes.size();
            bytes[pos] = static_cast<uint8_t>(rng());
        }
        if (!bytes.empty() && rng() % 3 == 0)
            bytes.resize(rng() % bytes.size());
        return bytes;
    };
    const std::string inf_text =
        "[Version]\nProvider=%P%\n[Manufacturer]\n%P%=M,NTamd64\n"
        "[M.NTamd64]\n%D%=I, USB\\VID_0529&PID_0001\n[Strings]\nP=\"X\"\nD=\"Y\"\n";
    auto shims = ShimRegistry::with_builtins();
    for (int iter = 0; iter < 2000; ++iter) {
        std::vector<uint8_t> inf_bytes(inf_text.begin(), inf_text.end());
        std::vector<std::string> errors;
        auto inf = InfFile::parse_bytes(mutate(inf_bytes), errors);
        if (inf) (void)describe_package(*inf);

        std::vector<uint8_t> pe(512, 0);
        pe[0] = 'M'; pe[1] = 'Z';
        pe[0x3c] = 0x80;
        pe[0x80] = 'P'; pe[0x81] = 'E';
        auto mutated_pe = mutate(pe);
        (void)parse_pe(mutated_pe);
        std::string error;
        auto driver = LoadedDriver::load(mutated_pe, shims, error);
        (void)driver;  // loaded or cleanly rejected; never a crash

        ipc::Message message;
        message.payload = {1, 2, 3};
        auto wire = ipc::encode(message);
        ipc::Message decoded;
        size_t consumed = 0;
        (void)ipc::decode_message(mutate(wire), decoded, consumed);
    }
    std::cout << "fuzz: ok (2000 mutation rounds, no crashes)\n";
}
