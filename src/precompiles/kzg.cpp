// 0x0a KZG point evaluation (EIP-4844) via c-kzg-4844 v2.
//
// The installed ckzg.h includes headers (eip4844/, setup/) that the dependency bundle does not ship,
// so the three entry points used here are declared directly. They have C linkage; KZGSettings is only
// handled by pointer, so it is kept in opaque, generously sized static storage.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

#include "precompiles/precompiles_internal.hpp"

extern "C" {
struct GcppKzgBytes32 {
    uint8_t bytes[32];
};
struct GcppKzgBytes48 {
    uint8_t bytes[48];
};
// c-kzg-4844 >= 2.0: C_KZG_RET load_trusted_setup_file(KZGSettings *out, FILE *in, uint64_t precompute);
int load_trusted_setup_file(void* out, FILE* in, uint64_t precompute);
// C_KZG_RET verify_kzg_proof(bool *ok, const Bytes48 *commitment, const Bytes32 *z, const Bytes32 *y,
//                            const Bytes48 *proof, const KZGSettings *s);
int verify_kzg_proof(bool* ok, const GcppKzgBytes48* commitment, const GcppKzgBytes32* z, const GcppKzgBytes32* y,
                     const GcppKzgBytes48* proof, const void* s);
}

namespace guillotine::precompiles::detail {
namespace {

constexpr int kKzgOk = 0; // C_KZG_OK

// sizeof(KZGSettings) is 80 bytes in c-kzg 2.x; 1 KiB leaves ample room for layout changes.
alignas(64) unsigned char g_settings[1024];

const void* settings() noexcept {
    static std::once_flag once;
    static bool loaded = false;
    std::call_once(once, [] {
        const char* path = std::getenv("GUILLOTINE_KZG_TRUSTED_SETUP");
        if (!path || !*path) path = "/opt/evm-deps/trusted_setup.txt";
        FILE* f = std::fopen(path, "r");
        if (!f) {
            std::fprintf(stderr, "guillotine: cannot open KZG trusted setup %s\n", path);
            return;
        }
        loaded = load_trusted_setup_file(g_settings, f, 0) == kKzgOk;
        std::fclose(f);
        if (!loaded) std::fprintf(stderr, "guillotine: failed to load KZG trusted setup %s\n", path);
    });
    return loaded ? g_settings : nullptr;
}

// FIELD_ELEMENTS_PER_BLOB (4096) and BLS_MODULUS as two 32-byte big-endian words.
constexpr uint8_t kReturn[64] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0x00,
    0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
    0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01};

} // namespace

bool run_point_evaluation(Bytes in, Out& out) noexcept {
    const uint8_t* p = in.data();
    GcppKzgBytes32 z, y;
    GcppKzgBytes48 commitment, proof;
    std::memcpy(z.bytes, p + 32, 32);
    std::memcpy(y.bytes, p + 64, 32);
    std::memcpy(commitment.bytes, p + 96, 48);
    std::memcpy(proof.bytes, p + 144, 48);

    // versioned_hash == 0x01 || sha256(commitment)[1:]
    uint8_t vh[32];
    sha256(commitment.bytes, 48, vh);
    vh[0] = 0x01;
    if (std::memcmp(vh, p, 32) != 0) return false;

    const void* s = settings();
    if (!s) return false;
    bool ok = false;
    if (verify_kzg_proof(&ok, &commitment, &z, &y, &proof, s) != kKzgOk || !ok) return false;
    out.assign(kReturn, kReturn + 64);
    return true;
}

} // namespace guillotine::precompiles::detail
