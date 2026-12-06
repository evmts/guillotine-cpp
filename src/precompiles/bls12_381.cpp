// 0x0b..0x11 BLS12-381 precompiles (EIP-2537) via blst.
#include <cstring>
#include <memory>
#include <vector>

#include <blst.h>

#include "precompiles/precompiles_internal.hpp"

namespace guillotine::precompiles::detail {
namespace {

// BLS12-381 base field prime p, big-endian (48 bytes).
constexpr uint8_t kBlsP[48] = {0x1a, 0x01, 0x11, 0xea, 0x39, 0x7f, 0xe6, 0x9a, 0x4b, 0x1b, 0xa7, 0xb6,
                               0x43, 0x4b, 0xac, 0xd7, 0x64, 0x77, 0x4b, 0x84, 0xf3, 0x85, 0x12, 0xbf,
                               0x67, 0x30, 0xd2, 0xa0, 0xf6, 0xb0, 0xf6, 0x24, 0x1e, 0xab, 0xff, 0xfe,
                               0xb1, 0x53, 0xff, 0xff, 0xb9, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xaa, 0xab};

inline bool is_zero(const uint8_t* p, size_t n) noexcept {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; ++i) acc |= p[i];
    return acc == 0;
}

// 64-byte field element: 16 zero bytes of padding, then a 48-byte big-endian value < p.
inline bool read_fp(blst_fp& f, const uint8_t* in) noexcept {
    if (!is_zero(in, 16)) return false;
    if (std::memcmp(in + 16, kBlsP, 48) >= 0) return false;
    blst_fp_from_bendian(&f, in + 16);
    return true;
}
inline void write_fp(uint8_t* out, const blst_fp& f) noexcept {
    std::memset(out, 0, 16);
    blst_bendian_from_fp(out + 16, &f);
}

// Fp2 as c0 || c1.
inline bool read_fp2(blst_fp2& f, const uint8_t* in) noexcept { return read_fp(f.fp[0], in) && read_fp(f.fp[1], in + 64); }

// 128-byte G1 point; all zeros is infinity. `subgroup` adds the r-torsion check.
bool read_g1(blst_p1_affine& p, const uint8_t* in, bool subgroup) noexcept {
    if (!read_fp(p.x, in) || !read_fp(p.y, in + 64)) return false;
    if (is_zero(in, 128)) return true; // blst treats the all-zero affine point as infinity
    if (!blst_p1_affine_on_curve(&p)) return false;
    return !subgroup || blst_p1_affine_in_g1(&p);
}

bool read_g2(blst_p2_affine& q, const uint8_t* in, bool subgroup) noexcept {
    if (!read_fp2(q.x, in) || !read_fp2(q.y, in + 128)) return false;
    if (is_zero(in, 256)) return true;
    if (!blst_p2_affine_on_curve(&q)) return false;
    return !subgroup || blst_p2_affine_in_g2(&q);
}

void write_g1(Out& out, const blst_p1& p) noexcept {
    out.assign(128, 0);
    if (blst_p1_is_inf(&p)) return;
    blst_p1_affine a;
    blst_p1_to_affine(&a, &p);
    write_fp(out.data(), a.x);
    write_fp(out.data() + 64, a.y);
}

void write_g2(Out& out, const blst_p2& p) noexcept {
    out.assign(256, 0);
    if (blst_p2_is_inf(&p)) return;
    blst_p2_affine a;
    blst_p2_to_affine(&a, &p);
    write_fp(out.data(), a.x.fp[0]);
    write_fp(out.data() + 64, a.x.fp[1]);
    write_fp(out.data() + 128, a.y.fp[0]);
    write_fp(out.data() + 192, a.y.fp[1]);
}

// Big-endian 32-byte scalar -> little-endian bytes as blst expects.
inline void scalar_le(uint8_t le[32], const uint8_t* be) noexcept {
    for (int i = 0; i < 32; ++i) le[i] = be[31 - i];
}

// Pippenger beats k independent multiplications from a handful of points upward.
constexpr size_t kPippengerMin = 8;

struct G1Ops {
    using Affine = blst_p1_affine;
    using Point = blst_p1;
    static constexpr size_t kPointLen = 128;
    static bool read(Affine& a, const uint8_t* in) noexcept { return read_g1(a, in, true); }
    static bool is_inf(const Affine& a) noexcept { return blst_p1_affine_is_inf(&a); }
    static void from_affine(Point& p, const Affine& a) noexcept { blst_p1_from_affine(&p, &a); }
    static void mult(Point& out, const Point& p, const uint8_t* le) noexcept { blst_p1_mult(&out, &p, le, 256); }
    static void add(Point& out, const Point& a, const Point& b) noexcept { blst_p1_add_or_double(&out, &a, &b); }
    static size_t scratch_size(size_t n) noexcept { return blst_p1s_mult_pippenger_scratch_sizeof(n); }
    static void pippenger(Point& out, const Affine* const* pts, size_t n, const uint8_t* const* sc,
                          limb_t* scratch) noexcept {
        blst_p1s_mult_pippenger(&out, pts, n, sc, 256, scratch);
    }
    static void write(Out& out, const Point& p) noexcept { write_g1(out, p); }
};

struct G2Ops {
    using Affine = blst_p2_affine;
    using Point = blst_p2;
    static constexpr size_t kPointLen = 256;
    static bool read(Affine& a, const uint8_t* in) noexcept { return read_g2(a, in, true); }
    static bool is_inf(const Affine& a) noexcept { return blst_p2_affine_is_inf(&a); }
    static void from_affine(Point& p, const Affine& a) noexcept { blst_p2_from_affine(&p, &a); }
    static void mult(Point& out, const Point& p, const uint8_t* le) noexcept { blst_p2_mult(&out, &p, le, 256); }
    static void add(Point& out, const Point& a, const Point& b) noexcept { blst_p2_add_or_double(&out, &a, &b); }
    static size_t scratch_size(size_t n) noexcept { return blst_p2s_mult_pippenger_scratch_sizeof(n); }
    static void pippenger(Point& out, const Affine* const* pts, size_t n, const uint8_t* const* sc,
                          limb_t* scratch) noexcept {
        blst_p2s_mult_pippenger(&out, pts, n, sc, 256, scratch);
    }
    static void write(Out& out, const Point& p) noexcept { write_g2(out, p); }
};

template <class Ops>
bool msm(Bytes in, Out& out) noexcept {
    using Affine = typename Ops::Affine;
    using Point = typename Ops::Point;
    constexpr size_t kPairLen = Ops::kPointLen + 32;
    const size_t k = in.size() / kPairLen;

    thread_local std::vector<Affine> pts;
    thread_local std::vector<uint8_t> scalars;
    pts.clear();
    scalars.clear();
    for (size_t i = 0; i < k; ++i) {
        const uint8_t* pair = in.data() + i * kPairLen;
        Affine a;
        if (!Ops::read(a, pair)) return false; // every point is validated, even with a zero scalar
        const uint8_t* s = pair + Ops::kPointLen;
        if (Ops::is_inf(a) || is_zero(s, 32)) continue;
        pts.push_back(a);
        const size_t off = scalars.size();
        scalars.resize(off + 32);
        scalar_le(scalars.data() + off, s);
    }

    Point acc;
    std::memset(&acc, 0, sizeof(acc)); // all-zero projective point is infinity in blst
    const size_t n = pts.size();
    if (n >= kPippengerMin) {
        thread_local std::vector<const Affine*> pp;
        thread_local std::vector<const uint8_t*> sp;
        thread_local std::vector<limb_t> scratch;
        pp.resize(n);
        sp.resize(n);
        for (size_t i = 0; i < n; ++i) {
            pp[i] = &pts[i];
            sp[i] = scalars.data() + 32 * i;
        }
        scratch.resize(Ops::scratch_size(n) / sizeof(limb_t) + 1);
        Ops::pippenger(acc, pp.data(), n, sp.data(), scratch.data());
    } else {
        for (size_t i = 0; i < n; ++i) {
            Point p, m;
            Ops::from_affine(p, pts[i]);
            Ops::mult(m, p, scalars.data() + 32 * i);
            if (i == 0)
                acc = m;
            else
                Ops::add(acc, acc, m);
        }
    }
    Ops::write(out, acc);
    return true;
}

} // namespace

bool run_bls_g1_add(Bytes in, Out& out) noexcept {
    blst_p1_affine a, b;
    if (!read_g1(a, in.data(), false) || !read_g1(b, in.data() + 128, false)) return false;
    blst_p1 p;
    blst_p1_from_affine(&p, &a);
    blst_p1_add_or_double_affine(&p, &p, &b);
    write_g1(out, p);
    return true;
}

bool run_bls_g2_add(Bytes in, Out& out) noexcept {
    blst_p2_affine a, b;
    if (!read_g2(a, in.data(), false) || !read_g2(b, in.data() + 256, false)) return false;
    blst_p2 p;
    blst_p2_from_affine(&p, &a);
    blst_p2_add_or_double_affine(&p, &p, &b);
    write_g2(out, p);
    return true;
}

bool run_bls_g1_msm(Bytes in, Out& out) noexcept { return msm<G1Ops>(in, out); }
bool run_bls_g2_msm(Bytes in, Out& out) noexcept { return msm<G2Ops>(in, out); }

bool run_bls_pairing(Bytes in, Out& out) noexcept {
    const size_t k = in.size() / 384;
    blst_fp12 acc = *blst_fp12_one();
    bool any = false;
    for (size_t i = 0; i < k; ++i) {
        const uint8_t* pair = in.data() + 384 * i;
        blst_p1_affine p;
        blst_p2_affine q;
        if (!read_g1(p, pair, true) || !read_g2(q, pair + 128, true)) return false;
        if (blst_p1_affine_is_inf(&p) || blst_p2_affine_is_inf(&q)) continue; // contributes 1
        blst_fp12 ml;
        blst_miller_loop(&ml, &q, &p);
        if (any)
            blst_fp12_mul(&acc, &acc, &ml);
        else
            acc = ml;
        any = true;
    }
    bool one = true;
    if (any) {
        blst_fp12 e;
        blst_final_exp(&e, &acc);
        one = blst_fp12_is_one(&e);
    }
    out.assign(32, 0);
    out[31] = one ? 1 : 0;
    return true;
}

bool run_bls_map_fp_to_g1(Bytes in, Out& out) noexcept {
    blst_fp u;
    if (!read_fp(u, in.data())) return false;
    blst_p1 p;
    blst_map_to_g1(&p, &u, nullptr); // SSWU + isogeny + cofactor clearing
    write_g1(out, p);
    return true;
}

bool run_bls_map_fp2_to_g2(Bytes in, Out& out) noexcept {
    blst_fp2 u;
    if (!read_fp2(u, in.data())) return false;
    blst_p2 p;
    blst_map_to_g2(&p, &u, nullptr);
    write_g2(out, p);
    return true;
}

} // namespace guillotine::precompiles::detail
