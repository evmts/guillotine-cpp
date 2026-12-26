#pragma once
#include <gmp.h>
#include <stdexcept>
#include "base/types.hpp"

namespace guillotine {

// EIP-4844 fake_exponential(1, excess, fraction). The product can exceed
// 256 bits even for representable results. Stop once the quotient cannot fit.
inline u256 blob_base_fee(const u256& excess, const u256& fraction) {
    if (fraction.is_zero()) throw std::invalid_argument("zero baseFeeUpdateFraction");
    if (excess.is_zero()) return 1;
    mpz_t x, denominator, term, sum, limit;
    mpz_inits(x, denominator, term, sum, limit, nullptr);
    mpz_import(x, 4, -1, sizeof(uint64_t), 0, 0, excess.w);
    mpz_import(denominator, 4, -1, sizeof(uint64_t), 0, 0, fraction.w);
    mpz_set(term, denominator);
    mpz_mul_2exp(limit, denominator, 256);
    for (unsigned long i = 1; mpz_sgn(term); ++i) {
        mpz_add(sum, sum, term);
        if (mpz_cmp(sum, limit) >= 0) {
            mpz_clears(x, denominator, term, sum, limit, nullptr);
            throw std::overflow_error("blob base fee exceeds uint256");
        }
        mpz_mul(term, term, x);
        mpz_fdiv_q(term, term, denominator);
        mpz_fdiv_q_ui(term, term, i);
    }
    mpz_fdiv_q(sum, sum, denominator);
    u256 fee;
    mpz_export(fee.w, nullptr, -1, sizeof(uint64_t), 0, 0, sum);
    mpz_clears(x, denominator, term, sum, limit, nullptr);
    return fee;
}

} // namespace guillotine
