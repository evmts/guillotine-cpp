#include "test_util.hpp"
#include "tools/blob_fee.hpp"
using namespace guillotine;

TEST_CASE(blob_fee_wide_intermediates) {
    // Exact integer recurrence at three successive Cancun blob gas values.
    const struct { uint64_t excess; const char* fee; } cases[] = {
        {497942528, "912e913eb7a326bdbae0cb8552ecc09b40dd9b86d83ef8786103fd"},
        {498073600, "96fec9b63025cc7fe4bff6b23b7aa5cb5e0eb608b320e60e4c045b"},
        {498204672, "9d0a9986d480b56d0ecd0e39531664e8a7c8820d682cd4f8c29e15"},
    };
    for (const auto& c : cases) {
        u256 expected;
        CHECK(parse_hex_u256(c.fee, expected));
        CHECK_EQ(blob_base_fee(c.excess, 3338477), expected);
    }
    CHECK_EQ(blob_base_fee(0, 3338477), u256{1});
    bool overflow = false;
    try { (void)blob_base_fee(UINT64_MAX, 1); }
    catch (const std::overflow_error&) { overflow = true; }
    CHECK(overflow);
}
