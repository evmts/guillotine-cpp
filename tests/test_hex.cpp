#include "base/types.hpp"
#include "test_util.hpp"

using namespace guillotine;

TEST_CASE(hex_digit_domain) {
    const std::string alphabet = "0123456789abcdefABCDEF";
    for (unsigned value = 0; value < 256; ++value) {
        const char c = static_cast<char>(value);
        const auto index = alphabet.find(c);
        const int digit = index == std::string::npos ? -1 : static_cast<int>(index > 15 ? index - 6 : index);
        CHECK_EQ(hex_nibble(c), digit);
        for (const auto& s : {std::string(1, c), c + std::string("b"), "a" + std::string(1, c)}) {
            Bytes bytes;
            Address address;
            u256 quantity;
            CHECK_EQ(parse_hex(s, bytes), digit >= 0);
            CHECK_EQ(parse_hex_address(s, address), digit >= 0);
            CHECK_EQ(parse_hex_u256(s, quantity), digit >= 0);
        }
    }
}

TEST_CASE(hex_quantities_addresses_and_bytes) {
    uint64_t seed = 0xabcd0123;
    for (size_t length = 0; length <= 80; ++length) {
        std::string digits;
        Bytes expected((length + 1) / 2);
        for (size_t i = 0; i < length; ++i) {
            seed = seed * 6364136223846793005ULL + 1;
            const auto nibble = seed >> 60;
            digits += (i % 2 ? "0123456789ABCDEF" : "0123456789abcdef")[nibble];
            const auto pos = i + length % 2;
            expected[pos / 2] += static_cast<uint8_t>(nibble * (pos % 2 ? 1 : 16));
        }
        for (const char* prefix : {"", "0x", "0X"}) {
            const auto input = prefix + digits;
            Bytes bytes{0xee};
            CHECK(parse_hex(input, bytes));
            CHECK_EQ(bytes, expected);
            CHECK_EQ(to_hex(bytes), gtest::hex(expected));

            Address address;
            CHECK_EQ(parse_hex_address(input, address), length <= 40);
            u256 quantity;
            const bool fits = length <= 64 || digits.find_first_not_of('0') >= length - 64;
            CHECK_EQ(parse_hex_u256(input, quantity), fits);
            if (!fits) continue;
            const auto word = Hash256::from_word(quantity);
            const auto hex = gtest::hex(expected);
            const auto padded = std::string(64, '0') + hex;
            CHECK_EQ(to_hex(word.b, 32), padded.substr(hex.size()));
            CHECK_EQ(word.to_word(), quantity);
            if (length <= 40) {
                CHECK_EQ(address.to_word(), quantity);
                CHECK_EQ(address.is_zero(), quantity.is_zero());
                CHECK_EQ(Address::from_word(quantity), address);
            }
        }
    }
    u256 quantity;
    CHECK(parse_hex_u256("0x000" + std::string(64, 'f'), quantity));
    CHECK_EQ(quantity, bit_not(u256{}));
    CHECK(!parse_hex_u256("1" + std::string(64, '0'), quantity));
    Address address;
    CHECK(!parse_hex_address(std::string(41, '0'), address));
}
