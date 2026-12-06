// Ethereum hardfork identifiers, ordered by activation.
#pragma once
#include <cstdint>
#include <string_view>

namespace guillotine {

enum class Fork : uint8_t {
    Frontier = 0,
    Homestead,
    TangerineWhistle,
    SpuriousDragon,
    Byzantium,
    Constantinople,
    Petersburg, // "ConstantinopleFix"
    Istanbul,
    Berlin,
    London,
    Paris, // "Merge"
    Shanghai,
    Cancun,
    Prague,
    Osaka,
};

inline constexpr int kForkCount = 15;

constexpr bool operator>=(Fork a, Fork b) noexcept { return static_cast<uint8_t>(a) >= static_cast<uint8_t>(b); }
constexpr bool operator<(Fork a, Fork b) noexcept { return static_cast<uint8_t>(a) < static_cast<uint8_t>(b); }

constexpr std::string_view fork_name(Fork f) noexcept {
    switch (f) {
    case Fork::Frontier: return "Frontier";
    case Fork::Homestead: return "Homestead";
    case Fork::TangerineWhistle: return "TangerineWhistle";
    case Fork::SpuriousDragon: return "SpuriousDragon";
    case Fork::Byzantium: return "Byzantium";
    case Fork::Constantinople: return "Constantinople";
    case Fork::Petersburg: return "Petersburg";
    case Fork::Istanbul: return "Istanbul";
    case Fork::Berlin: return "Berlin";
    case Fork::London: return "London";
    case Fork::Paris: return "Paris";
    case Fork::Shanghai: return "Shanghai";
    case Fork::Cancun: return "Cancun";
    case Fork::Prague: return "Prague";
    case Fork::Osaka: return "Osaka";
    }
    return "Unknown";
}

} // namespace guillotine
