#pragma once

#include <cstdint>
#include <limits>
#include <optional>

namespace bale::cli {

[[nodiscard]] inline std::optional<std::uint32_t> ownerId(std::uint64_t value) {
    if (value > std::numeric_limits<std::uint32_t>::max()) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(value);
}

}
