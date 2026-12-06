#include "cli/arguments.hpp"

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <limits>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace bale::cli {

[[nodiscard]] bool isOption(std::string_view argument) {
    return argument.size() > 1 && argument.front() == '-';
}

std::vector<std::string_view> expandOptionValues(std::span<const std::string_view> arguments) {
    std::vector<std::string_view> expanded;
    expanded.reserve(arguments.size());
    for (const std::string_view argument : arguments) {
        if (argument.size() > 1 && argument.front() == '-') {
            const auto equals = argument.find('=');
            if (equals != std::string_view::npos && equals > 1) {
                expanded.push_back(argument.substr(0, equals));
                expanded.push_back(argument.substr(equals + 1));
                continue;
            }
        }
        expanded.push_back(argument);
    }
    return expanded;
}

int exitWith(ExitCode code) {
    return static_cast<int>(code);
}

std::optional<std::uint32_t> parseImageIndex(std::string_view text) {
    std::uint32_t value = 0;
    auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value == 0) {
        return std::nullopt;
    }
    return value;
}

std::optional<std::uint64_t> parseGeneration(std::string_view text) {
    std::uint64_t value = 0;
    auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value == 0) {
        return std::nullopt;
    }
    return value;
}

int usageError(std::string_view message) {
    std::println(stderr, "bale: {}", message);
    std::print(stderr, "{}", usage);
    return exitWith(ExitCode::Usage);
}

std::optional<std::uint32_t> parseSize(std::string_view text) {
    std::uint64_t multiplier = 1;
    if (text.ends_with('K') || text.ends_with('k')) {
        multiplier = 1024;
        text.remove_suffix(1);
    } else if (text.ends_with('M') || text.ends_with('m')) {
        multiplier = std::uint64_t{1024} * 1024;
        text.remove_suffix(1);
    }

    std::uint64_t value = 0;
    auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || text.empty()) {
        return std::nullopt;
    }
    if (value > std::numeric_limits<std::uint32_t>::max() / multiplier) {
        return std::nullopt;
    }
    return static_cast<std::uint32_t>(value * multiplier);
}

std::optional<std::uint64_t> parseByteCount(std::string_view text) {
    std::uint64_t multiplier = 1;
    if (!text.empty()) {
        switch (text.back()) {
        case 'K':
        case 'k':
            multiplier = std::uint64_t{1} << 10;
            break;
        case 'M':
        case 'm':
            multiplier = std::uint64_t{1} << 20;
            break;
        case 'G':
        case 'g':
            multiplier = std::uint64_t{1} << 30;
            break;
        case 'T':
        case 't':
            multiplier = std::uint64_t{1} << 40;
            break;
        default:
            break;
        }
        if (multiplier != 1) {
            text.remove_suffix(1);
        }
    }

    std::uint64_t value = 0;
    auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || text.empty()) {
        return std::nullopt;
    }
    if (value > std::numeric_limits<std::uint64_t>::max() / multiplier) {
        return std::nullopt;
    }
    return value * multiplier;
}

std::optional<std::uint32_t> parseThreads(std::string_view text) {
    std::uint32_t value = 0;
    auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size() || value < 1 ||
        value > bale::archive::maxWorkers) {
        return std::nullopt;
    }
    return value;
}

std::optional<std::int32_t> parseLevel(std::string_view text) {
    std::int32_t value = 0;
    auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    if (error != std::errc{} || end != text.data() + text.size()) {
        return std::nullopt;
    }
    return value;
}

std::optional<std::string_view> checkLevel(bale::CodecId codec, std::int32_t level) {
    return bale::cli::checkBaleCodecLevel(codec, level);
}

}
