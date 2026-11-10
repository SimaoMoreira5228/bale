#include "formats/udf/header.hpp"

#include "base/endian.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <vector>

namespace bale::udf {

namespace {

constexpr std::uint16_t crcPolynomial = 0x1021;

std::uint16_t crc16Ccitt(std::span<const std::byte> data) {
    std::uint16_t crc = 0;
    for (const std::byte value : data) {
        crc ^= static_cast<std::uint16_t>(static_cast<unsigned>(value) << 8);
        for (int bit = 0; bit < 8; ++bit) {
            if ((crc & 0x8000) != 0) {
                crc = static_cast<std::uint16_t>((crc << 1) ^ crcPolynomial);
            } else {
                crc = static_cast<std::uint16_t>(crc << 1);
            }
        }
    }
    return crc;
}

void appendCodepoint(std::string& out, std::uint32_t codepoint) {
    if (codepoint > 0x10FFFF || (codepoint >= 0xD800 && codepoint <= 0xDFFF)) {
        codepoint = 0xFFFD;
    }

    if (codepoint < 0x80) {
        out.push_back(static_cast<char>(codepoint));
        return;
    }
    if (codepoint < 0x800) {
        out.push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
        out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        return;
    }
    if (codepoint < 0x10000) {
        out.push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
        out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        return;
    }
    out.push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
    out.push_back(static_cast<char>(0x80 | ((codepoint >> 12) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | ((codepoint >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
}

}

bool looksLikeUdf(const File& file, std::uint64_t fileSize) {
    constexpr std::uint64_t start = 16 * blockSize;
    if (fileSize < start + 3 * blockSize) {
        return false;
    }

    auto available = std::min<std::uint64_t>(fileSize - start, maxVrsSectors * blockSize);
    auto size = static_cast<std::size_t>(available / blockSize * blockSize);
    std::vector<std::byte> probe(size);
    auto read = file.readExactAt(start, probe);
    if (!read) {
        return false;
    }

    bool sawBeginning = false;
    for (std::size_t offset = 0; offset + 6 <= probe.size(); offset += blockSize) {
        if (probe[offset] != std::byte{0}) {
            continue;
        }
        auto identifier = std::span<const std::byte>(probe).subspan(offset + 1, 5);
        const std::string_view text(
            reinterpret_cast<const char*>(identifier.data()),
            identifier.size()
        );
        if (text == "BEA01") {
            sawBeginning = true;
            continue;
        }
        if (text == "NSR02" || text == "NSR03") {
            return sawBeginning;
        }
    }
    return false;
}

Result<DescriptorTag> parseTag(
    std::span<const std::byte> block,
    std::uint64_t offset,
    std::optional<std::uint32_t> expectedLocation
) {
    if (block.size() < 16) {
        return fail(ErrorKind::Truncated, "UDF descriptor tag is cut short", offset);
    }

    DescriptorTag tag{
        .identifier = loadLe<std::uint16_t>(block.data()),
        .version = loadLe<std::uint16_t>(block.data() + 2),
        .serial = loadLe<std::uint16_t>(block.data() + 6),
        .crc = loadLe<std::uint16_t>(block.data() + 8),
        .crcLength = loadLe<std::uint16_t>(block.data() + 10),
        .location = loadLe<std::uint32_t>(block.data() + 12),
        .checksum = static_cast<std::uint8_t>(block[4]),
    };

    std::uint8_t checksum = 0;
    for (std::size_t index = 0; index < 16; ++index) {
        if (index != 4) {
            checksum = static_cast<std::uint8_t>(checksum + static_cast<unsigned>(block[index]));
        }
    }
    if (checksum != tag.checksum) {
        return fail(ErrorKind::Integrity, "UDF descriptor tag checksum mismatch", offset);
    }
    if (expectedLocation && tag.location != *expectedLocation) {
        return fail(ErrorKind::Malformed, "UDF descriptor is not at its tagged location", offset);
    }
    if (tag.crcLength > block.size() - 16) {
        return fail(ErrorKind::Truncated, "UDF descriptor CRC range is cut short", offset);
    }
    if (crc16Ccitt(block.subspan(16, tag.crcLength)) != tag.crc) {
        return fail(ErrorKind::Integrity, "UDF descriptor CRC mismatch", offset);
    }
    return tag;
}

Result<std::string> decodeOstaString(std::span<const std::byte> bytes, std::uint64_t offset) {
    if (bytes.empty()) {
        return std::string{};
    }

    const std::uint8_t compression = static_cast<std::uint8_t>(bytes[0]);
    std::string out;
    out.reserve((bytes.size() - 1) * (compression == 16 ? 2 : 1));
    if (compression == 8) {
        for (std::size_t index = 1; index < bytes.size(); ++index) {
            appendCodepoint(out, static_cast<unsigned char>(bytes[index]));
        }
        return out;
    }
    if (compression == 16) {
        for (std::size_t index = 1; index + 1 < bytes.size(); index += 2) {
            std::uint32_t codepoint = static_cast<std::uint32_t>(
                static_cast<unsigned>(bytes[index]) << 8 | static_cast<unsigned>(bytes[index + 1])
            );
            if (codepoint >= 0xD800 && codepoint <= 0xDBFF && index + 3 < bytes.size()) {
                const std::uint32_t low = static_cast<std::uint32_t>(
                    static_cast<unsigned>(bytes[index + 2]) << 8 |
                    static_cast<unsigned>(bytes[index + 3])
                );
                if (low >= 0xDC00 && low <= 0xDFFF) {
                    codepoint = 0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00);
                    index += 2;
                }
            }
            appendCodepoint(out, codepoint);
        }
        return out;
    }
    return fail(ErrorKind::Unsupported, "unsupported OSTA string compression", offset);
}

std::optional<std::int64_t> timestampToUnix(std::span<const std::byte> timestamp) {
    if (timestamp.size() < 12) {
        return std::nullopt;
    }

    const std::uint16_t typeAndTimezone = static_cast<std::uint16_t>(
        static_cast<unsigned>(timestamp[0]) | static_cast<unsigned>(timestamp[1]) << 8
    );
    const unsigned type = typeAndTimezone >> 12;
    int timezone = typeAndTimezone & 0x0FFF;
    if ((timezone & 0x0800) != 0) {
        timezone -= 0x1000;
    }

    const int year = static_cast<int>(
        static_cast<unsigned>(timestamp[2]) | static_cast<unsigned>(timestamp[3]) << 8
    );
    const unsigned month = static_cast<unsigned>(timestamp[4]);
    const unsigned day = static_cast<unsigned>(timestamp[5]);
    const unsigned hour = static_cast<unsigned>(timestamp[6]);
    const unsigned minute = static_cast<unsigned>(timestamp[7]);
    const unsigned second = static_cast<unsigned>(timestamp[8]);

    if (year < 1 || year > 9999 || month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 ||
        minute > 59 || second > 60) {
        return std::nullopt;
    }

    const std::chrono::year_month_day date{
        std::chrono::year{year},
        std::chrono::month{month},
        std::chrono::day{day},
    };
    if (!date.ok()) {
        return std::nullopt;
    }

    const auto days = std::chrono::sys_days{date}.time_since_epoch().count();
    std::int64_t seconds = days * 86400 + static_cast<std::int64_t>(hour) * 3600 +
        static_cast<std::int64_t>(minute) * 60 + std::min<unsigned>(second, 59);
    if (type == 1) {
        seconds -= static_cast<std::int64_t>(timezone) * 60;
    }
    return seconds;
}

}
