#pragma once

#include "base/error.hpp"
#include "io/file.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace bale::udf {

inline constexpr std::uint64_t blockSize = 2048;
inline constexpr std::uint64_t maxDescriptorBytes = 16 + 0x0FFF;
inline constexpr std::uint64_t maxVrsSectors = 64;

inline constexpr std::uint16_t tagAnchor = 2;
inline constexpr std::uint16_t tagPartition = 5;
inline constexpr std::uint16_t tagLogicalVolume = 6;
inline constexpr std::uint16_t tagTerminating = 8;
inline constexpr std::uint16_t tagFileSet = 256;
inline constexpr std::uint16_t tagFileIdentifier = 257;
inline constexpr std::uint16_t tagFileEntry = 261;
inline constexpr std::uint16_t tagExtendedFileEntry = 266;

inline constexpr std::uint8_t fileTypeDirectory = 4;
inline constexpr std::uint8_t fileTypeRegular = 5;
inline constexpr std::uint8_t fileTypeBlockDevice = 6;
inline constexpr std::uint8_t fileTypeCharDevice = 7;
inline constexpr std::uint8_t fileTypeFifo = 9;
inline constexpr std::uint8_t fileTypeSocket = 10;
inline constexpr std::uint8_t fileTypeSymlink = 12;

inline constexpr std::uint8_t fileCharacteristicDeleted = 0x04;
inline constexpr std::uint8_t fileCharacteristicParent = 0x08;
inline constexpr std::uint8_t fileCharacteristicMetadata = 0x10;

struct Limits {
    std::uint64_t maxEntries = 1'000'000;
    std::uint64_t maxEntryBytes = std::uint64_t{1} << 38;
    std::uint64_t maxTotalBytes = std::uint64_t{1} << 40;
    std::uint64_t maxDirectoryBytes = std::uint64_t{64} << 20;
    std::uint32_t maxPathBytes = 4096;
    std::uint32_t maxNameBytes = 4096;
    std::uint32_t maxSymlinkBytes = 4096;
    std::uint32_t maxDepth = 64;
    std::uint32_t maxExtents = 100'000;
    std::uint64_t maxExtentsTotal = 4'000'000;
    std::uint32_t maxPartitionMaps = 64;
};

enum class EntryKind : std::uint8_t {
    Regular,
    Directory,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
    Other,
};

struct DescriptorTag {
    std::uint16_t identifier = 0;
    std::uint16_t version = 0;
    std::uint16_t serial = 0;
    std::uint16_t crc = 0;
    std::uint16_t crcLength = 0;
    std::uint32_t location = 0;
    std::uint8_t checksum = 0;
};

[[nodiscard]] bool looksLikeUdf(const File& file, std::uint64_t fileSize);

[[nodiscard]] Result<DescriptorTag> parseTag(
    std::span<const std::byte> block,
    std::uint64_t offset,
    std::optional<std::uint32_t> expectedLocation = std::nullopt
);

[[nodiscard]] Result<std::string>
decodeOstaString(std::span<const std::byte> bytes, std::uint64_t offset);

[[nodiscard]] std::optional<std::int64_t> timestampToUnix(std::span<const std::byte> timestamp);

}
