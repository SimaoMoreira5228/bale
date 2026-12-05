#include "base/endian.hpp"
#include "formats/udf/reader.hpp"
#include "io/temp_file.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

using namespace bale;
using namespace bale::udf;

namespace {

std::vector<std::byte> fixtureBytes(std::string_view name) {
    std::filesystem::path path = std::filesystem::path(FORMAT_GOLDEN_DIR) / "udf" / "data" / name;
    std::ifstream file(path, std::ios::binary);
    REQUIRE(file);

    std::vector<std::byte> bytes;
    char chunk[4096];
    while (file) {
        file.read(chunk, sizeof(chunk));
        for (std::streamsize index = 0; index < file.gcount(); ++index) {
            bytes.push_back(static_cast<std::byte>(chunk[index]));
        }
    }
    return bytes;
}

Result<Reader> openBytes(std::span<const std::byte> bytes) {
    bale::test::TempFile archive(bytes);
    REQUIRE(archive.ok());
    auto file = archive.open();
    REQUIRE(file);
    return Reader::open(std::move(*file));
}

std::uint16_t crc16Ccitt(std::span<const std::byte> data) {
    std::uint16_t crc = 0;
    for (const std::byte value : data) {
        crc ^= static_cast<std::uint16_t>(static_cast<unsigned>(value) << 8);
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 0x8000) != 0 ? static_cast<std::uint16_t>((crc << 1) ^ 0x1021)
                                      : static_cast<std::uint16_t>(crc << 1);
        }
    }
    return crc;
}

void repairDescriptor(std::vector<std::byte>& bytes, std::size_t offset) {
    const std::uint16_t crcLength = loadLe<std::uint16_t>(bytes.data() + offset + 10);
    REQUIRE(crcLength <= bytes.size() - offset - 16);
    const std::uint16_t crc =
        crc16Ccitt(std::span<const std::byte>(bytes).subspan(offset + 16, crcLength));
    storeLe<std::uint16_t>(bytes.data() + offset + 8, crc);

    std::uint8_t checksum = 0;
    for (std::size_t index = 0; index < 16; ++index) {
        if (index != 4) {
            checksum =
                static_cast<std::uint8_t>(checksum + static_cast<unsigned>(bytes[offset + index]));
        }
    }
    bytes[offset + 4] = static_cast<std::byte>(checksum);
}

std::optional<std::size_t>
findDescriptor(std::span<const std::byte> bytes, std::uint16_t identifier) {
    for (std::size_t offset = blockSize; offset + 16 <= bytes.size(); offset += blockSize) {
        if (loadLe<std::uint16_t>(bytes.data() + offset) == identifier) {
            return offset;
        }
    }
    return std::nullopt;
}

std::vector<std::size_t>
findDescriptors(std::span<const std::byte> bytes, std::uint16_t identifier) {
    std::vector<std::size_t> found;
    for (std::size_t offset = blockSize; offset + 16 <= bytes.size(); offset += blockSize) {
        if (loadLe<std::uint16_t>(bytes.data() + offset) == identifier) {
            found.push_back(offset);
        }
    }
    return found;
}

}

TEST_CASE("UDF refuses a damaged recognition sequence") {
    auto bytes = fixtureBytes("bridge.udf");
    constexpr std::string_view marker = "NSR02";
    auto position =
        std::ranges::search(bytes, std::as_bytes(std::span(marker.data(), marker.size())));
    REQUIRE(position.begin() != bytes.end());
    const std::size_t offset = static_cast<std::size_t>(position.begin() - bytes.begin());
    bytes[offset] = std::byte{'X'};
    bytes[offset + 1] = std::byte{'X'};
    bytes[offset + 2] = std::byte{'X'};
    bytes[offset + 3] = std::byte{'X'};
    bytes[offset + 4] = std::byte{'X'};

    auto reader = openBytes(bytes);
    REQUIRE(!reader);
    CHECK(reader.error().kind == ErrorKind::Malformed);
}

TEST_CASE("UDF refuses missing anchors and truncated images") {
    auto bytes = fixtureBytes("bridge.udf");
    for (std::size_t offset : findDescriptors(bytes, tagAnchor)) {
        bytes[offset + 4] = std::byte{0};
    }
    auto noAnchor = openBytes(bytes);
    REQUIRE(!noAnchor);
    CHECK(noAnchor.error().kind == ErrorKind::Malformed);

    for (std::size_t size : {std::size_t{257} * blockSize, std::size_t{300} * blockSize}) {
        auto truncated = fixtureBytes("bridge.udf");
        truncated.resize(size);
        auto reader = openBytes(truncated);
        CHECK(!reader);
    }
}

TEST_CASE("UDF refuses unsupported partition maps") {
    auto bytes = fixtureBytes("bridge.udf");
    auto lvd = findDescriptor(bytes, tagLogicalVolume);
    if (!lvd) {
        FAIL("logical volume descriptor is missing");
        return;
    }
    bytes[*lvd + 440] = std::byte{2};
    repairDescriptor(bytes, *lvd);

    auto reader = openBytes(bytes);
    REQUIRE(!reader);
    CHECK(reader.error().kind == ErrorKind::Unsupported);
}

TEST_CASE("UDF refuses a block size other than 2048") {
    auto bytes = fixtureBytes("bridge.udf");
    auto lvd = findDescriptor(bytes, tagLogicalVolume);
    if (!lvd) {
        FAIL("logical volume descriptor is missing");
        return;
    }
    storeLe<std::uint32_t>(bytes.data() + *lvd + 212, 4096);
    repairDescriptor(bytes, *lvd);

    auto reader = openBytes(bytes);
    REQUIRE(!reader);
    CHECK(reader.error().kind == ErrorKind::Unsupported);
}

TEST_CASE("UDF accepts an unpadded file identifier CRC length") {
    auto bytes = fixtureBytes("bridge.udf");
    bool patched = false;
    for (std::size_t offset = 0; offset + 38 <= bytes.size(); offset += 4) {
        if (loadLe<std::uint16_t>(bytes.data() + offset) != tagFileIdentifier) {
            continue;
        }
        auto tag = parseTag(std::span<const std::byte>(bytes).subspan(offset), offset);
        if (!tag || tag->identifier != tagFileIdentifier) {
            continue;
        }

        const auto nameLength = static_cast<std::size_t>(bytes[offset + 19]);
        const std::uint16_t implementationLength =
            loadLe<std::uint16_t>(bytes.data() + offset + 36);
        const std::size_t unpadded = 38 + implementationLength + nameLength;
        const std::size_t padded = (unpadded + 3) & ~std::size_t{3};
        if (unpadded % std::size_t{4} == 0 ||
            static_cast<std::size_t>(16 + tag->crcLength) != padded) {
            continue;
        }

        storeLe<std::uint16_t>(
            bytes.data() + offset + 10,
            static_cast<std::uint16_t>(unpadded - 16)
        );
        repairDescriptor(bytes, offset);
        patched = true;
        break;
    }
    REQUIRE(patched);

    auto reader = openBytes(bytes);
    REQUIRE(reader);
    CHECK(reader->entryCount() == 9);
}

TEST_CASE("UDF refuses a root entry that points outside the partition") {
    auto bytes = fixtureBytes("bridge.udf");
    auto fsd = findDescriptor(bytes, tagFileSet);
    if (!fsd) {
        FAIL("file set descriptor is missing");
        return;
    }
    storeLe<std::uint32_t>(bytes.data() + *fsd + 404, 0x00FFFFFF);
    repairDescriptor(bytes, *fsd);

    auto reader = openBytes(bytes);
    REQUIRE(!reader);
    CHECK(reader.error().kind != ErrorKind::Io);
}
