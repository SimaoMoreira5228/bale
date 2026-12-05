#include "formats/detect.hpp"
#include "formats/udf/reader.hpp"

#include <doctest/doctest.h>

#include <array>
#include <cstddef>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <vector>

using namespace bale;
using namespace bale::udf;

namespace {

std::filesystem::path fixture(std::string_view name) {
    return std::filesystem::path(FORMAT_GOLDEN_DIR) / "udf" / "data" / name;
}

Result<Reader> openFixture(std::string_view name) {
    auto file = File::openRead(fixture(name));
    REQUIRE(file);
    return Reader::open(std::move(*file));
}

const Entry* findEntry(const Reader& reader, std::string_view name) {
    for (const Entry& entry : reader.entries()) {
        if (entry.name == name) {
            return &entry;
        }
    }
    return nullptr;
}

std::string streamAll(Reader& reader, const Entry& entry, std::size_t scratchSize = 256) {
    std::vector<std::byte> scratch(scratchSize);
    std::string text;
    auto streamed = reader.streamEntry(entry, scratch, [&text](std::span<const std::byte> chunk) {
        text.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return Result<void>{};
    });
    REQUIRE(streamed);
    return text;
}

}

TEST_CASE("UDF bridge lists directories, files and Unicode names") {
    auto reader = openFixture("bridge.udf");
    REQUIRE(reader);
    CHECK(reader->entryCount() == 9);

    const Entry* docs = findEntry(*reader, "docs");
    REQUIRE(docs != nullptr);
    CHECK(docs->kind == EntryKind::Directory);
    CHECK(docs->size == 0);
    CHECK((docs->mode & 0777) == 0555U);
    CHECK(docs->mtimeSeconds > 1'700'000'000);

    const Entry* hello = findEntry(*reader, "hello.txt");
    REQUIRE(hello != nullptr);
    CHECK(hello->kind == EntryKind::Regular);
    CHECK(hello->size == 10);
    CHECK((hello->mode & 0777) == 0444U);
    CHECK(streamAll(*reader, *hello) == "hello udf\n");

    const Entry* empty = findEntry(*reader, "empty.dat");
    REQUIRE(empty != nullptr);
    CHECK(empty->size == 0);
    CHECK(streamAll(*reader, *empty).empty());

    const Entry* unicode = findEntry(*reader, "café.txt");
    REQUIRE(unicode != nullptr);
    CHECK(streamAll(*reader, *unicode) == "latin\n");

    const Entry* big = findEntry(*reader, "big.bin");
    REQUIRE(big != nullptr);
    CHECK(big->size == 204800);
    auto bigData = streamAll(*reader, *big);
    REQUIRE(bigData.size() == 204800);
    CHECK(static_cast<unsigned char>(bigData[0]) == 0);
    CHECK(static_cast<unsigned char>(bigData[1]) == 1);
    CHECK(static_cast<unsigned char>(bigData[255]) == 255);

    const Entry* random = findEntry(*reader, "docs/random.bin");
    REQUIRE(random != nullptr);
    CHECK(random->size == 5000);
    auto randomData = streamAll(*reader, *random);
    REQUIRE(randomData.size() == 5000);
    CHECK(static_cast<unsigned char>(randomData[0]) == 0xD5);

    const Entry* deep = findEntry(*reader, "sub/deep.txt");
    REQUIRE(deep != nullptr);
    CHECK(streamAll(*reader, *deep) == "deep\n");
}

TEST_CASE("UDF pure image with embedded root data opens empty") {
    auto reader = openFixture("empty.udf");
    REQUIRE(reader);
    CHECK(reader->entryCount() == 0);
}

TEST_CASE("UDF detection distinguishes pure and bridge images") {
    auto bridgeFile = File::openRead(fixture("bridge.udf"));
    REQUIRE(bridgeFile);
    auto bridge = detectFormat(*bridgeFile);
    REQUIRE(bridge);
    CHECK(bridge->container == Container::Udf);
    CHECK(name(*bridge) == "udf");

    auto emptyFile = File::openRead(fixture("empty.udf"));
    REQUIRE(emptyFile);
    auto empty = detectFormat(*emptyFile);
    REQUIRE(empty);
    CHECK(empty->container == Container::Udf);
}

TEST_CASE("UDF symlink path components decode to a target") {
    const std::vector<std::byte> parentAndName{
        std::byte{3},
        std::byte{0},
        std::byte{5},
        std::byte{5},
        std::byte{8},
        std::byte{'t'},
        std::byte{'e'},
        std::byte{'s'},
        std::byte{'t'},
    };
    auto relative = decodeSymlinkTarget(parentAndName);
    REQUIRE(relative);
    CHECK(*relative == "../test");

    std::vector<std::byte> rootAndName{std::byte{1}, std::byte{0}};
    rootAndName.insert(rootAndName.end(), parentAndName.begin() + 2, parentAndName.end());
    auto absolute = decodeSymlinkTarget(rootAndName);
    REQUIRE(absolute);
    CHECK(*absolute == "/test");

    const std::vector<std::byte> wideName{
        std::byte{5},
        std::byte{3},
        std::byte{16},
        std::byte{0x00},
        std::byte{0xE9},
    };
    auto wide = decodeSymlinkTarget(wideName);
    REQUIRE(wide);
    CHECK(*wide == "é");

    const std::vector<std::byte> badType{std::byte{6}, std::byte{0}};
    auto bad = decodeSymlinkTarget(badType);
    REQUIRE(!bad);
    CHECK(bad.error().kind == ErrorKind::Unsupported);

    const std::vector<std::byte> cut{std::byte{5}, std::byte{4}, std::byte{8}};
    auto truncated = decodeSymlinkTarget(cut);
    REQUIRE(!truncated);
    CHECK(truncated.error().kind == ErrorKind::Malformed);

    auto empty = decodeSymlinkTarget(std::span<const std::byte>{});
    REQUIRE(!empty);
    CHECK(empty.error().kind == ErrorKind::Malformed);
}
