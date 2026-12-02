#include "formats/cpio/writer.hpp"

#include "formats/cpio/reader.hpp"
#include "io/temp_file.hpp"

#include <doctest/doctest.h>

#include <array>
#include <string>
#include <string_view>
#include <vector>

using namespace bale;
using namespace bale::cpio;

namespace {

struct Collector {
    std::string bytes;

    Result<void> operator()(std::span<const std::byte> chunk) {
        bytes.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return {};
    }
};

std::span<const std::byte> bytesOf(std::string_view text) {
    return std::as_bytes(std::span(text.data(), text.size()));
}

ErrorKind rejection(const WriteEntry& entry, const WriteOptions& options = {}) {
    Writer writer(options);
    Collector out;
    auto added = writer.add(entry, out);
    REQUIRE_FALSE(added);
    CHECK(out.bytes.empty());
    return added.error().kind;
}

std::string sampleArchive(const WriteOptions& options) {
    Writer writer(options);
    Collector out;

    REQUIRE(writer.add({.path = ".", .mode = 0755, .kind = EntryKind::Directory}, out));
    REQUIRE(writer.add({.path = "dir/", .mode = 0755, .kind = EntryKind::Directory}, out));
    WriteEntry file{
        .path = "./dir/file.txt",
        .size = 5,
        .uid = 501,
        .gid = 20,
        .mtimeSeconds = 1583298367,
        .mode = 0100644,
    };
    REQUIRE(writer.add(file, out));
    REQUIRE(writer.write(bytesOf("he"), out));
    REQUIRE(writer.write(bytesOf("llo"), out));
    WriteEntry link{
        .path = "dir/link",
        .linkTarget = "file.txt",
        .mode = 0777,
        .kind = EntryKind::Symlink,
    };
    REQUIRE(writer.add(link, out));
    REQUIRE(writer.add({.path = "empty"}, out));
    REQUIRE(writer.finish(out));
    CHECK(writer.entries() == 5);
    return out.bytes;
}

}

TEST_CASE("newc archives round-trip through the reader") {
    auto bytes = sampleArchive({});
    CHECK(bytes == sampleArchive({}));
    CHECK(bytes.size() % 4 == 0);

    bale::test::TempFile archive(bytesOf(bytes));
    auto file = archive.open();
    REQUIRE(file);
    auto reader = Reader::open(std::move(*file));
    REQUIRE(reader);

    auto entries = reader->entries();
    REQUIRE(entries.size() == 5);
    CHECK(entries[0].name == ".");
    CHECK(entries[1].name == "dir");
    CHECK(entries[1].kind == EntryKind::Directory);

    CHECK(entries[2].name == "dir/file.txt");
    CHECK(entries[2].mode == 0100644);
    CHECK(entries[2].uid == 501);
    CHECK(entries[2].gid == 20);
    CHECK(entries[2].mtimeSeconds == 1583298367);

    CHECK(entries[3].kind == EntryKind::Symlink);
    CHECK(entries[4].size == 0);

    std::array<std::byte, 16> scratch{};
    Collector data;
    REQUIRE(reader->streamEntry(entries[2], scratch, data));
    CHECK(data.bytes == "hello");

    Collector target;
    REQUIRE(reader->streamEntry(entries[3], scratch, target));
    CHECK(target.bytes == "file.txt");
}

TEST_CASE("AirDrop archives are unpadded odc with dot-prefixed names") {
    Writer writer(airdropOptions);
    Collector out;
    REQUIRE(writer.add({.path = ".", .mode = 0755, .kind = EntryKind::Directory}, out));
    REQUIRE(
        writer.add({.path = "a|b", .size = 3, .uid = 501, .mtimeSeconds = 8, .mode = 0644}, out)
    );
    REQUIRE(writer.write(bytesOf("abc"), out));
    REQUIRE(writer.finish(out));

    std::string expected;
    expected += "070707"
                "000000"
                "000001"
                "040755"
                "000000"
                "000000"
                "000002"
                "000000";
    expected += "00000000000"
                "000002"
                "00000000000";
    expected += std::string_view(".\0", 2);
    expected += "070707"
                "000000"
                "000002"
                "100644"
                "000765"
                "000000"
                "000001"
                "000000";
    expected += "00000000010"
                "000006"
                "00000000003";
    expected += std::string_view("./a|b\0abc", 9);
    expected += "070707"
                "000000"
                "000000"
                "000000"
                "000000"
                "000000"
                "000001"
                "000000";
    expected += "00000000000"
                "000013"
                "00000000000";
    expected += std::string_view("TRAILER!!!\0", 11);
    CHECK(out.bytes == expected);
}

TEST_CASE("cpio writer rejects unsafe paths") {
    for (std::string_view path : {"/etc/passwd", "../x", "a/../../x", "", "file/", "TRAILER!!!"}) {
        CAPTURE(path);
        CHECK(rejection({.path = path}) == ErrorKind::UnsafePath);
    }
    CHECK(rejection({.path = std::string_view("a\0b", 3)}) == ErrorKind::UnsafePath);
    CHECK(rejection({.path = "."}) == ErrorKind::UnsafePath);
}

TEST_CASE("cpio writer rejects values its header cannot hold") {
    constexpr std::uint64_t newcLimit = 0xFFFFFFFF;
    constexpr std::uint64_t odcSizeLimit = 077777777777;
    WriteOptions odc{.format = Format::Odc};

    CHECK(rejection({.path = "f", .size = newcLimit + 1}) == ErrorKind::LimitExceeded);
    CHECK(rejection({.path = "f", .uid = newcLimit + 1}) == ErrorKind::LimitExceeded);
    CHECK(rejection({.path = "f", .mtimeSeconds = -1}) == ErrorKind::LimitExceeded);
    CHECK(rejection({.path = "f", .size = odcSizeLimit + 1}, odc) == ErrorKind::LimitExceeded);
    CHECK(rejection({.path = "f", .gid = 01000000}, odc) == ErrorKind::LimitExceeded);

    Collector out;
    Writer newcWriter;
    CHECK(newcWriter.add({.path = "f", .size = newcLimit}, out));
    Writer odcWriter(odc);
    CHECK(odcWriter.add({.path = "f", .size = odcSizeLimit, .uid = 0777777}, out));
}

TEST_CASE("cpio writer enforces entry sizes and keeps sink failures") {
    Collector out;
    Writer writer;
    REQUIRE(writer.add({.path = "f", .size = 2}, out));
    CHECK_FALSE(writer.write(bytesOf("abc"), out));
    CHECK_FALSE(writer.add({.path = "g"}, out));
    CHECK_FALSE(writer.finish(out));

    REQUIRE(writer.write(bytesOf("ab"), out));
    REQUIRE(writer.finish(out));
    CHECK_FALSE(writer.add({.path = "g"}, out));

    auto broken = [](std::span<const std::byte>) -> Result<void> {
        return fail(ErrorKind::Io, "sink broke");
    };
    Writer failing;
    CHECK_FALSE(failing.add({.path = "f"}, broken));
    auto after = failing.finish(out);
    REQUIRE_FALSE(after);
    CHECK(after.error().kind == ErrorKind::Io);
}

TEST_CASE("cpio writer refuses kinds and link targets it cannot express") {
    CHECK(rejection({.path = "f", .kind = EntryKind::HardLink}) == ErrorKind::Unsupported);
    CHECK(rejection({.path = "f", .kind = EntryKind::Fifo}) == ErrorKind::Unsupported);
    CHECK(rejection({.path = "f", .kind = EntryKind::Symlink}) == ErrorKind::Malformed);
    CHECK(rejection({.path = "f", .linkTarget = "t"}) == ErrorKind::Malformed);
    CHECK(
        rejection({.path = "d", .size = 1, .kind = EntryKind::Directory}) == ErrorKind::Malformed
    );
}
