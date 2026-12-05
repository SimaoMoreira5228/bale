#include "transfer/pack/pack.hpp"

#include "formats/gzip/stream.hpp"
#include "formats/zip/reader.hpp"
#include "io/temp_file.hpp"

#include <doctest/doctest.h>
#include <zlib-ng.h>

#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <vector>

using namespace bale;
using namespace bale::transfer;

namespace fs = std::filesystem;

namespace {

using Files = std::map<std::string, std::string>;

std::string noise(std::size_t length) {
    std::string out(length, '\0');
    std::uint32_t value = 2463534242;
    for (char& byte : out) {
        value ^= value << 13;
        value ^= value >> 17;
        value ^= value << 5;
        byte = static_cast<char>(value & 0xFF);
    }
    return out;
}

void makeTree(const fs::path& root) {
    fs::create_directories(root / "sub");
    std::ofstream(root / "big.bin", std::ios::binary) << noise(std::size_t{10} << 20);
    std::ofstream(root / "sub" / "text.txt", std::ios::binary) << std::string(100'000, 'a');
    std::ofstream(root / "sub" / "empty", std::ios::binary);
}

const Files& expectedFiles() {
    static const Files files{
        {"big.bin", noise(std::size_t{10} << 20)},
        {"sub/empty", ""},
        {"sub/text.txt", std::string(100'000, 'a')},
    };
    return files;
}

void drive(Pack& pack) {
    while (true) {
        auto done = pack.step();
        REQUIRE(done);
        if (*done) {
            break;
        }
    }
    CHECK(pack.progress().bytes == pack.progress().totalBytes);
}

std::size_t octal(std::string_view text) {
    std::size_t value = 0;
    for (char digit : text) {
        value = value * 8 + static_cast<std::size_t>(digit - '0');
    }
    return value;
}

Files parseOdc(std::string_view data) {
    constexpr std::size_t headerSize = 76;
    Files files;
    while (data.size() >= headerSize) {
        REQUIRE(data.substr(0, 6) == "070707");
        bool regular = octal(data.substr(18, 6)) >> 12 == 010;
        std::size_t nameSize = octal(data.substr(59, 6));
        std::size_t size = octal(data.substr(65, 11));
        std::string name(data.substr(headerSize, nameSize - 1));
        if (name == "TRAILER!!!") {
            return files;
        }

        REQUIRE(name.starts_with("./"));
        if (regular) {
            files.emplace(name.substr(2), data.substr(headerSize + nameSize, size));
        }
        data.remove_prefix(headerSize + nameSize + size);
    }
    FAIL("cpio trailer is missing");
    return files;
}

std::string ungzip(const std::string& compressed) {
    test::TempFile file(std::as_bytes(std::span(compressed)));
    REQUIRE(file.ok());
    auto opened = file.open();
    REQUIRE(opened);
    auto stream = gzip::Stream::open(std::move(*opened));
    REQUIRE(stream);

    std::string out;
    std::vector<std::byte> buffer(std::size_t{64} << 10);
    while (true) {
        auto count = stream->read(buffer);
        REQUIRE(count);
        if (*count == 0) {
            return out;
        }
        out.append(reinterpret_cast<const char*>(buffer.data()), *count);
    }
}

std::string undvzip(const std::string& stream) {
    std::string out;
    std::vector<std::uint8_t> block(std::size_t{128} << 10);
    std::size_t at = 0;
    while (at < stream.size()) {
        std::uint32_t prefix = 0;
        for (int index = 0; index < 4; ++index) {
            prefix = (prefix << 8) | static_cast<std::uint8_t>(stream[at++]);
        }
        std::size_t length = prefix & 0x7FFFFFFF;
        REQUIRE(length <= stream.size() - at);

        if ((prefix & 0x80000000) != 0) {
            out.append(stream, at, length);
        } else {
            std::size_t produced = block.size();
            std::size_t consumed = length;
            auto source = reinterpret_cast<const std::uint8_t*>(stream.data() + at);
            REQUIRE(zng_uncompress2(block.data(), &produced, source, &consumed) == Z_OK);
            out.append(reinterpret_cast<const char*>(block.data()), produced);
        }
        at += length;
    }
    return out;
}

}

TEST_CASE("a packed ZIP holds the folder contents and an unfinished one is removed") {
    test::TempPath temp;
    makeTree(temp.path() / "tree");
    std::vector<SourceInput> inputs{{temp.path() / "tree", ""}};
    auto output = temp.path() / "out.zip";

    {
        auto abandoned = Pack::zip(inputs, output);
        REQUIRE(abandoned);
        REQUIRE(abandoned->step());
        CHECK(abandoned->progress().listed);
        CHECK(fs::exists(output));
    }
    CHECK_FALSE(fs::exists(output));

    auto pack = Pack::zip(inputs, output);
    REQUIRE(pack);
    drive(*pack);
    CHECK(pack->progress().totalFiles == 3);
    CHECK(pack->progress().outputBytes == fs::file_size(output));

    auto clash = Pack::zip(inputs, output);
    REQUIRE_FALSE(clash);
    CHECK(clash.error().kind == ErrorKind::AlreadyExists);
    CHECK(fs::exists(output));

    auto file = File::openRead(output);
    REQUIRE(file);
    auto reader = zip::Reader::open(std::move(*file));
    REQUIRE(reader);
    Files found;
    std::vector<std::byte> scratch(std::size_t{256} << 10);
    auto cursor = reader->entries();
    zip::Entry entry;
    std::string name;
    while (true) {
        auto more = cursor.next(entry);
        REQUIRE(more);
        if (!*more) {
            break;
        }
        auto decoded = zip::nameAsUtf8(entry, name);
        REQUIRE(decoded);
        if (decoded->ends_with('/')) {
            continue;
        }

        std::string& contents = found[std::string(*decoded)];
        auto sink = [&contents](std::span<const std::byte> data) -> Result<void> {
            contents.append(reinterpret_cast<const char*>(data.data()), data.size());
            return {};
        };
        REQUIRE(reader->streamEntry(entry, scratch, sink));
    }
    CHECK(found == expectedFiles());
}

TEST_CASE("a large tree is listed over several steps without packing the output into itself") {
    test::TempPath temp;
    auto root = temp.path() / "tree";
    fs::create_directories(root);
    for (int index = 0; index < 1200; ++index) {
        std::ofstream(root / std::to_string(index)) << index;
    }
    std::vector<SourceInput> inputs{{root, ""}};

    auto pack = Pack::zip(inputs, root / "out.zip");
    REQUIRE(pack);
    REQUIRE(pack->step());
    CHECK_FALSE(pack->progress().listed);
    CHECK(pack->progress().totalEntries > 0);
    CHECK(pack->progress().totalEntries < 1200);
    drive(*pack);
    CHECK(pack->progress().totalEntries == 1200);
    REQUIRE(pack->skipped().size() == 1);
    CHECK(pack->skipped()[0].path == "out.zip");
}

TEST_CASE("packed cpio decodes from both compressions") {
    test::TempPath temp;
    makeTree(temp.path() / "tree");
    std::vector<SourceInput> inputs{{temp.path() / "tree", ""}};

    for (auto compression : {PackCompression::Gzip, PackCompression::Dvzip}) {
        std::string stream;
        auto sink = [&stream](std::span<const std::byte> data) {
            stream.append(reinterpret_cast<const char*>(data.data()), data.size());
            return 0;
        };
        auto pack = Pack::cpio(inputs, compression, sink);
        REQUIRE(pack);
        drive(*pack);
        CHECK(pack->progress().outputBytes == stream.size());

        auto plain = compression == PackCompression::Gzip ? ungzip(stream) : undvzip(stream);
        CHECK(parseOdc(plain) == expectedFiles());
    }
}

TEST_CASE("a refusing sink fails the pack for good") {
    test::TempPath temp;
    makeTree(temp.path() / "tree");
    std::vector<SourceInput> inputs{{temp.path() / "tree", ""}};

    int calls = 0;
    auto pack = Pack::cpio(inputs, PackCompression::Dvzip, [&calls](auto) {
        ++calls;
        return 7;
    });
    REQUIRE(pack);
    REQUIRE(pack->step());
    auto first = pack->step();
    REQUIRE_FALSE(first);
    CHECK(first.error().systemCode == 7);
    CHECK_FALSE(pack->step());
    CHECK(calls == 1);
}
