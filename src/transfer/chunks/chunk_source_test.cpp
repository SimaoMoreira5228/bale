#include "transfer/chunks/source.hpp"

#include "archive/chunking/codec.hpp"
#include "io/temp_file.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using namespace bale;
using namespace bale::transfer;

namespace fs = std::filesystem;

namespace {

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

void put(const fs::path& path, const std::string& contents) {
    std::ofstream(path, std::ios::binary) << contents;
}

const ManifestEntry& entryAt(const ChunkSource& source, std::string_view path) {
    auto entries = source.manifest().entries();
    auto found = std::ranges::find(entries, path, &ManifestEntry::path);
    REQUIRE(found != entries.end());
    return *found;
}

std::string restore(ChunkSource& source, std::string_view path) {
    archive::ChunkDecoder decoder;
    std::string out;
    std::vector<std::byte> message;
    for (const auto& key : source.manifest().chunksOf(entryAt(source, path))) {
        auto packed = source.read(key);
        REQUIRE(packed);

        REQUIRE(encodeChunkHeader(*packed, message));
        message.insert(message.end(), packed->bytes.begin(), packed->bytes.end());
        auto received = decodeChunkPayload(message);
        REQUIRE(received);

        std::vector<std::byte> plain(static_cast<std::size_t>(received->key.length));
        if (received->codec == CodecId::Raw) {
            std::ranges::copy(received->bytes, plain.begin());
        } else {
            REQUIRE(decoder.decode(received->codec, received->bytes, plain));
        }
        CHECK(archive::chunkKeyOf(plain) == key);
        out.append(reinterpret_cast<const char*>(plain.data()), plain.size());
    }
    return out;
}

}

TEST_CASE("a chunk source serves a tree and a loose file with every codec and policy") {
    bale::test::TempPath temp;
    const fs::path root = temp.path() / "tree";
    fs::create_directories(root / "sub");
    const std::string big = noise(9 * 1024 * 1024 + 123);
    const std::string text(300'000, 'a');
    put(root / "big", big);
    put(root / "sub" / "text", text);
    put(root / "empty", "");
    put(temp.path() / "loose", "loose");

    const std::vector<SourceInput> inputs{
        {.path = root, .name = "tree"},
        {.path = temp.path() / "loose", .name = "loose"},
    };

    for (auto policy : {archive::ChunkPolicy::Fixed, archive::ChunkPolicy::Cdc}) {
        for (auto codec : {CodecId::Raw, CodecId::Lz4, CodecId::Zstd}) {
            SourceOptions options;
            options.chunking.policy = policy;
            options.chunking.chunkSize = 65536;
            options.compression.codec = codec;
            options.compression.level = codec == CodecId::Zstd ? 3 : 0;
            options.workers = 4;
            auto source = ChunkSource::open(inputs, options);
            REQUIRE(source);

            CHECK(source->manifest().totals().entries == 6);
            CHECK(source->manifest().totals().bytes == big.size() + text.size() + 5);
            CHECK(restore(*source, "tree/big") == big);
            CHECK(restore(*source, "tree/sub/text") == text);
            CHECK(restore(*source, "loose") == "loose");
        }
    }

    SourceOptions single;
    single.workers = 1;
    SourceOptions parallel;
    parallel.workers = 8;
    auto first = ChunkSource::open(inputs, single);
    auto second = ChunkSource::open(inputs, parallel);
    REQUIRE(first);
    REQUIRE(second);
    CHECK(first->manifest().digest() == second->manifest().digest());
}

TEST_CASE("a chunk source refuses to serve a file that changed after hashing") {
    bale::test::TempPath temp;
    const fs::path root = temp.path() / "tree";
    fs::create_directories(root);
    put(root / "a", "original");
    put(root / "b", "shrinks!");
    put(root / "c", "vanishes");
    put(root / "d", "twin data");
    put(root / "e", "twin data");

    const std::vector<SourceInput> inputs{{.path = root, .name = ""}};
    auto source = ChunkSource::open(inputs);
    REQUIRE(source);
    auto keyOf = [&](std::string_view path) {
        return source->manifest().chunksOf(entryAt(*source, path))[0];
    };

    put(root / "a", "modified");
    put(root / "b", "x");
    fs::remove(root / "c");
    put(root / "d", "TWIN DATA");

    for (auto path : {"a", "b", "c"}) {
        auto read = source->read(keyOf(path));
        REQUIRE_FALSE(read);
        CHECK(read.error().kind == ErrorKind::Integrity);
    }
    CHECK(source->read(keyOf("e")));
}

TEST_CASE("a chunk source rejects inputs that collide") {
    bale::test::TempPath temp;
    fs::create_directories(temp.path());
    put(temp.path() / "f", "x");

    const std::vector<SourceInput> inputs{
        {.path = temp.path() / "f", .name = "same"},
        {.path = temp.path() / "f", .name = "same"},
    };
    auto source = ChunkSource::open(inputs);
    REQUIRE_FALSE(source);
    CHECK(source.error().kind == ErrorKind::Malformed);
}

#ifndef _WIN32

TEST_CASE("a chunk source sends symlinks as links and hard links as files") {
    bale::test::TempPath temp;
    const fs::path root = temp.path() / "tree";
    fs::create_directories(root);
    put(root / "a", "shared");
    fs::create_hard_link(root / "a", root / "b");
    fs::create_symlink("a", root / "c");

    const std::vector<SourceInput> inputs{{.path = root, .name = ""}};
    auto source = ChunkSource::open(inputs);
    REQUIRE(source);
    CHECK(entryAt(*source, "b").kind == EntryKind::Regular);
    CHECK(entryAt(*source, "b").size == 6);
    CHECK(entryAt(*source, "c").kind == EntryKind::Symlink);
    CHECK(entryAt(*source, "c").target == "a");
}

#endif
