#include "transfer/chunks/manifest.hpp"

#include <doctest/doctest.h>

#include <string>
#include <vector>

using namespace bale;
using namespace bale::transfer;

namespace {

ChunkKey keyOf(std::string_view text) {
    return archive::chunkKeyOf(std::as_bytes(std::span(text)));
}

ManifestEntry directory(std::string_view path) {
    return ManifestEntry{.path = path, .kind = EntryKind::Directory};
}

ManifestEntry file(std::string_view path, std::uint64_t size, std::uint32_t first = 0) {
    ManifestEntry entry{.path = path, .size = size};
    entry.firstChunk = first;
    entry.chunkCount = size == 0 ? 0 : 1;
    return entry;
}

Result<Manifest> roundTrip(
    const std::vector<ManifestEntry>& entries,
    const std::vector<ChunkKey>& chunks = {},
    const Limits& limits = {}
) {
    auto encoded = encodeManifest(ChunkingParams{}, entries, chunks);
    REQUIRE(encoded);
    return Manifest::decode(std::move(*encoded), limits);
}

ErrorKind rejection(
    const std::vector<ManifestEntry>& entries,
    const std::vector<ChunkKey>& chunks = {},
    const Limits& limits = {}
) {
    auto decoded = roundTrip(entries, chunks, limits);
    REQUIRE_FALSE(decoded);
    return decoded.error().kind;
}

}

TEST_CASE("a transfer manifest round-trips entries, totals and a domain-separated digest") {
    ManifestEntry link{.path = "d/link", .target = "../f", .kind = EntryKind::Symlink};
    ManifestEntry data = file("d/f", 5);
    data.mode = 0755;
    data.mtimeNanoseconds = -5;

    auto manifest = roundTrip({directory("d"), data, link}, {keyOf("hello")});
    REQUIRE(manifest);
    CHECK(manifest->totals().entries == 3);
    CHECK(manifest->totals().bytes == 5);
    CHECK(manifest->chunksOf(manifest->entries()[0]).empty());
    CHECK(manifest->chunksOf(manifest->entries()[1])[0] == keyOf("hello"));
    CHECK(manifest->entries()[1].mode == 0755);
    CHECK(manifest->entries()[1].mtimeNanoseconds == -5);
    CHECK(manifest->entries()[2].target == "../f");
    CHECK(manifest->digest() == Blake3::of(HashDomain::TransferManifest, manifest->encoded()));
    CHECK(manifest->digest() != Blake3::of(HashDomain::Manifest, manifest->encoded()));

    Manifest moved = std::move(*manifest);
    CHECK(moved.entries()[1].path == "d/f");
}

TEST_CASE("a transfer manifest rejects hostile paths and structure") {
    CHECK(rejection({file("../x", 0)}) == ErrorKind::UnsafePath);
    CHECK(rejection({file("/x", 0)}) == ErrorKind::UnsafePath);
    CHECK(rejection({file("a//b", 0)}) == ErrorKind::UnsafePath);
    CHECK(rejection({file("a\\b", 0)}) == ErrorKind::UnsafePath);
    CHECK(rejection({file("b", 0), file("a", 0)}) == ErrorKind::Malformed);
    CHECK(rejection({file("a", 0), file("a", 0)}) == ErrorKind::Malformed);
    CHECK(rejection({file("a/b", 0)}) == ErrorKind::Malformed);
    CHECK(rejection({file("a", 0), file("a/b", 0)}) == ErrorKind::Malformed);

    ManifestEntry link{.path = "a", .target = "/etc", .kind = EntryKind::Symlink};
    CHECK(rejection({link, file("a/passwd", 0)}) == ErrorKind::Malformed);
}

TEST_CASE("a transfer manifest rejects sizes that disagree with chunks and exceeded limits") {
    const std::vector<ChunkKey> one{keyOf("hello")};
    const std::vector<ChunkKey> two{keyOf("hello"), keyOf("hello")};
    CHECK(rejection({file("a", 6)}, one) == ErrorKind::Malformed);
    CHECK(rejection({file("a", 4)}, one) == ErrorKind::Malformed);

    ManifestEntry shortInner = file("a", 10);
    shortInner.chunkCount = 2;
    CHECK(rejection({shortInner}, two) == ErrorKind::Malformed);

    ChunkKey foreign = one[0];
    foreign.algorithm = archive::HashAlgorithm::EncryptedObject;
    CHECK(rejection({file("a", 5)}, {foreign}) == ErrorKind::Unsupported);

    Limits limits;
    limits.maxEntries = 1;
    CHECK(rejection({file("a", 0), file("b", 0)}, {}, limits) == ErrorKind::LimitExceeded);
    limits = Limits{};
    limits.maxEntryBytes = 4;
    CHECK(rejection({file("a", 5)}, one, limits) == ErrorKind::LimitExceeded);
    limits = Limits{};
    limits.maxTotalBytes = 9;
    CHECK(rejection({file("a", 5), file("b", 5, 1)}, two, limits) == ErrorKind::LimitExceeded);
}

TEST_CASE("a transfer manifest fails cleanly when truncated at any byte or extended") {
    auto manifest = roundTrip({file("a", 5)}, {keyOf("hello")});
    REQUIRE(manifest);
    std::vector<std::byte> good(manifest->encoded().begin(), manifest->encoded().end());

    for (std::size_t size = 0; size < good.size(); ++size) {
        std::vector<std::byte> cut(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(size));
        CHECK_FALSE(Manifest::decode(cut));
    }

    std::vector<std::byte> extended = good;
    extended.push_back(std::byte{(9 << 1) | 1});
    extended.push_back(std::byte{0});
    auto decoded = Manifest::decode(extended);
    REQUIRE_FALSE(decoded);
    CHECK(decoded.error().kind == ErrorKind::Unsupported);
}
