#include "archive/reader/reader.hpp"
#include "archive/snapshot/manifest.hpp"
#include "archive/writer/writer.hpp"

#include "archive/archive_fixture.hpp"
#include "io/temp_file.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

using namespace bale;
using namespace bale::archive;
using bale::test::bytesOf;
using bale::test::contents;
using bale::test::newWriter;
using bale::test::TempPath;

namespace {

using Snapshot = std::map<std::string, std::string>;

Result<void> appendSnapshot(const std::filesystem::path& path, const Snapshot& snapshot) {
    auto file = File::openAppend(path);
    if (!file) {
        return tl::unexpected<Error>(file.error());
    }
    auto writer = Writer::append(std::move(*file));
    if (!writer) {
        return tl::unexpected<Error>(writer.error());
    }
    auto directory = writer->addDirectory("dir");
    if (!directory) {
        return directory;
    }
    for (const auto& [name, text] : snapshot) {
        auto added = writer->addBytes(name, bytesOf(text));
        if (!added) {
            return added;
        }
    }
    auto finished = writer->finish();
    if (!finished) {
        return tl::unexpected<Error>(finished.error());
    }
    return {};
}

bool matches(Reader& reader, const Snapshot& snapshot) {
    std::size_t files = 0;
    for (const auto& entry : reader.manifest().entries) {
        if (entry.kind == EntryKind::Directory) {
            continue;
        }
        auto expected = snapshot.find(std::string(entry.path));
        if (expected == snapshot.end() || contents(reader, entry) != expected->second) {
            return false;
        }
        ++files;
    }
    return files == snapshot.size();
}

}

TEST_CASE("a long chain of updates reads back every snapshot") {
    TempPath temp;
    Snapshot current{{"top.txt", "first"}, {"dir/a", "alpha"}, {"dir/b", "beta"}};
    std::vector<Snapshot> history;
    {
        auto writer = newWriter(temp.path());
        REQUIRE(writer.addDirectory("dir"));
        for (const auto& [name, text] : current) {
            REQUIRE(writer.addBytes(name, bytesOf(text)));
        }
        REQUIRE(writer.finish());
    }
    history.push_back(current);

    std::uint32_t seed = 12345;
    auto next = [&seed](std::uint32_t bound) {
        seed = seed * 1664525U + 1013904223U;
        return (seed >> 8) % bound;
    };

    std::uint32_t deepest = 0;
    bool reset = false;
    for (int round = 0; round < 45; ++round) {
        CAPTURE(round);
        switch (next(4)) {
        case 0:
            current["dir/n" + std::to_string(next(40))] = "new " + std::to_string(round);
            break;
        case 1:
            current["top.txt"] = "edited " + std::to_string(round);
            break;
        case 2:
            if (current.size() > 2) {
                current.erase(
                    std::next(current.begin(), next(static_cast<std::uint32_t>(current.size())))
                );
            }
            break;
        default:
            current["extra" + std::to_string(next(6))] = std::string(next(3000), 'x');
            break;
        }
        if (current == history.back()) {
            continue;
        }
        REQUIRE(appendSnapshot(temp.path(), current));
        history.push_back(current);

        auto input = File::openRead(temp.path());
        REQUIRE(input);
        auto reader = Reader::open(std::move(*input));
        REQUIRE(reader);
        CHECK(reader->commit().generation == history.size());
        CHECK(matches(*reader, current));
        CHECK(reader->deltaDepth() <= 16);
        reset = reset || (deepest > 0 && reader->deltaDepth() == 0);
        deepest = std::max(deepest, reader->deltaDepth());
    }
    CHECK(deepest >= 8);
    CHECK(reset);

    auto input = File::openRead(temp.path());
    REQUIRE(input);
    auto reader = Reader::open(std::move(*input));
    REQUIRE(reader);
    auto verified = reader->verify(VerifyMode::Content);
    REQUIRE(verified);
    for (std::size_t generation = 1; generation <= history.size(); ++generation) {
        CAPTURE(generation);
        REQUIRE(reader->selectGeneration(generation));
        CHECK(matches(*reader, history[generation - 1]));
    }
}

TEST_CASE("an update that only deletes a file records the removal") {
    TempPath temp;
    {
        auto writer = newWriter(temp.path());
        REQUIRE(writer.addDirectory("dir"));
        REQUIRE(writer.addBytes("dir/a", bytesOf("one")));
        REQUIRE(writer.addBytes("dir/b", bytesOf("two")));
        REQUIRE(writer.addBytes("keep", bytesOf("three")));
        REQUIRE(writer.finish());
    }
    REQUIRE(appendSnapshot(temp.path(), {{"dir/a", "one"}, {"keep", "three"}}));

    auto input = File::openRead(temp.path());
    REQUIRE(input);
    auto reader = Reader::open(std::move(*input));
    REQUIRE(reader);
    CHECK(reader->deltaDepth() == 1);
    CHECK(matches(*reader, {{"dir/a", "one"}, {"keep", "three"}}));
}

TEST_CASE("a manifest delta must fit its base") {
    auto file = [](std::string_view path) {
        return ManifestEntry{.path = path, .kind = EntryKind::Regular};
    };
    auto directory = [](std::string_view path) {
        return ManifestEntry{.path = path, .kind = EntryKind::Directory};
    };
    Manifest base;
    base.entries = {file("a"), directory("d"), file("d/x")};

    Manifest delta;
    delta.delta = true;
    Manifest merged;

    delta.entries = {file("b")};
    REQUIRE(applyManifestDelta(base, delta, {}, merged));
    CHECK(merged.entries.size() == 4);

    delta.removed = {"missing"};
    CHECK_FALSE(applyManifestDelta(base, delta, {}, merged));

    delta.entries = {file("a")};
    delta.removed = {"a"};
    CHECK_FALSE(applyManifestDelta(base, delta, {}, merged));

    delta.entries = {file("e/y")};
    delta.removed = {};
    CHECK_FALSE(applyManifestDelta(base, delta, {}, merged));

    delta.entries = {};
    delta.removed = {"d"};
    CHECK_FALSE(applyManifestDelta(base, delta, {}, merged));

    delta.removed = {"d", "d/x"};
    REQUIRE(applyManifestDelta(base, delta, {}, merged));
    CHECK(merged.entries.size() == 1);

    Manifest notDelta = base;
    CHECK_FALSE(applyManifestDelta(base, notDelta, {}, merged));
}
