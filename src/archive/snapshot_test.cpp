#include "archive/reader/reader.hpp"
#include "archive/writer/writer.hpp"

#include "archive/archive_fixture.hpp"
#include "io/temp_file.hpp"

#include <doctest/doctest.h>

#include <vector>

using namespace bale;
using namespace bale::archive;
using bale::test::bytesOf;
using bale::test::contents;
using bale::test::newWriter;
using bale::test::TempPath;

TEST_CASE("append writes a linked snapshot and reuses indexed chunks") {
    TempPath temp;
    {
        auto writer = newWriter(temp.path());
        REQUIRE(writer.addBytes("old", bytesOf("shared")));
        REQUIRE(writer.finish());
    }
    {
        auto tail = File::openAppend(temp.path());
        REQUIRE(tail);
        std::vector<std::byte> interrupted(127, std::byte{0xA5});
        REQUIRE(tail->append(interrupted));
    }

    auto file = File::openAppend(temp.path());
    REQUIRE(file);
    auto writer = Writer::append(std::move(*file));
    REQUIRE(writer);
    REQUIRE(writer->addBytes("new", bytesOf("shared")));
    auto summary = writer->finish();
    REQUIRE(summary);
    CHECK(summary->dataRecords == 1);
    CHECK(summary->chunkReferences == 1);

    auto input = File::openRead(temp.path());
    REQUIRE(input);
    auto reader = Reader::open(std::move(*input));
    REQUIRE(reader);
    CHECK(reader->commit().generation == 2);
    CHECK(reader->ignoredTrailingBytes() == 0);
    CHECK(reader->commit().previous != Blake3Digest{});
    REQUIRE(reader->manifest().entries.size() == 1);
    CHECK(reader->manifest().entries.front().path == "new");
    CHECK(contents(*reader, reader->manifest().entries.front()) == "shared");

    auto verified = reader->verify(VerifyMode::Content);
    REQUIRE(verified);
    CHECK(verified->chunksVerified == 1);
}

TEST_CASE("reader selects an older committed snapshot") {
    TempPath temp;
    {
        auto writer = newWriter(temp.path());
        REQUIRE(writer.addBytes("a.txt", bytesOf("first")));
        REQUIRE(writer.finish());
    }
    {
        auto file = File::openAppend(temp.path());
        REQUIRE(file);
        auto writer = Writer::append(std::move(*file));
        REQUIRE(writer);
        REQUIRE(writer->addBytes("a.txt", bytesOf("second")));
        REQUIRE(writer->finish());
    }

    auto input = File::openRead(temp.path());
    REQUIRE(input);
    auto reader = Reader::open(std::move(*input));
    REQUIRE(reader);
    CHECK(reader->commit().generation == 2);

    REQUIRE(reader->selectGeneration(1));
    CHECK(reader->commit().generation == 1);
    REQUIRE(reader->manifest().entries.size() == 1);
    CHECK(reader->manifest().entries.front().path == "a.txt");
    CHECK(contents(*reader, reader->manifest().entries.front()) == "first");
    auto verified = reader->verify(VerifyMode::Content);
    REQUIRE(verified);
    CHECK(verified->chunksVerified == 1);

    REQUIRE(reader->selectGeneration(2));
    CHECK(reader->commit().generation == 2);
    CHECK(contents(*reader, reader->manifest().entries.front()) == "second");

    auto missing = reader->selectGeneration(3);
    REQUIRE(!missing);
    CHECK(missing.error().kind == ErrorKind::Unsupported);
}

TEST_CASE("compaction keeps the current snapshot and drops obsolete chunks") {
    TempPath sourceTemp;
    TempPath compactedTemp;
    const auto& sourcePath = sourceTemp.path();
    const auto& compactedPath = compactedTemp.path();
    {
        auto writer = newWriter(sourcePath);
        REQUIRE(writer.addBytes("old", bytesOf("obsolete")));
        REQUIRE(writer.finish());
    }
    {
        auto file = File::openAppend(sourcePath);
        REQUIRE(file);
        WriterOptions options;
        options.comment = "snapshot comment";
        options.compression = profileFor(Preset::Small);
        auto writer = Writer::append(std::move(*file), options);
        REQUIRE(writer);
        REQUIRE(writer->addDirectory("dir", {.mtimeNanoseconds = 0, .mode = 0755}));
        REQUIRE(writer->addBytes("dir/kept", bytesOf("shared"), {.mode = 0640}));
        REQUIRE(writer->addBytes("copy", bytesOf("shared")));
        REQUIRE(writer->addHardLink("hard", "dir/kept"));
        REQUIRE(writer->addSymlink("link", "dir/kept"));
        REQUIRE(writer->finish());
    }

    auto sourceFile = File::openRead(sourcePath);
    REQUIRE(sourceFile);
    auto source = Reader::open(std::move(*sourceFile));
    REQUIRE(source);
    REQUIRE(source->commit().generation == 2);
    REQUIRE(source->index().size() == 2);

    auto output = File::createNew(compactedPath);
    REQUIRE(output);
    auto summary = Writer::compact(std::move(*output), *source);
    REQUIRE(summary);
    CHECK(summary->entries == 5);
    CHECK(summary->dataRecords == 1);
    CHECK(summary->chunkReferences == 2);

    auto compactedFile = File::openRead(compactedPath);
    REQUIRE(compactedFile);
    auto compacted = Reader::open(std::move(*compactedFile));
    REQUIRE(compacted);
    CHECK(compacted->commit().generation == 1);
    CHECK(compacted->superblock().archiveId == source->superblock().archiveId);
    CHECK(compacted->superblock().creationTimeNs == source->superblock().creationTimeNs);
    CHECK(compacted->manifest().comment == "snapshot comment");
    CHECK(compacted->manifest().writer.preset == static_cast<std::uint64_t>(Preset::Small));
    CHECK(compacted->manifest().writer.level == 19);
    CHECK(compacted->manifest().entries.size() == 5);
    CHECK(compacted->index().size() == 1);
    CHECK(compacted->manifest().entries[0].path == "copy");
    CHECK(compacted->manifest().entries[1].kind == EntryKind::Directory);
    CHECK(compacted->manifest().entries[1].mtimeNanoseconds == 0);
    CHECK(compacted->manifest().entries[2].path == "dir/kept");
    CHECK(compacted->manifest().entries[2].mode == 0640);
    CHECK(compacted->manifest().entries[3].kind == EntryKind::HardLink);
    CHECK(compacted->manifest().entries[3].target == "dir/kept");
    CHECK(compacted->manifest().entries[4].kind == EntryKind::Symlink);
    CHECK(compacted->manifest().entries[4].target == "dir/kept");
    CHECK(contents(*compacted, compacted->manifest().entries[0]) == "shared");
    CHECK(contents(*compacted, compacted->manifest().entries[2]) == "shared");
    CHECK(compacted->verify(VerifyMode::Content));

    CHECK(source->commit().generation == 2);
    CHECK(source->index().size() == 2);
}

TEST_CASE("an append that changes nothing leaves the archive untouched") {
    TempPath temp;
    {
        auto writer = newWriter(temp.path());
        REQUIRE(writer.addBytes("a.txt", bytesOf("same")));
        REQUIRE(writer.addBytes("b.txt", bytesOf("other")));
        REQUIRE(writer.finish());
    }
    auto before = bale::test::readAll(temp.path());

    auto repeat = [&](std::string_view second) {
        auto file = File::openAppend(temp.path());
        REQUIRE(file);
        auto writer = Writer::append(std::move(*file));
        REQUIRE(writer);
        REQUIRE(writer->addBytes("a.txt", bytesOf("same")));
        REQUIRE(writer->addBytes("b.txt", bytesOf(second)));
        auto summary = writer->finish();
        REQUIRE(summary);
        return *summary;
    };

    auto unchanged = repeat("other");
    CHECK(unchanged.unchanged);
    CHECK(bale::test::readAll(temp.path()) == before);

    auto changed = repeat("different");
    CHECK_FALSE(changed.unchanged);
    CHECK(bale::test::readAll(temp.path()).size() > before.size());

    auto input = File::openRead(temp.path());
    REQUIRE(input);
    auto reader = Reader::open(std::move(*input));
    REQUIRE(reader);
    CHECK(reader->commit().generation == 2);
}
