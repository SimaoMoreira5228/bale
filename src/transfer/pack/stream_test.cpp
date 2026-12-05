#include "transfer/pack/stream.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <string>
#include <vector>

using namespace bale;
using namespace bale::transfer;

namespace {

using Record = std::vector<std::byte>;

Record copyOf(const Result<std::span<const std::byte>>& record) {
    REQUIRE(record);
    return Record(record->begin(), record->end());
}

std::vector<Record> streamOf(const std::string& data, std::size_t piece) {
    StreamOptions options;
    options.chunking.chunkSize = 4096;
    options.compression.codec = CodecId::Raw;
    auto writer = StreamWriter::create(options);
    REQUIRE(writer);

    std::vector<Record> records;
    records.push_back(copyOf(writer->start()));
    records.push_back(copyOf(writer->addEntry(ManifestEntry{.path = "stdin"})));

    std::string sent;
    auto keep = [&](const StreamedChunk& chunk) {
        records.emplace_back(chunk.record.begin(), chunk.record.end());
        sent.append(
            reinterpret_cast<const char*>(chunk.chunk.bytes.data()),
            chunk.chunk.bytes.size()
        );
    };
    auto all = std::as_bytes(std::span(data));
    for (std::size_t at = 0; at < all.size(); at += piece) {
        auto rest = all.subspan(at, std::min(piece, all.size() - at));
        while (!rest.empty()) {
            auto chunk = writer->write(rest);
            REQUIRE(chunk);
            const auto& produced = *chunk;
            if (produced) {
                keep(*produced);
            }
        }
    }
    auto last = writer->flush();
    REQUIRE(last);
    const auto& finalChunk = *last;
    if (finalChunk) {
        keep(*finalChunk);
    }
    CHECK(sent == data);

    records.push_back(copyOf(writer->endFile()));
    records.push_back(copyOf(writer->finish()));
    return records;
}

bool accepted(const std::vector<Record>& records) {
    StreamReader reader;
    for (const auto& record : records) {
        if (!reader.accept(record)) {
            return false;
        }
    }
    return reader.finished();
}

}

TEST_CASE("a streamed manifest is validated record by record regardless of input slicing") {
    std::string data(6000, 'q');
    data[5000] = 'r';

    auto records = streamOf(data, 1000);
    REQUIRE(records.size() == 6);
    CHECK(records == streamOf(data, 6000));

    StreamReader reader;
    for (const auto& record : records) {
        REQUIRE(reader.accept(record));
    }
    CHECK(reader.finished());
    CHECK(reader.totals().entries == 1);
    CHECK(reader.totals().bytes == data.size());
}

TEST_CASE("a streamed manifest rejects dropped, repeated and reordered records") {
    const auto records = streamOf(std::string(6000, 'q'), 6000);
    REQUIRE(accepted(records));

    for (std::size_t index = 0; index < records.size(); ++index) {
        auto dropped = records;
        dropped.erase(dropped.begin() + static_cast<std::ptrdiff_t>(index));
        CHECK_FALSE(accepted(dropped));

        auto repeated = records;
        repeated.insert(repeated.begin() + static_cast<std::ptrdiff_t>(index), records[index]);
        CHECK_FALSE(accepted(repeated));
    }

    auto swapped = records;
    std::swap(swapped[2], swapped[3]);
    CHECK_FALSE(accepted(swapped));
}

TEST_CASE("a streamed manifest applies the listed manifest entry rules and limits") {
    auto writer = StreamWriter::create();
    REQUIRE(writer);
    REQUIRE(writer->start());
    CHECK_FALSE(writer->addEntry(ManifestEntry{.path = "../escape"}));
    CHECK_FALSE(writer->addEntry(ManifestEntry{.path = "missing/file"}));
    REQUIRE(writer->addEntry(ManifestEntry{.path = "d", .kind = EntryKind::Directory}));
    CHECK_FALSE(writer->addEntry(ManifestEntry{.path = "a"}));
    REQUIRE(writer->addEntry(ManifestEntry{.path = "d/f"}));
    CHECK_FALSE(writer->finish());

    Limits limits;
    limits.maxEntryBytes = 4096;
    StreamReader reader(limits);
    const auto records = streamOf(std::string(6000, 'q'), 6000);
    REQUIRE(reader.accept(records[0]));
    REQUIRE(reader.accept(records[1]));
    REQUIRE(reader.accept(records[2]));
    auto over = reader.accept(records[3]);
    REQUIRE_FALSE(over);
    CHECK(over.error().kind == ErrorKind::LimitExceeded);
}
