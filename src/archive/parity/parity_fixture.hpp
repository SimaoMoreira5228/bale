#pragma once

#include "archive/encryption/encrypted.hpp"
#include "archive/parity/parity.hpp"
#include "archive/parity/repair.hpp"
#include "archive/parity/scan.hpp"
#include "archive/reader/reader.hpp"
#include "archive/writer/writer.hpp"
#include "format/envelope.hpp"
#include "format/record.hpp"
#include "io/file.hpp"

#include "archive/archive_fixture.hpp"
#include "archive/encryption/encrypted_fixture.hpp"
#include "io/temp_file.hpp"

#include <doctest/doctest.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <numeric>
#include <optional>
#include <utility>
#include <vector>

namespace bale::test::parity {

inline constexpr std::uint32_t shardBytes = 1024;
inline constexpr std::uint32_t chunkBytes = 4096;
inline constexpr std::uint64_t fullStripesPerGeneration = 6;
inline constexpr std::uint64_t scanPayloadCap = std::uint64_t{64} << 20;

struct Shape {
    std::uint32_t dataShards;
    std::uint32_t parityShards;

    [[nodiscard]] std::uint32_t totalShards() const {
        return dataShards + parityShards;
    }

    [[nodiscard]] std::uint64_t stripeBytes() const {
        return std::uint64_t{dataShards} * shardBytes;
    }
};

inline constexpr std::array<Shape, 3> shapes{Shape{4, 2}, Shape{10, 4}, Shape{17, 3}};

enum class RunKind : std::uint8_t {
    Data,
    Index,
    Manifest,
    Commit,
    Keyslot,
};

struct Region {
    std::uint64_t fileOffset = 0;
    std::uint64_t length = 0;
};

struct Run {
    Region region;
    RunKind kind = RunKind::Data;
    std::uint64_t streamStart = 0;
};

struct Generation {
    std::vector<Run> runs;
    std::uint64_t dataLength = 0;
    std::uint64_t streamLength = 0;
    std::map<std::uint64_t, std::vector<Region>> parityByStripe;

    [[nodiscard]] std::uint64_t fullDataStripes(Shape shape) const {
        return dataLength / shape.stripeBytes();
    }

    [[nodiscard]] std::uint64_t stripeCount(Shape shape) const {
        return (streamLength + shape.stripeBytes() - 1) / shape.stripeBytes();
    }

    [[nodiscard]] std::uint32_t liveDataShards(Shape shape, std::uint64_t stripe) const {
        std::uint64_t first = stripe * shape.stripeBytes();
        std::uint32_t live = 0;
        for (std::uint32_t shard = 0; shard < shape.dataShards; ++shard) {
            if (first + std::uint64_t{shard} * shardBytes < streamLength) {
                ++live;
            }
        }
        return live;
    }
};

struct Archive {
    std::filesystem::path path;
    Shape shape{};
    bool encrypted = false;
    std::optional<archive::RepairKeys> keys;
};

class Lcg {
  public:
    explicit Lcg(std::uint32_t seed) : state_(seed) {
    }

    std::uint32_t next(std::uint32_t bound) {
        state_ = state_ * 1664525 + 1013904223;
        return (state_ >> 16) % bound;
    }

  private:
    std::uint32_t state_;
};

inline std::vector<std::byte> noise(std::size_t size, std::uint32_t seed) {
    std::vector<std::byte> out(size);
    Lcg random(seed);
    for (auto& cell : out) {
        cell = static_cast<std::byte>(random.next(256));
    }
    return out;
}

inline std::vector<std::byte> readAll(const std::filesystem::path& path) {
    auto file = File::openRead(path);
    REQUIRE(file);
    auto size = file->size();
    REQUIRE(size);
    std::vector<std::byte> out(static_cast<std::size_t>(*size));
    REQUIRE(file->readExactAt(0, out));
    return out;
}

inline bool fileEquals(const std::filesystem::path& path, const std::vector<std::byte>& expected) {
    return readAll(path) == expected;
}

inline std::uint64_t fileSizeOf(const std::filesystem::path& path) {
    return std::filesystem::file_size(path);
}

inline archive::WriterOptions parityOptions(Shape shape, bool encrypted) {
    archive::WriterOptions options = fixedOptions(chunkBytes);
    options.workers = 1;
    options.compression.codec = CodecId::Raw;
    options.compression.level = 0;
    options.parity.enabled = true;
    options.parity.dataShards = shape.dataShards;
    options.parity.parityShards = shape.parityShards;
    options.parity.shardBytes = shardBytes;
    options.experimentalEncryption = encrypted;
    return options;
}

inline std::size_t blobSizeFor(Shape shape) {
    return static_cast<std::size_t>(fullStripesPerGeneration * shape.stripeBytes() + 500);
}

inline archive::RepairKeys collectRepairKeys(const std::filesystem::path& path) {
    auto file = File::openRead(path);
    REQUIRE(file);
    auto size = file->size();
    REQUIRE(size);

    auto unlock = testUnlock();
    auto found = archive::collectDataKeys(*file, *size, unlock, Limits{});
    REQUIRE(found);
    REQUIRE_FALSE(found->empty());

    std::array<std::byte, superblockSize> block{};
    REQUIRE(file->readExactAt(0, block));
    auto superblock = decodeSuperblock(block);
    REQUIRE(superblock);

    archive::RepairKeys keys;
    keys.byEpoch = std::move(*found);
    keys.archiveId = superblock->archiveId;
    return keys;
}

inline Archive writeFirstGeneration(const TempPath& temp, Shape shape, bool encrypted = false) {
    std::error_code ignored;
    std::filesystem::create_directories(temp.path(), ignored);

    Archive made;
    made.path = temp.path() / "recovery.bale";
    made.shape = shape;
    made.encrypted = encrypted;
    auto file = File::createNew(made.path);
    REQUIRE(file);
    auto options = parityOptions(shape, encrypted);
    auto writer = encrypted
        ? archive::Writer::createEncrypted(std::move(*file), options, testWriterSecrets())
        : archive::Writer::create(std::move(*file), options);
    REQUIRE(writer);
    REQUIRE(writer->addBytes("blob", noise(blobSizeFor(shape), 99)));
    REQUIRE(writer->finish());

    if (encrypted) {
        made.keys = collectRepairKeys(made.path);
    }
    return made;
}

inline void appendSecondGeneration(const Archive& archive) {
    auto file = File::openAppend(archive.path);
    REQUIRE(file);
    auto writer = archive::Writer::append(std::move(*file), parityOptions(archive.shape, false));
    REQUIRE(writer);
    REQUIRE(writer->addBytes("second", noise(blobSizeFor(archive.shape), 5)));
    REQUIRE(writer->finish());
}

inline Region parityBodyOf(
    File& file,
    const archive::ScannedRecord& record,
    Shape shape,
    std::uint64_t& stripe,
    std::uint32_t& shardIndex
) {
    std::vector<std::byte> bytes(static_cast<std::size_t>(record.length));
    REQUIRE(file.readExactAt(record.offset, bytes));

    RecordLimits limits{
        .maxPayloadLength = archive::maxParityRecordPayload,
        .maxDecodedLength = archive::maxParityRecordPayload,
    };
    auto decoded = decodeRecord(bytes, limits, record.offset);
    REQUIRE(decoded);
    auto header = archive::decodeParityRecord(decoded->payload, record.offset + recordPrefixSize);
    REQUIRE(header);

    stripe = header->stripeIndex;
    shardIndex = header->shardIndex;
    return Region{
        .fileOffset =
            record.offset + recordPrefixSize + archive::parityHeaderLength(shape.totalShards()),
        .length = header->shardBytes,
    };
}

inline Generation describeGeneration(
    const std::filesystem::path& path,
    std::uint64_t begin,
    std::uint64_t end,
    Shape shape
) {
    auto file = File::openRead(path);
    REQUIRE(file);
    auto scan = archive::scanGeneration(*file, begin, end - footerSize, scanPayloadCap);
    REQUIRE(scan);

    std::map<RunKind, std::vector<Region>> byKind;
    std::map<std::uint64_t, std::vector<std::pair<std::uint32_t, Region>>> parity;

    for (const archive::ScannedRecord& record : scan->records) {
        Region payload{
            .fileOffset = record.offset + recordPrefixSize,
            .length = record.length - recordFramingSize,
        };
        switch (record.type) {
        case RecordType::Data:
            byKind[RunKind::Data].push_back(payload);
            break;
        case RecordType::Index:
            byKind[RunKind::Index].push_back(payload);
            break;
        case RecordType::Manifest:
            byKind[RunKind::Manifest].push_back(payload);
            break;
        case RecordType::Commit:
            byKind[RunKind::Commit].push_back(payload);
            break;
        case RecordType::Extension:
            if (record.hasExtensionKind && record.extensionKind == archive::keyslotExtensionKind) {
                byKind[RunKind::Keyslot].push_back(payload);
            }
            break;
        case RecordType::Parity: {
            std::uint64_t stripe = 0;
            std::uint32_t shardIndex = 0;
            Region body = parityBodyOf(*file, record, shape, stripe, shardIndex);
            parity[stripe].emplace_back(shardIndex, body);
            break;
        }
        }
    }

    Generation generation;
    for (RunKind kind :
         {RunKind::Data, RunKind::Index, RunKind::Manifest, RunKind::Commit, RunKind::Keyslot}) {
        for (const Region& region : byKind[kind]) {
            generation.runs.push_back(
                Run{.region = region, .kind = kind, .streamStart = generation.streamLength}
            );
            generation.streamLength += region.length;
            if (kind == RunKind::Data) {
                generation.dataLength += region.length;
            }
        }
    }
    for (auto& [stripe, shards] : parity) {
        std::ranges::sort(shards, {}, &std::pair<std::uint32_t, Region>::first);
        for (const auto& shard : shards) {
            generation.parityByStripe[stripe].push_back(shard.second);
        }
    }
    return generation;
}

inline Generation firstGenerationOf(const Archive& archive) {
    return describeGeneration(
        archive.path,
        superblockSize,
        fileSizeOf(archive.path),
        archive.shape
    );
}

inline void
xorFileBytes(const std::filesystem::path& path, std::uint64_t offset, std::uint64_t length) {
    auto file = File::openReadWrite(path);
    REQUIRE(file);
    for (std::uint64_t position = offset; position < offset + length; ++position) {
        std::array<std::byte, 1> byte{};
        REQUIRE(file->readExactAt(position, byte));
        byte[0] ^= std::byte{0xA5};
        REQUIRE(file->writeAt(position, byte));
    }
    REQUIRE(file->sync());
}

inline void damageStreamRange(
    const std::filesystem::path& path,
    const Generation& generation,
    std::uint64_t streamOffset,
    std::uint64_t length
) {
    for (const Run& run : generation.runs) {
        std::uint64_t runEnd = run.streamStart + run.region.length;
        std::uint64_t from = std::max(streamOffset, run.streamStart);
        std::uint64_t to = std::min(streamOffset + length, runEnd);
        if (from < to) {
            xorFileBytes(path, run.region.fileOffset + (from - run.streamStart), to - from);
        }
    }
}

inline void damageShard(
    const std::filesystem::path& path,
    const Generation& generation,
    Shape shape,
    std::uint64_t stripe,
    std::uint32_t position
) {
    if (position < shape.dataShards) {
        std::uint64_t shardStart =
            stripe * shape.stripeBytes() + std::uint64_t{position} * shardBytes;
        damageStreamRange(path, generation, shardStart, shardBytes);
        return;
    }
    const auto& shards = generation.parityByStripe.at(stripe);
    REQUIRE(shards.size() == shape.parityShards);
    const Region& body = shards.at(position - shape.dataShards);
    xorFileBytes(path, body.fileOffset, body.length);
}

inline void damageStripe(
    const std::filesystem::path& path,
    const Generation& generation,
    Shape shape,
    std::uint64_t stripe,
    const std::vector<std::uint32_t>& positions
) {
    for (std::uint32_t position : positions) {
        damageShard(path, generation, shape, stripe, position);
    }
}

inline std::vector<std::uint32_t>
pickPositions(Lcg& random, std::uint32_t total, std::uint32_t count) {
    std::vector<std::uint32_t> all(total);
    std::iota(all.begin(), all.end(), 0);
    for (std::uint32_t index = 0; index < count; ++index) {
        std::uint32_t chosen = index + random.next(total - index);
        std::swap(all[index], all[chosen]);
    }
    all.resize(count);
    return all;
}

inline std::vector<std::uint32_t> pickLivePositions(
    Lcg& random,
    const Generation& generation,
    Shape shape,
    std::uint64_t stripe,
    std::uint32_t count
) {
    std::vector<std::uint32_t> candidates(generation.liveDataShards(shape, stripe));
    std::iota(candidates.begin(), candidates.end(), 0);
    for (std::uint32_t parity = 0; parity < shape.parityShards; ++parity) {
        candidates.push_back(shape.dataShards + parity);
    }
    std::vector<std::uint32_t> picked;
    auto total = static_cast<std::uint32_t>(candidates.size());
    for (std::uint32_t index : pickPositions(random, total, count)) {
        picked.push_back(candidates[index]);
    }
    return picked;
}

inline void damageAllStripes(
    const std::filesystem::path& path,
    const Generation& generation,
    Shape shape,
    Lcg& random,
    std::uint32_t maxCount
) {
    for (std::uint64_t stripe = 0; stripe < generation.stripeCount(shape); ++stripe) {
        std::uint32_t count = maxCount == 0 ? 0 : random.next(maxCount + 1);
        auto positions = pickLivePositions(random, generation, shape, stripe, count);
        damageStripe(path, generation, shape, stripe, positions);
    }
}

inline void damageEveryStripe(
    const std::filesystem::path& path,
    const Generation& generation,
    Shape shape,
    Lcg& random
) {
    for (std::uint64_t stripe = 0; stripe < generation.fullDataStripes(shape); ++stripe) {
        auto positions = pickPositions(random, shape.totalShards(), shape.parityShards);
        damageStripe(path, generation, shape, stripe, positions);
    }
}

inline archive::RepairOutcome repairFile(const Archive& archive) {
    auto file = File::openReadWrite(archive.path);
    REQUIRE(file);
    auto size = file->size();
    REQUIRE(size);

    std::array<std::byte, superblockSize> block{};
    REQUIRE(file->readExactAt(0, block));
    auto superblock = decodeSuperblock(block);
    REQUIRE(superblock);

    const archive::RepairKeys* keys = archive.keys ? &*archive.keys : nullptr;
    auto outcome = archive::repairParityGenerations(*file, *size, *superblock, Limits{}, keys);
    REQUIRE(outcome);
    return *outcome;
}

inline const archive::GenerationRepair&
generationOf(const archive::RepairOutcome& outcome, std::uint64_t number) {
    auto found =
        std::ranges::find(outcome.generations, number, &archive::GenerationRepair::generation);
    REQUIRE(found != outcome.generations.end());
    return *found;
}

inline void checkContentVerifies(const Archive& archive) {
    auto file = File::openRead(archive.path);
    REQUIRE(file);
    auto reader = archive.encrypted
        ? archive::Reader::openEncrypted(std::move(*file), archive::ReaderOptions{}, testUnlock())
        : archive::Reader::open(std::move(*file));
    CHECK(reader.has_value());
    if (!reader) {
        return;
    }
    CHECK(reader->verify(archive::VerifyMode::Content));
}

}
