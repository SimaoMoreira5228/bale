#pragma once

#include "base/error.hpp"
#include "security/budget.hpp"
#include "transfer/chunks/manifest.hpp"
#include "transfer/chunks/message.hpp"
#include "transfer/receive/entry_codec.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace bale::transfer {

enum class RecordKind : std::uint8_t {
    Start = 1,
    Entry = 2,
    Chunk = 3,
    FileEnd = 4,
    End = 5,
};

struct StreamRecord {
    RecordKind kind = RecordKind::Start;
    ManifestEntry entry;
    ChunkKey chunk;
    std::uint64_t fileSize = 0;
};

class StreamReader {
  public:
    explicit StreamReader(const Limits& limits = {}) : rules_(limits) {
    }

    [[nodiscard]] Result<StreamRecord> accept(std::span<const std::byte> record);

    [[nodiscard]] const ChunkingParams& chunking() const {
        return chunking_;
    }

    [[nodiscard]] ManifestTotals totals() const {
        return rules_.totals();
    }

    [[nodiscard]] bool finished() const {
        return state_ == State::Finished;
    }

  private:
    enum class State : std::uint8_t {
        Expecting,
        Between,
        InFile,
        Finished,
    };

    EntryRules rules_;
    ChunkingParams chunking_;
    State state_ = State::Expecting;
    std::uint64_t fileSize_ = 0;
    std::uint64_t lastChunk_ = 0;
    std::string scratch_;
};

struct StreamOptions {
    ChunkingParams chunking;
    archive::CompressionProfile compression;
    Limits limits;
};

struct StreamedChunk {
    std::span<const std::byte> record;
    PackedChunk chunk;
};

class StreamWriter {
  public:
    [[nodiscard]] static Result<StreamWriter> create(const StreamOptions& options = {});

    [[nodiscard]] Result<std::span<const std::byte>> start();

    [[nodiscard]] Result<std::span<const std::byte>> addEntry(const ManifestEntry& entry);

    [[nodiscard]] Result<std::optional<StreamedChunk>> write(std::span<const std::byte>& data);

    [[nodiscard]] Result<std::optional<StreamedChunk>> flush();

    [[nodiscard]] Result<std::span<const std::byte>> endFile();

    [[nodiscard]] Result<std::span<const std::byte>> finish();

  private:
    StreamWriter(const StreamOptions& options, ChunkPacker packer);

    [[nodiscard]] Result<std::span<const std::byte>> emit(RecordKind kind);
    [[nodiscard]] Result<std::optional<StreamedChunk>> emitChunk(std::span<const std::byte> data);

    ChunkingParams chunking_;
    ChunkPacker packer_;
    StreamReader check_;
    archive::ChunkCutter cutter_;
    std::vector<std::byte> buffer_;
    std::vector<std::byte> record_;
    std::vector<std::byte> field_;
    std::uint64_t fileSize_ = 0;
    bool inFile_ = false;
};

}
