#pragma once

#include "base/error.hpp"
#include "io/file.hpp"
#include "transfer/chunks/message.hpp"
#include "transfer/chunks/want.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <vector>

namespace bale::transfer {

struct PartialState {
    std::string name;
    std::uint64_t size = 0;
    std::int64_t lastUsedSeconds = 0;
};

struct PrunedStates {
    std::uint64_t states = 0;
    std::uint64_t bytes = 0;
};

[[nodiscard]] Result<std::vector<PartialState>>
listPartialStates(const std::filesystem::path& directory);

[[nodiscard]] Result<PrunedStates>
prunePartialStates(const std::filesystem::path& directory, std::chrono::seconds minimumAge);

class ChunkStore {
  public:
    [[nodiscard]] static Result<ChunkStore>
    open(const std::filesystem::path& directory, const Manifest& manifest);

    [[nodiscard]] Result<bool> resume();

    [[nodiscard]] bool resumed() const {
        return scanned_ == end_;
    }

    [[nodiscard]] const ChunkCatalog& catalog() const {
        return catalog_;
    }

    [[nodiscard]] bool holds(std::uint32_t index) const {
        return slots_[index].offset != 0;
    }

    [[nodiscard]] std::uint64_t heldChunks() const {
        return heldChunks_;
    }

    [[nodiscard]] std::uint64_t heldBytes() const {
        return heldBytes_;
    }

    [[nodiscard]] Result<void> put(std::uint32_t index, const PackedChunk& chunk);

    [[nodiscard]] Result<PackedChunk> read(std::uint32_t index);

    void drop(std::uint32_t index);

    [[nodiscard]] Result<void> remove();

  private:
    struct Slot {
        std::uint64_t offset = 0;
        std::uint32_t storedSize = 0;
        CodecId codec = CodecId::Raw;
    };

    ChunkStore(std::filesystem::path path, File file, ChunkCatalog catalog);

    [[nodiscard]] Result<void> reset(const Blake3Digest& manifest);
    [[nodiscard]] Result<std::uint64_t> scanRecord();
    [[nodiscard]] Result<std::uint64_t> discardTail();
    void keep(std::uint32_t index, const Slot& slot);

    std::filesystem::path path_;
    File file_;
    ChunkCatalog catalog_;
    std::vector<Slot> slots_;
    std::vector<std::byte> buffer_;
    std::uint64_t scanned_ = 0;
    std::uint64_t end_ = 0;
    std::uint64_t heldBytes_ = 0;
    std::uint64_t heldChunks_ = 0;
};

}
