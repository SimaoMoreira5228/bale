#pragma once

#include "format/tlv.hpp"
#include "transfer/chunks/manifest.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace bale::transfer {

enum class EntryForm : std::uint8_t {
    Listed,
    Streamed,
};

[[nodiscard]] Result<void>
encodeChunking(const ChunkingParams& chunking, std::vector<std::byte>& out);

[[nodiscard]] Result<ChunkingParams> decodeChunking(const TlvField& field);

[[nodiscard]] Result<void> encodeEntry(
    const ManifestEntry& entry,
    EntryForm form,
    std::span<const ChunkKey> chunks,
    std::vector<std::byte>& out
);

[[nodiscard]] Result<ManifestEntry> decodeEntry(
    std::span<const std::byte> data,
    std::uint64_t offset,
    EntryForm form,
    const ChunkingParams& chunking,
    const Limits& limits,
    std::string& scratch,
    std::vector<ChunkKey>& chunks
);

[[nodiscard]] Result<void> checkChunkKey(const ChunkKey& key, std::uint64_t offset);

[[nodiscard]] Result<void> checkChunkLength(
    const ChunkingParams& chunking,
    std::uint64_t length,
    bool last,
    std::uint64_t offset
);

class EntryRules {
  public:
    explicit EntryRules(const Limits& limits = {}) : budget_(limits) {
    }

    [[nodiscard]] Result<void> accept(const ManifestEntry& entry, std::uint64_t offset);

    [[nodiscard]] Result<void> chargeBytes(std::uint64_t count) {
        return budget_.chargeBytes(count);
    }

    [[nodiscard]] const Limits& limits() const {
        return budget_.limits();
    }

    [[nodiscard]] ManifestTotals totals() const {
        return ManifestTotals{.entries = budget_.entries(), .bytes = budget_.totalBytes()};
    }

  private:
    Budget budget_;
    std::string previous_;
    std::vector<std::string> directories_;
};

}
