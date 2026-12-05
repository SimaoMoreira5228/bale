#pragma once

#include "archive/chunking/chunk.hpp"
#include "archive/chunking/chunker.hpp"
#include "base/error.hpp"
#include "checksum/blake3.hpp"
#include "security/budget.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace bale::transfer {

using archive::ChunkingParams;
using archive::ChunkKey;

inline constexpr std::uint64_t wireVersion = 1;

enum class EntryKind : std::uint8_t {
    Regular = 1,
    Directory = 2,
    Symlink = 3,
};

struct ManifestEntry {
    std::string_view path{};
    std::string_view target{};
    std::uint64_t size = 0;
    std::optional<std::int64_t> mtimeNanoseconds{};
    std::optional<std::uint32_t> mode{};
    std::uint32_t firstChunk = 0;
    std::uint32_t chunkCount = 0;
    EntryKind kind = EntryKind::Regular;
};

struct ManifestTotals {
    std::uint64_t entries = 0;
    std::uint64_t bytes = 0;
};

class Manifest {
  public:
    [[nodiscard]] static Result<Manifest>
    decode(std::vector<std::byte> encoded, const Limits& limits = {});

    Manifest(const Manifest&) = delete;
    Manifest& operator=(const Manifest&) = delete;
    Manifest(Manifest&&) noexcept = default;
    Manifest& operator=(Manifest&&) noexcept = default;
    ~Manifest() = default;

    [[nodiscard]] std::span<const std::byte> encoded() const {
        return encoded_;
    }

    [[nodiscard]] const Blake3Digest& digest() const {
        return digest_;
    }

    [[nodiscard]] const ChunkingParams& chunking() const {
        return chunking_;
    }

    [[nodiscard]] std::span<const ManifestEntry> entries() const {
        return entries_;
    }

    [[nodiscard]] std::span<const ChunkKey> chunks() const {
        return chunks_;
    }

    [[nodiscard]] std::span<const ChunkKey> chunksOf(const ManifestEntry& entry) const {
        return chunks().subspan(entry.firstChunk, entry.chunkCount);
    }

    [[nodiscard]] const ManifestTotals& totals() const {
        return totals_;
    }

  private:
    Manifest() = default;

    std::vector<std::byte> encoded_;
    Blake3Digest digest_{};
    ChunkingParams chunking_;
    std::vector<ManifestEntry> entries_;
    std::vector<ChunkKey> chunks_;
    ManifestTotals totals_;
};

[[nodiscard]] Result<std::vector<std::byte>> encodeManifest(
    const ChunkingParams& chunking,
    std::span<const ManifestEntry> entries,
    std::span<const ChunkKey> chunks
);

}
