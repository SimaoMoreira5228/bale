#pragma once

#include "base/error.hpp"
#include "checksum/blake3.hpp"
#include "transfer/chunks/manifest.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace bale::transfer {

class ChunkCatalog {
  public:
    explicit ChunkCatalog(const Manifest& manifest);

    [[nodiscard]] std::span<const ChunkKey> keys() const {
        return keys_;
    }

    [[nodiscard]] std::optional<std::uint32_t> find(const ChunkKey& key) const;

  private:
    std::vector<ChunkKey> keys_;
    std::vector<std::uint32_t> sorted_;
};

[[nodiscard]] std::vector<std::byte>
encodeWant(const Blake3Digest& manifest, const std::vector<bool>& wanted);

[[nodiscard]] Result<std::vector<ChunkKey>>
decodeWant(std::span<const std::byte> encoded, const Manifest& manifest);

}
