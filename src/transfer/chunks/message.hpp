#pragma once

#include "archive/chunking/chunk.hpp"
#include "archive/chunking/codec.hpp"
#include "archive/writer/profile.hpp"
#include "base/error.hpp"
#include "format/record.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace bale::transfer {

struct PackedChunk {
    archive::ChunkKey key;
    CodecId codec = CodecId::Raw;
    std::span<const std::byte> bytes;
};

class ChunkPacker {
  public:
    [[nodiscard]] static Result<ChunkPacker>
    create(const archive::CompressionProfile& profile, std::uint32_t maxLength);

    [[nodiscard]] Result<PackedChunk>
    pack(const archive::ChunkKey& key, std::span<const std::byte> chunk);

  private:
    ChunkPacker(archive::ChunkEncoder encoder, std::uint32_t maxLength) :
        encoder_(std::move(encoder)), maxLength_(maxLength) {
    }

    archive::ChunkEncoder encoder_;
    std::uint32_t maxLength_;
};

class ChunkUnpacker {
  public:
    [[nodiscard]] Result<std::span<const std::byte>> unpack(const PackedChunk& chunk);

  private:
    archive::ChunkDecoder decoder_;
    std::vector<std::byte> buffer_;
};

[[nodiscard]] Result<void> encodeChunkHeader(const PackedChunk& chunk, std::vector<std::byte>& out);

[[nodiscard]] Result<PackedChunk> decodeChunkPayload(std::span<const std::byte> payload);

}
