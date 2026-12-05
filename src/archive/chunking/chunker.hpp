#pragma once

#include "archive/chunking/cdc.hpp"
#include "archive/chunking/chunk.hpp"
#include "archive/writer/profile.hpp"
#include "base/error.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

namespace bale::archive {

struct ChunkingParams {
    ChunkPolicy policy = ChunkPolicy::Fixed;
    std::uint32_t chunkSize = defaultChunkSize;
    CdcParams cdc = defaultCdcParams;

    [[nodiscard]] std::uint32_t maxLength() const {
        return policy == ChunkPolicy::Cdc ? cdc.max : chunkSize;
    }

    [[nodiscard]] std::uint32_t minLength() const {
        return policy == ChunkPolicy::Cdc ? cdc.min : chunkSize;
    }
};

[[nodiscard]] Result<void> validateChunking(const ChunkingParams& params);

class ChunkCutter {
  public:
    explicit ChunkCutter(const ChunkingParams& params = {}) : params_(params), cdc_(params.cdc) {
    }

    [[nodiscard]] ChunkCut next(std::span<const std::byte> data);

    [[nodiscard]] std::uint32_t length() const {
        return length_;
    }

    void reset() {
        cdc_.reset();
        length_ = 0;
    }

  private:
    ChunkingParams params_;
    CdcSplitter cdc_;
    std::uint32_t length_ = 0;
};

}
