#include "archive/chunking/chunker.hpp"

#include <algorithm>

namespace bale::archive {

Result<void> validateChunking(const ChunkingParams& params) {
    if (params.policy == ChunkPolicy::Cdc) {
        return validateCdcParams(params.cdc);
    }
    if (params.policy != ChunkPolicy::Fixed) {
        return fail(ErrorKind::Unsupported, "unknown chunk policy");
    }
    if (params.chunkSize < minChunkSize || params.chunkSize > maxChunkSize) {
        return fail(ErrorKind::LimitExceeded, "chunk size outside the supported range");
    }
    return {};
}

ChunkCut ChunkCutter::next(std::span<const std::byte> data) {
    ChunkCut cut;
    if (params_.policy == ChunkPolicy::Cdc) {
        cut = cdc_.scan(data);
    } else {
        cut.size = std::min<std::size_t>(data.size(), params_.chunkSize - length_);
        cut.complete = length_ + cut.size == params_.chunkSize;
    }

    length_ = cut.complete ? 0 : length_ + static_cast<std::uint32_t>(cut.size);
    return cut;
}

}
