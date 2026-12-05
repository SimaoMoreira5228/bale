#pragma once

#include "base/error.hpp"
#include "extract/extractor.hpp"
#include "transfer/chunks/message.hpp"
#include "transfer/pack/stream.hpp"
#include "transfer/receive/entry_writer.hpp"

#include <cstddef>
#include <filesystem>
#include <optional>
#include <span>
#include <utility>

namespace bale::transfer {

class StreamReceiver {
  public:
    [[nodiscard]] static Result<StreamReceiver>
    open(const std::filesystem::path& destination, const ExtractPolicy& policy = {});

    [[nodiscard]] Result<void> accept(std::span<const std::byte> record);

    [[nodiscard]] Result<void> acceptChunk(std::span<const std::byte> payload);

    [[nodiscard]] bool awaitingChunk() const {
        return expected_.has_value();
    }

    [[nodiscard]] bool finished() const {
        return !failed_ && reader_.finished();
    }

    [[nodiscard]] ManifestTotals totals() const {
        return reader_.totals();
    }

    [[nodiscard]] const WriteProgress& progress() const {
        return writer_.progress();
    }

  private:
    StreamReceiver(EntryWriter writer, const Limits& limits) :
        reader_(limits), writer_(std::move(writer)) {
    }

    [[nodiscard]] Result<void> apply(std::span<const std::byte> record);
    [[nodiscard]] Result<void> applyChunk(std::span<const std::byte> payload);

    StreamReader reader_;
    EntryWriter writer_;
    ChunkUnpacker unpacker_;
    std::optional<ChunkKey> expected_;
    bool failed_ = false;
};

}
