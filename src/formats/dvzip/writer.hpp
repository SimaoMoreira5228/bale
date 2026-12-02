#pragma once

#include "base/error.hpp"
#include "codecs/encoders.hpp"
#include "io/chunk_sink.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace bale::dvzip {

// NOTE: Apple's undocumented application/x-dvzip. Each block is a big-endian u32 length and a
// complete zlib stream, or, with the top bit set, that many stored bytes. iOS sends 128 KiB blocks.
inline constexpr std::size_t blockSize = std::size_t{128} * 1024;
inline constexpr std::size_t prefixSize = 4;
inline constexpr std::uint32_t storedFlag = 0x80000000;

class Writer {
  public:
    [[nodiscard]] static Result<Writer> create();

    template <ChunkSink Sink>
    [[nodiscard]] Result<void> write(std::span<const std::byte> data, Sink&& sink) {
        auto usable = check();
        if (!usable) {
            return usable;
        }

        while (!data.empty()) {
            auto take = std::min(data.size(), blockSize - pending_.size());
            auto head = data.first(take);
            data = data.subspan(take);

            if (pending_.empty() && head.size() == blockSize) {
                auto sent = emitBlock(head, sink);
                if (!sent) {
                    return sent;
                }
                continue;
            }

            pending_.insert(pending_.end(), head.begin(), head.end());
            if (pending_.size() < blockSize) {
                continue;
            }

            auto sent = emitBlock(pending_, sink);
            if (!sent) {
                return sent;
            }
            pending_.clear();
        }
        return {};
    }

    template <ChunkSink Sink> [[nodiscard]] Result<void> finish(Sink&& sink) {
        auto usable = check();
        if (!usable) {
            return usable;
        }

        if (!pending_.empty()) {
            auto sent = emitBlock(pending_, sink);
            if (!sent) {
                return sent;
            }
            pending_.clear();
        }
        finished_ = true;
        return {};
    }

  private:
    struct Block {
        std::span<const std::byte> frame;
        std::span<const std::byte> stored;
    };

    explicit Writer(DeflateEncoder encoder);

    template <ChunkSink Sink>
    [[nodiscard]] Result<void> emitBlock(std::span<const std::byte> raw, Sink& sink) {
        auto block = encodeBlock(raw);
        if (!block) {
            failure_ = block.error();
            return tl::unexpected<Error>(block.error());
        }

        auto sent = sink(block->frame);
        if (sent && !block->stored.empty()) {
            sent = sink(block->stored);
        }
        if (!sent) {
            failure_ = sent.error();
        }
        return sent;
    }

    [[nodiscard]] Result<void> check() const;
    [[nodiscard]] Result<Block> encodeBlock(std::span<const std::byte> raw);

    DeflateEncoder encoder_;
    std::vector<std::byte> pending_;
    std::vector<std::byte> frame_;
    std::optional<Error> failure_;
    bool finished_ = false;
};

}
