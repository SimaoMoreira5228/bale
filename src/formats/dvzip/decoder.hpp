#pragma once

#include "base/error.hpp"
#include "codecs/decoders.hpp"
#include "formats/dvzip/writer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace bale::dvzip {

// SECURITY: senders use 128 KiB blocks; no block may be longer or decode to more than this.
inline constexpr std::size_t maxDecodedBlockSize = std::size_t{16} << 20;

class Decoder {
  public:
    [[nodiscard]] static Result<Decoder> create();

    // NOTE: consumes from input; an empty chunk means more input is needed. The chunk borrows the
    // decoder or the input and lives until the next call.
    [[nodiscard]] Result<std::span<const std::byte>> next(std::span<const std::byte>& input);

    [[nodiscard]] Result<void> finish() const;

  private:
    enum class State : std::uint8_t {
        Prefix,
        Stored,
        Deflated,
    };

    explicit Decoder(Inflater inflater);

    [[nodiscard]] Result<void> readPrefix(std::span<const std::byte>& input);
    [[nodiscard]] Result<std::span<const std::byte>> inflate(std::span<const std::byte>& input);

    Inflater inflater_;
    std::vector<std::byte> output_;
    std::array<std::byte, prefixSize> prefix_{};
    std::size_t prefixFilled_ = 0;
    std::size_t left_ = 0;
    std::size_t produced_ = 0;
    State state_ = State::Prefix;
};

}
