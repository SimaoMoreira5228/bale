#pragma once

#include "base/error.hpp"
#include "codecs/decoders.hpp"

#include <cstddef>
#include <span>
#include <vector>

namespace bale::gzip {

class Decoder {
  public:
    [[nodiscard]] static Result<Decoder> create();

    // NOTE: consumes from input; an empty chunk means more input is needed. The chunk lives until
    // the next call.
    [[nodiscard]] Result<std::span<const std::byte>> next(std::span<const std::byte>& input);

    [[nodiscard]] Result<void> finish() const;

  private:
    explicit Decoder(Inflater inflater);

    Inflater inflater_;
    std::vector<std::byte> output_;
    bool memberEnded_ = false;
    bool padding_ = false;
};

}
