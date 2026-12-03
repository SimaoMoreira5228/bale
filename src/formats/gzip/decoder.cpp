#include "formats/gzip/decoder.hpp"

#include <algorithm>
#include <utility>

namespace bale::gzip {

namespace {

constexpr std::size_t outputSize = std::size_t{128} << 10;

}

Decoder::Decoder(Inflater inflater) : inflater_(std::move(inflater)), output_(outputSize) {
}

Result<Decoder> Decoder::create() {
    auto inflater = Inflater::create(DeflateWrapper::Gzip);
    if (!inflater) {
        return tl::unexpected<Error>(inflater.error());
    }
    return Decoder(std::move(*inflater));
}

Result<std::span<const std::byte>> Decoder::next(std::span<const std::byte>& input) {
    while (true) {
        if (memberEnded_) {
            if (input.empty()) {
                return std::span<const std::byte>{};
            }
            if (padding_ || input.front() == std::byte{0}) {
                const bool zero = std::ranges::all_of(input, [](std::byte value) {
                    return value == std::byte{0};
                });
                if (!zero) {
                    return fail(ErrorKind::Malformed, "trailing garbage after gzip member");
                }
                padding_ = true;
                input = {};
                return std::span<const std::byte>{};
            }

            auto reset = inflater_.reset();
            if (!reset) {
                return tl::unexpected<Error>(reset.error());
            }
            memberEnded_ = false;
        }

        auto step = inflater_.decompress(input, output_);
        if (!step) {
            return tl::unexpected<Error>(step.error());
        }
        input = input.subspan(step->consumed);
        memberEnded_ = step->finished;

        if (step->produced != 0) {
            return std::span<const std::byte>(output_).first(step->produced);
        }
        if (!step->finished && step->consumed == 0) {
            if (input.empty()) {
                return std::span<const std::byte>{};
            }
            return fail(ErrorKind::Malformed, "gzip decoder made no progress");
        }
    }
}

Result<void> Decoder::finish() const {
    if (!memberEnded_) {
        return fail(ErrorKind::Truncated, "gzip stream ends inside a member");
    }
    return {};
}

}
