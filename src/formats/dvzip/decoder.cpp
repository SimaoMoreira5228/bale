#include "formats/dvzip/decoder.hpp"

#include <algorithm>
#include <utility>

namespace bale::dvzip {

Decoder::Decoder(Inflater inflater) : inflater_(std::move(inflater)), output_(blockSize) {
}

Result<Decoder> Decoder::create() {
    auto inflater = Inflater::create(DeflateWrapper::Zlib);
    if (!inflater) {
        return tl::unexpected<Error>(inflater.error());
    }
    return Decoder(std::move(*inflater));
}

Result<void> Decoder::readPrefix(std::span<const std::byte>& input) {
    const std::size_t take = std::min(input.size(), prefix_.size() - prefixFilled_);
    std::ranges::copy(input.first(take), prefix_.data() + prefixFilled_);
    prefixFilled_ += take;
    input = input.subspan(take);
    if (prefixFilled_ < prefix_.size()) {
        return {};
    }
    prefixFilled_ = 0;

    std::uint32_t value = 0;
    for (std::byte byte : prefix_) {
        value = (value << 8) | static_cast<std::uint8_t>(byte);
    }
    const bool stored = (value & storedFlag) != 0;
    left_ = value & ~storedFlag;
    if (left_ > maxDecodedBlockSize) {
        return fail(ErrorKind::LimitExceeded, "dvzip block is too large");
    }
    if (stored) {
        state_ = State::Stored;
        return {};
    }

    if (left_ == 0) {
        return fail(ErrorKind::Malformed, "empty dvzip block");
    }
    auto reset = inflater_.reset();
    if (!reset) {
        return reset;
    }
    produced_ = 0;
    state_ = State::Deflated;
    return {};
}

Result<std::span<const std::byte>> Decoder::inflate(std::span<const std::byte>& input) {
    while (true) {
        const auto available = input.first(std::min(input.size(), left_));
        auto step = inflater_.decompress(available, output_);
        if (!step) {
            return tl::unexpected<Error>(step.error());
        }

        input = input.subspan(step->consumed);
        left_ -= step->consumed;
        produced_ += step->produced;
        if (produced_ > maxDecodedBlockSize) {
            return fail(ErrorKind::LimitExceeded, "dvzip block decodes to too much data");
        }

        if (step->finished) {
            if (left_ != 0) {
                return fail(ErrorKind::Malformed, "trailing data inside a dvzip block");
            }
            state_ = State::Prefix;
        }
        if (step->finished || step->produced != 0) {
            return std::span<const std::byte>(output_).first(step->produced);
        }
        if (step->consumed == 0) {
            if (available.empty() && left_ != 0) {
                return std::span<const std::byte>{};
            }
            return fail(ErrorKind::Malformed, "dvzip block ends before its data");
        }
    }
}

Result<std::span<const std::byte>> Decoder::next(std::span<const std::byte>& input) {
    while (true) {
        switch (state_) {
        case State::Prefix: {
            if (input.empty()) {
                return std::span<const std::byte>{};
            }
            auto read = readPrefix(input);
            if (!read) {
                return tl::unexpected<Error>(read.error());
            }
            break;
        }
        case State::Stored: {
            if (left_ == 0) {
                state_ = State::Prefix;
                break;
            }
            const auto chunk = input.first(std::min(input.size(), left_));
            input = input.subspan(chunk.size());
            left_ -= chunk.size();
            return chunk;
        }
        case State::Deflated: {
            auto chunk = inflate(input);
            if (!chunk || !chunk->empty() || state_ == State::Deflated) {
                return chunk;
            }
            break;
        }
        }
    }
}

Result<void> Decoder::finish() const {
    const bool boundary =
        (state_ == State::Prefix && prefixFilled_ == 0) || (state_ == State::Stored && left_ == 0);
    if (!boundary) {
        return fail(ErrorKind::Truncated, "dvzip stream ends inside a block");
    }
    return {};
}

}
