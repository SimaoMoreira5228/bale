#include "formats/dvzip/writer.hpp"

#include <zlib-ng.h>

namespace bale::dvzip {

namespace {

constexpr int compressionLevel = 6;
constexpr std::byte zlibMethod{0x78};
constexpr std::byte zlibFlags{0x9C};
constexpr std::size_t zlibHeaderSize = 2;
constexpr std::size_t adlerSize = 4;

void storeBigEndian(std::byte* target, std::uint32_t value) {
    for (int index = 0; index < 4; ++index) {
        target[index] = static_cast<std::byte>(value >> (24 - 8 * index));
    }
}

}

Writer::Writer(DeflateEncoder encoder) :
    encoder_(std::move(encoder)), frame_(prefixSize + blockSize) {
    pending_.reserve(blockSize);
}

Result<Writer> Writer::create() {
    auto encoder = DeflateEncoder::create(compressionLevel);
    if (!encoder) {
        return tl::unexpected<Error>(encoder.error());
    }
    return Writer(std::move(*encoder));
}

Result<void> Writer::check() const {
    if (failure_) {
        return tl::unexpected<Error>(*failure_);
    }
    if (finished_) {
        return fail(ErrorKind::Malformed, "dvzip stream already finished");
    }
    return {};
}

Result<Writer::Block> Writer::encodeBlock(std::span<const std::byte> raw) {
    constexpr std::size_t overhead = zlibHeaderSize + adlerSize;
    auto frame = std::span(frame_);

    if (raw.size() > overhead + 1) {
        auto room = frame.subspan(prefixSize + zlibHeaderSize, raw.size() - overhead - 1);
        auto deflated = encoder_.compress(raw, room);
        if (deflated) {
            std::size_t length = overhead + *deflated;
            storeBigEndian(frame.data(), static_cast<std::uint32_t>(length));
            frame[prefixSize] = zlibMethod;
            frame[prefixSize + 1] = zlibFlags;

            auto adler = zng_adler32(
                1,
                reinterpret_cast<const std::uint8_t*>(raw.data()),
                static_cast<std::uint32_t>(raw.size())
            );
            storeBigEndian(
                frame.data() + prefixSize + zlibHeaderSize + *deflated,
                static_cast<std::uint32_t>(adler)
            );
            return Block{.frame = frame.first(prefixSize + length), .stored = {}};
        }
        if (deflated.error().kind != ErrorKind::LimitExceeded) {
            return tl::unexpected<Error>(deflated.error());
        }
    }

    storeBigEndian(frame.data(), storedFlag | static_cast<std::uint32_t>(raw.size()));
    return Block{.frame = frame.first(prefixSize), .stored = raw};
}

}
