#include "format/tlv.hpp"
#include "fuzz/memory_file.hpp"
#include "transfer/chunks/manifest.hpp"
#include "transfer/chunks/message.hpp"
#include "transfer/pack/stream.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace {

bale::Limits fuzzLimits() {
    bale::Limits limits;
    limits.maxEntries = 4096;
    return limits;
}

void checkManifest(std::span<const std::byte> input) {
    auto manifest = bale::transfer::Manifest::decode({input.begin(), input.end()}, fuzzLimits());
    if (!manifest) {
        return;
    }

    auto encoded = bale::transfer::encodeManifest(
        manifest->chunking(),
        manifest->entries(),
        manifest->chunks()
    );
    if (!encoded) {
        __builtin_trap();
    }
    auto again = bale::transfer::Manifest::decode(std::move(*encoded), fuzzLimits());
    if (!again || again->entries().size() != manifest->entries().size() ||
        again->chunks().size() != manifest->chunks().size() ||
        again->totals().bytes != manifest->totals().bytes) {
        __builtin_trap();
    }
}

void checkStream(std::span<const std::byte> input) {
    bale::transfer::StreamReader reader(fuzzLimits());
    while (!input.empty()) {
        auto length = bale::decodeLeb128(input);
        if (!length || length->value > input.size() - length->size) {
            return;
        }
        auto size = static_cast<std::size_t>(length->value);
        if (!reader.accept(input.subspan(length->size, size))) {
            return;
        }
        input = input.subspan(length->size + size);
    }
}

void checkChunk(std::span<const std::byte> input) {
    auto chunk = bale::transfer::decodeChunkPayload(input);
    if (!chunk) {
        return;
    }

    std::vector<std::byte> header;
    if (!bale::transfer::encodeChunkHeader(*chunk, header)) {
        __builtin_trap();
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }

    auto input = bale::fuzz::bytesOf(data + 1, size - 1);
    switch (data[0] % 3) {
    case 0:
        checkManifest(input);
        break;
    case 1:
        checkStream(input);
        break;
    default:
        checkChunk(input);
        break;
    }
    return 0;
}
