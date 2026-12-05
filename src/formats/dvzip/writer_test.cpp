#include "formats/dvzip/writer.hpp"

#include <doctest/doctest.h>
#include <zlib-ng.h>

#include <vector>

using namespace bale;

namespace {

using Bytes = std::vector<std::byte>;

struct Decoded {
    Bytes data;
    std::vector<bool> stored;
};

Decoded decode(const Bytes& stream) {
    Decoded decoded;
    std::size_t at = 0;
    while (at < stream.size()) {
        REQUIRE(stream.size() - at >= dvzip::prefixSize);
        std::uint32_t prefix = 0;
        for (std::size_t index = 0; index < dvzip::prefixSize; ++index) {
            prefix = (prefix << 8) | std::to_integer<std::uint32_t>(stream[at++]);
        }

        bool stored = (prefix & dvzip::storedFlag) != 0;
        std::size_t length = prefix & ~dvzip::storedFlag;
        REQUIRE(length > 0);
        REQUIRE(length <= stream.size() - at);
        decoded.stored.push_back(stored);

        if (stored) {
            auto begin = stream.begin() + static_cast<std::ptrdiff_t>(at);
            decoded.data
                .insert(decoded.data.end(), begin, begin + static_cast<std::ptrdiff_t>(length));
        } else {
            Bytes block(dvzip::blockSize);
            std::size_t produced = block.size();
            std::size_t consumed = length;
            int status = zng_uncompress2(
                reinterpret_cast<std::uint8_t*>(block.data()),
                &produced,
                reinterpret_cast<const std::uint8_t*>(stream.data() + at),
                &consumed
            );
            REQUIRE(status == Z_OK);
            CHECK(consumed == length);
            decoded.data.insert(
                decoded.data.end(),
                block.begin(),
                block.begin() + static_cast<std::ptrdiff_t>(produced)
            );
        }
        at += length;
    }
    return decoded;
}

Bytes encode(const Bytes& input, std::size_t step) {
    auto writer = dvzip::Writer::create();
    REQUIRE(writer);

    Bytes out;
    auto sink = [&](std::span<const std::byte> chunk) -> Result<void> {
        out.insert(out.end(), chunk.begin(), chunk.end());
        return {};
    };
    for (std::size_t at = 0; at < input.size(); at += step) {
        auto part = std::span(input).subspan(at, std::min(step, input.size() - at));
        REQUIRE(writer->write(part, sink));
    }
    REQUIRE(writer->finish(sink));
    CHECK_FALSE(writer->write(input, sink));
    return out;
}

Bytes noise(std::size_t size) {
    std::uint32_t state = 7;
    Bytes bytes(size);
    for (auto& byte : bytes) {
        state = state * 1664525 + 1013904223;
        byte = static_cast<std::byte>(state >> 24);
    }
    return bytes;
}

}

TEST_CASE("dvzip stores incompressible blocks and deflates the rest") {
    Bytes input(dvzip::blockSize, std::byte{'a'});
    auto random = noise(dvzip::blockSize);
    input.insert(input.end(), random.begin(), random.end());
    input.insert(input.end(), 100, std::byte{'z'});

    auto stream = encode(input, input.size());
    auto decoded = decode(stream);
    CHECK(decoded.data == input);
    CHECK(decoded.stored == std::vector<bool>{false, true, false});

    CHECK(stream[4] == std::byte{0x78});
    CHECK(stream[5] == std::byte{0x9C});
    CHECK(encode(input, 4093) == stream);
}

TEST_CASE("dvzip frames empty and tiny inputs") {
    CHECK(encode({}, 1).empty());

    Bytes one{std::byte{'x'}};
    CHECK(encode(one, 1) == Bytes{std::byte{0x80}, {}, {}, std::byte{1}, std::byte{'x'}});
}

TEST_CASE("dvzip keeps a sink failure") {
    auto writer = dvzip::Writer::create();
    REQUIRE(writer);

    auto broken = [](std::span<const std::byte>) -> Result<void> {
        return fail(ErrorKind::Io, "sink broke");
    };
    CHECK_FALSE(writer->write(noise(dvzip::blockSize), broken));

    auto working = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };
    auto finished = writer->finish(working);
    REQUIRE_FALSE(finished);
    CHECK(finished.error().kind == ErrorKind::Io);
}
