#include "archive/chunking/chunk.hpp"
#include "base/endian.hpp"
#include "checksum/crc.hpp"
#include "fuzz/memory_file.hpp"
#include "io/temp_file.hpp"
#include "transfer/chunks/want.hpp"
#include "transfer/receive/receiver.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <span>
#include <string_view>
#include <vector>

namespace {

namespace fs = std::filesystem;
namespace transfer = bale::transfer;

constexpr std::size_t fileHeaderSize = 40;
constexpr std::size_t recordHeaderSize = 52;

std::span<const std::byte> textBytes(std::string_view text) {
    return std::as_bytes(std::span(text.data(), text.size()));
}

const std::array<transfer::ChunkKey, 3>& knownKeys() {
    static const std::array<transfer::ChunkKey, 3> keys{
        bale::archive::chunkKeyOf(textBytes(std::string_view("first chunk of the fuzz file"))),
        bale::archive::chunkKeyOf(textBytes(std::string_view("second"))),
        bale::archive::chunkKeyOf(textBytes(std::string_view("third chunk"))),
    };
    return keys;
}

transfer::Manifest makeManifest() {
    std::vector<transfer::ChunkKey> chunks;
    std::vector<transfer::ManifestEntry> entries;
    constexpr std::array<std::string_view, 3> names{"a", "b", "c"};
    for (std::size_t index = 0; index < names.size(); ++index) {
        const auto& key = knownKeys()[index];
        entries.push_back({
            .path = names[index],
            .size = key.length,
            .firstChunk = static_cast<std::uint32_t>(index),
            .chunkCount = 1,
        });
        chunks.push_back(key);
    }

    auto encoded = transfer::encodeManifest({}, entries, chunks);
    if (!encoded) {
        __builtin_trap();
    }
    auto manifest = transfer::Manifest::decode(std::move(*encoded));
    if (!manifest) {
        __builtin_trap();
    }
    return std::move(*manifest);
}

// NOTE: without valid checksums and digests, mutations never get past the first record header.
void repairRecords(std::span<std::byte> records) {
    while (records.size() >= recordHeaderSize) {
        auto header = records.first(recordHeaderSize);
        auto selector = std::to_integer<std::size_t>(header[12]);
        if (selector < knownKeys().size()) {
            std::ranges::copy(knownKeys()[selector].digest, header.begin() + 12);
        }

        auto stored = bale::loadLe<std::uint32_t>(header.data());
        bool fits = stored <= records.size() - recordHeaderSize;
        if (fits) {
            auto body = records.subspan(recordHeaderSize, stored);
            bale::storeLe(header.data() + 44, bale::Crc32c::of(body));
        }
        bale::storeLe(header.data() + 48, bale::Crc32c::of(header.first(48)));
        if (!fits) {
            return;
        }
        records = records.subspan(recordHeaderSize + stored);
    }
}

void checkStore(std::span<const std::byte> input) {
    static const bale::test::TempPath temp;
    const fs::path state = temp.path() / "state";
    const fs::path destination = temp.path() / "out";

    auto created = transfer::Receiver::open(state, makeManifest());
    if (!created) {
        __builtin_trap();
    }
    const fs::path file = fs::directory_iterator(state)->path();
    std::vector<std::byte> contents(fileHeaderSize);
    {
        std::ifstream header(file, std::ios::binary);
        header.read(reinterpret_cast<char*>(contents.data()), fileHeaderSize);
    }
    if (!created->discard()) {
        __builtin_trap();
    }

    contents.insert(contents.end(), input.begin(), input.end());
    repairRecords(std::span(contents).subspan(fileHeaderSize));
    std::ofstream(file, std::ios::binary)
        .write(
            reinterpret_cast<const char*>(contents.data()),
            static_cast<std::streamsize>(contents.size())
        );

    auto receiver = transfer::Receiver::open(state, makeManifest());
    if (!receiver) {
        __builtin_trap();
    }
    while (true) {
        auto resumed = receiver->resume();
        if (!resumed) {
            __builtin_trap();
        }
        if (*resumed) {
            break;
        }
    }

    if (receiver->progress().missingChunks == 0 && receiver->beginCommit(destination)) {
        while (true) {
            auto finished = receiver->commitStep();
            if (!finished || *finished) {
                break;
            }
        }
    }
    static_cast<void>(receiver->discard());
    fs::remove_all(destination);
}

void checkSeed(std::span<const std::byte> input) {
    static const bale::test::TempPath temp;
    const fs::path seeds = temp.path() / "seeds";
    fs::create_directories(seeds);
    std::ofstream(seeds / "file", std::ios::binary)
        .write(
            reinterpret_cast<const char*>(input.data()),
            static_cast<std::streamsize>(input.size())
        );

    auto receiver = transfer::Receiver::open(temp.path() / "state", makeManifest());
    const std::array<fs::path, 1> sources{seeds};
    if (!receiver || !receiver->resume() || !receiver->beginSeed(sources)) {
        __builtin_trap();
    }
    while (true) {
        auto finished = receiver->seedStep();
        if (!finished) {
            __builtin_trap();
        }
        if (*finished) {
            break;
        }
    }
    static_cast<void>(receiver->discard());
}

void checkWant(std::span<const std::byte> input, bool bound) {
    static const transfer::Manifest manifest = makeManifest();
    std::vector<std::byte> message;
    if (bound) {
        message = transfer::encodeWant(manifest.digest(), {});
    }
    message.insert(message.end(), input.begin(), input.end());

    auto wanted = transfer::decodeWant(message, manifest);
    if (wanted && wanted->size() > knownKeys().size()) {
        __builtin_trap();
    }
}

void checkUnpack(std::span<const std::byte> input) {
    auto chunk = transfer::decodeChunkPayload(input);
    if (!chunk || chunk->key.length > (std::uint64_t{1} << 20)) {
        return;
    }
    transfer::ChunkUnpacker unpacker;
    auto plain = unpacker.unpack(*chunk);
    if (plain && plain->size() != chunk->key.length) {
        __builtin_trap();
    }
}

}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (size == 0) {
        return 0;
    }

    auto input = bale::fuzz::bytesOf(data + 1, size - 1);
    switch (data[0] % 5) {
    case 0:
        checkWant(input, true);
        break;
    case 1:
        checkWant(input, false);
        break;
    case 2:
        checkUnpack(input);
        break;
    case 4:
        checkSeed(input);
        break;
    default:
        checkStore(input);
        break;
    }
    return 0;
}
