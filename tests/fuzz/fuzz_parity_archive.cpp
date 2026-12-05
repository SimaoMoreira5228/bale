#include "archive/encryption/encrypted.hpp"
#include "archive/parity/repair.hpp"
#include "archive/writer/writer.hpp"
#include "crypto/secrets.hpp"
#include "format/envelope.hpp"
#include "io/file.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <unistd.h>

namespace {

using Bytes = std::vector<std::byte>;

constexpr std::size_t maxMutations = 48;
constexpr std::size_t mutationBytes = 5;

void require(bool condition) {
    if (!condition) {
        __builtin_trap();
    }
}

Bytes noise(std::size_t size, std::uint32_t seed) {
    Bytes out(size);
    std::uint32_t state = seed;
    for (std::byte& cell : out) {
        state = state * 1664525 + 1013904223;
        cell = static_cast<std::byte>(state >> 24);
    }
    return out;
}

struct Seed {
    Bytes bytes;
    std::optional<bale::archive::RepairKeys> keys;
};

bale::archive::WriterOptions seedOptions(bool encrypted) {
    bale::archive::WriterOptions options;
    options.chunkSize = 4096;
    options.workers = 1;
    options.archiveId = std::array<std::byte, 16>{std::byte{0x42}};
    options.creationTimeNanoseconds = 1700000000000000000;
    options.compression.codec = bale::CodecId::Raw;
    options.compression.level = 0;
    options.parity.enabled = true;
    options.parity.dataShards = 4;
    options.parity.parityShards = 2;
    options.parity.shardBytes = 1024;
    options.experimentalEncryption = encrypted;
    return options;
}

bale::crypto::SecretBytes seedPassword() {
    auto made = bale::crypto::SecretBytes::make(7);
    require(made.has_value());
    bale::crypto::SecretBytes password(std::move(*made));
    std::string_view text = "fuzz-pw";
    std::ranges::copy(std::as_bytes(std::span(text)), password.mut().begin());
    return password;
}

bale::archive::WriterSecrets seedSecrets() {
    bale::archive::WriterSecrets secrets;
    secrets.hasPassword = true;
    secrets.password = seedPassword();
    secrets.kdf = {.opslimit = 1, .memlimitBytes = 8192};
    return secrets;
}

bale::archive::ReaderUnlock seedUnlock() {
    bale::archive::ReaderUnlock unlock;
    unlock.hasPassword = true;
    unlock.password = seedPassword();
    return unlock;
}

Seed buildSeedArchive(bool encrypted) {
    auto path = std::filesystem::temp_directory_path() /
        ("bale-fuzz-parity-" + std::to_string(getpid()) + ".bale");
    std::filesystem::remove(path);
    auto options = seedOptions(encrypted);

    auto file = bale::File::createNew(path);
    require(file.has_value());
    auto writer = encrypted
        ? bale::archive::Writer::createEncrypted(std::move(*file), options, seedSecrets())
        : bale::archive::Writer::create(std::move(*file), options);
    require(writer.has_value());
    require(writer->addBytes("blob", noise(20000, 7)).has_value());
    require(writer->finish().has_value());

    auto appended = bale::File::openAppend(path);
    require(appended.has_value());
    auto second = encrypted ? bale::archive::Writer::appendEncrypted(
                                  std::move(*appended),
                                  options,
                                  seedSecrets(),
                                  seedUnlock()
                              )
                            : bale::archive::Writer::append(std::move(*appended), options);
    require(second.has_value());
    require(second->addBytes("second", noise(9000, 5)).has_value());
    require(second->finish().has_value());

    auto reader = bale::File::openRead(path);
    require(reader.has_value());
    auto size = reader->size();
    require(size.has_value());
    Seed seed;
    seed.bytes.resize(static_cast<std::size_t>(*size));
    require(reader->readExactAt(0, seed.bytes).has_value());

    if (encrypted) {
        auto unlock = seedUnlock();
        auto found = bale::archive::collectDataKeys(*reader, *size, unlock, bale::Limits{});
        require(found.has_value());
        std::array<std::byte, bale::superblockSize> block{};
        require(reader->readExactAt(0, block).has_value());
        auto superblock = bale::decodeSuperblock(block);
        require(superblock.has_value());
        bale::archive::RepairKeys keys;
        keys.byEpoch = std::move(*found);
        keys.archiveId = superblock->archiveId;
        seed.keys = std::move(keys);
    }
    std::filesystem::remove(path);
    return seed;
}

const Seed& seedArchive(bool encrypted) {
    static const Seed plain = buildSeedArchive(false);
    static const Seed sealed = buildSeedArchive(true);
    return encrypted ? sealed : plain;
}

std::filesystem::path scratchPath() {
    static const std::filesystem::path path = [] {
        std::filesystem::path root = "/dev/shm";
        if (!std::filesystem::is_directory(root)) {
            root = std::filesystem::temp_directory_path();
        }
        return root / ("bale-fuzz-parity-scratch-" + std::to_string(getpid()));
    }();
    return path;
}

bool writeScratch(const Bytes& bytes) {
    std::filesystem::remove(scratchPath());
    auto file = bale::File::createNew(scratchPath());
    if (!file) {
        return false;
    }
    return file->writeAt(0, bytes).has_value();
}

void mutate(Bytes& bytes, std::span<const std::uint8_t> input) {
    std::size_t count = std::min(input.size() / mutationBytes, maxMutations);
    for (std::size_t index = 0; index < count; ++index) {
        const std::uint8_t* cell = input.data() + index * mutationBytes;
        std::uint32_t position = static_cast<std::uint32_t>(cell[0]) |
            static_cast<std::uint32_t>(cell[1]) << 8 | static_cast<std::uint32_t>(cell[2]) << 16 |
            static_cast<std::uint32_t>(cell[3]) << 24;
        std::uint8_t mask = cell[4];
        bytes[position % bytes.size()] ^= static_cast<std::byte>(mask);
    }
}

Bytes readScratch(std::size_t size) {
    Bytes bytes(size);
    auto file = bale::File::openRead(scratchPath());
    require(file.has_value());
    require(file->readExactAt(0, bytes).has_value());
    return bytes;
}

}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    bool encrypted = size != 0 && (data[0] & 1) != 0;
    const Seed& seed = seedArchive(encrypted);
    Bytes damaged = seed.bytes;
    mutate(damaged, size == 0 ? std::span(data, size) : std::span(data + 1, size - 1));
    if (!writeScratch(damaged)) {
        return 0;
    }

    auto file = bale::File::openReadWrite(scratchPath());
    if (!file) {
        return 0;
    }
    std::array<std::byte, bale::superblockSize> block{};
    if (!file->readExactAt(0, block)) {
        return 0;
    }
    auto superblock = bale::decodeSuperblock(block);
    if (!superblock) {
        return 0;
    }

    auto outcome = bale::archive::repairParityGenerations(
        *file,
        damaged.size(),
        *superblock,
        bale::Limits{},
        seed.keys ? &*seed.keys : nullptr
    );
    if (!outcome) {
        return 0;
    }

    require(std::filesystem::file_size(scratchPath()) == damaged.size());

    bool anyRepaired = false;
    for (const auto& generation : outcome->generations) {
        anyRepaired = anyRepaired || generation.repaired;
        if (!generation.repaired) {
            require(generation.repairedBytes == 0);
            require(generation.repairedRecords == 0);
        }
    }
    if (!anyRepaired) {
        require(readScratch(damaged.size()) == damaged);
    }
    return 0;
}
