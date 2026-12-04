#pragma once

#include "base/error.hpp"
#include "extract/extractor.hpp"
#include "transfer/chunk_message.hpp"
#include "transfer/chunk_store.hpp"
#include "transfer/entry_writer.hpp"
#include "transfer/manifest.hpp"
#include "transfer/seed_scan.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <vector>

namespace bale::transfer {

struct ReceiveProgress {
    std::uint64_t entries = 0;
    std::uint64_t totalBytes = 0;
    std::uint64_t chunks = 0;
    std::uint64_t chunkBytes = 0;
    std::uint64_t missingChunks = 0;
    std::uint64_t missingBytes = 0;
};

enum class ChunkOutcome : std::uint8_t {
    Stored,
    AlreadyHeld,
};

class Receiver {
  public:
    [[nodiscard]] static Result<Receiver>
    open(const std::filesystem::path& stateDirectory, Manifest manifest);

    Receiver(const Receiver&) = delete;
    Receiver& operator=(const Receiver&) = delete;
    Receiver(Receiver&&) noexcept;
    Receiver& operator=(Receiver&&) = delete;
    ~Receiver();

    [[nodiscard]] const Manifest& manifest() const {
        return manifest_;
    }

    [[nodiscard]] Result<bool> resume();

    [[nodiscard]] ReceiveProgress progress() const;

    // NOTE: want reveals which chunks the sources hold; seed only what the sender may probe for.
    [[nodiscard]] Result<void> beginSeed(std::span<const std::filesystem::path> sources);

    [[nodiscard]] Result<bool> seedStep();

    [[nodiscard]] const SeedProgress& seedProgress() const {
        return seeded_;
    }

    [[nodiscard]] Result<std::vector<std::byte>> want() const;

    [[nodiscard]] Result<ChunkOutcome> accept(std::span<const std::byte> payload);

    [[nodiscard]] Result<void>
    beginCommit(const std::filesystem::path& destination, const ExtractPolicy& policy = {});

    [[nodiscard]] Result<bool> commitStep();

    [[nodiscard]] const WriteProgress& commitProgress() const {
        return written_;
    }

    [[nodiscard]] Result<void> discard();

  private:
    struct Commit;

    Receiver(Manifest manifest, ChunkStore store);

    [[nodiscard]] Result<void> checkUsable() const;
    [[nodiscard]] Result<bool> advanceCommit();
    [[nodiscard]] Result<bool> compareExisting(const ManifestEntry& entry);
    [[nodiscard]] Result<void> writeChunk(const ChunkKey& key);

    Manifest manifest_;
    ChunkStore store_;
    ChunkUnpacker unpacker_;
    std::unique_ptr<SeedScan> seed_;
    std::unique_ptr<Commit> commit_;
    SeedProgress seeded_;
    std::uint64_t chunkBytes_ = 0;
    WriteProgress written_;
    bool closed_ = false;
};

}
