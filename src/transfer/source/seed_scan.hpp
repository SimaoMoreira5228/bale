#pragma once

#include "archive/chunking/chunker.hpp"
#include "base/error.hpp"
#include "io/file.hpp"
#include "security/budget.hpp"
#include "transfer/chunks/manifest.hpp"
#include "transfer/chunks/store.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <vector>

namespace bale::transfer {

struct SeedProgress {
    std::uint64_t files = 0;
    std::uint64_t bytes = 0;
    std::uint64_t reusedChunks = 0;
    std::uint64_t reusedBytes = 0;
    std::uint64_t skipped = 0;
};

// NOTE: found chunks are copied, not referenced: a commit may overwrite the files they came from.
class SeedScan {
  public:
    SeedScan(std::span<const std::filesystem::path> sources, const ChunkingParams& chunking);

    [[nodiscard]] Result<bool> step(ChunkStore& store);

    [[nodiscard]] const SeedProgress& progress() const {
        return progress_;
    }

  private:
    struct Directory {
        std::filesystem::path relative;
        std::uint32_t depth = 0;
    };

    void openRoot();
    void list(const Directory& directory);
    void openNext();
    void start(Result<File> file);
    [[nodiscard]] Result<std::size_t> readSome(ChunkStore& store, File& file);
    [[nodiscard]] Result<void> offer(ChunkStore& store, std::span<const std::byte> chunk);

    std::vector<std::filesystem::path> sources_;
    std::size_t nextSource_ = 0;
    std::filesystem::path root_;
    std::vector<Directory> directories_;
    std::vector<std::filesystem::path> files_;
    archive::ChunkCutter cutter_;
    std::vector<std::byte> buffer_;
    std::optional<File> file_;
    std::uint64_t offset_ = 0;
    std::uint64_t left_ = 0;
    std::size_t held_ = 0;
    Limits limits_;
    SeedProgress progress_;
};

}
