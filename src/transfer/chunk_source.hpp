#pragma once

#include "archive/writer.hpp"
#include "base/error.hpp"
#include "fswalk/tree_walker.hpp"
#include "io/file.hpp"
#include "security/budget.hpp"
#include "transfer/chunk_message.hpp"
#include "transfer/manifest.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace bale::transfer {

struct SourceInput {
    std::filesystem::path path;
    std::string name;
};

struct SourceOptions {
    ChunkingParams chunking;
    archive::CompressionProfile compression;
    Limits limits;
    std::uint32_t workers = archive::defaultWorkers();
};

class ChunkSource {
  public:
    [[nodiscard]] static Result<ChunkSource>
    open(std::span<const SourceInput> inputs, const SourceOptions& options = {});

    [[nodiscard]] const Manifest& manifest() const {
        return manifest_;
    }

    [[nodiscard]] const std::vector<SkippedPath>& skipped() const {
        return skipped_;
    }

    [[nodiscard]] Result<PackedChunk> read(const ChunkKey& key);

  private:
    friend class SourceScan;

    struct Location {
        std::uint64_t offset = 0;
        std::uint32_t chunk = 0;
        std::uint32_t entry = 0;
    };

    ChunkSource(
        Manifest manifest,
        ChunkPacker packer,
        std::vector<std::filesystem::path> files,
        std::vector<SkippedPath> skipped
    );

    [[nodiscard]] Result<std::span<const std::byte>>
    load(const Location& location, const ChunkKey& key);

    Manifest manifest_;
    ChunkPacker packer_;
    std::vector<std::filesystem::path> files_;
    std::vector<SkippedPath> skipped_;
    std::vector<Location> locations_;
    std::vector<std::byte> buffer_;
    std::optional<File> file_;
    std::uint32_t openEntry_ = 0;
};

}
