#pragma once

#include "base/error.hpp"
#include "fswalk/tree_walker.hpp"
#include "security/budget.hpp"
#include "transfer/chunks/manifest.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace bale::transfer {

struct SourceInput {
    std::filesystem::path path;
    std::string name;
};

struct SourceEntry {
    std::string path;
    std::string target;
    std::filesystem::path source;
    std::uint64_t size = 0;
    std::optional<std::int64_t> mtimeNanoseconds;
    std::optional<std::uint32_t> mode;
    EntryKind kind = EntryKind::Regular;
};

struct SourceList {
    std::vector<SourceEntry> entries;
    std::vector<SkippedPath> skipped;
};

// NOTE: FollowContained turns a link to a file inside the inputs into that file and skips others.
enum class SourceLinks : std::uint8_t {
    Keep,
    FollowContained,
};

class SourceWalk {
  public:
    SourceWalk(
        std::span<const SourceInput> inputs,
        const Limits& limits,
        std::filesystem::path exclude = {},
        SourceLinks links = SourceLinks::Keep
    );

    [[nodiscard]] Result<bool> step();

    [[nodiscard]] std::uint64_t entries() const {
        return list_.entries.size();
    }

    [[nodiscard]] std::uint64_t files() const {
        return files_;
    }

    [[nodiscard]] std::uint64_t bytes() const {
        return bytes_;
    }

    [[nodiscard]] SourceList take() && {
        return std::move(list_);
    }

  private:
    [[nodiscard]] Result<void> openInput(const SourceInput& input);
    [[nodiscard]] Result<void> advance(TreeWalker& walker);
    void resolveRoots();
    [[nodiscard]] Result<void> add(SourceEntry entry);
    [[nodiscard]] Result<bool> follow(SourceEntry& entry);
    [[nodiscard]] std::optional<std::filesystem::path>
    containedFile(const std::filesystem::path& link) const;

    std::vector<SourceInput> inputs_;
    Limits limits_;
    std::filesystem::path exclude_;
    SourceLinks links_;
    std::vector<std::filesystem::path> roots_;
    SourceList list_;
    std::optional<TreeWalker> walker_;
    std::string prefix_;
    std::size_t next_ = 0;
    std::uint64_t files_ = 0;
    std::uint64_t bytes_ = 0;
};

}
