#pragma once

#include "base/error.hpp"
#include "fswalk/tree_walker.hpp"
#include "security/budget.hpp"
#include "transfer/manifest.hpp"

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

[[nodiscard]] Result<SourceList>
collectSources(std::span<const SourceInput> inputs, const Limits& limits);

}
