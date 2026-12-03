#pragma once

#include "base/error.hpp"
#include "security/budget.hpp"
#include "transfer/source_walk.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <span>
#include <vector>

namespace bale::transfer {

enum class PackCompression : std::uint8_t {
    Dvzip,
    Gzip,
};

// NOTE: a nonzero return stops the pack and becomes the system code of the error.
using PackSink = std::function<int(std::span<const std::byte>)>;

struct PackProgress {
    std::uint64_t bytes = 0;
    std::uint64_t totalBytes = 0;
    std::uint64_t totalFiles = 0;
    std::uint64_t totalEntries = 0;
    std::uint64_t outputBytes = 0;
    // NOTE: the totals keep growing and skipped() stays empty until the inputs are listed.
    bool listed = false;
};

class Pack {
  public:
    [[nodiscard]] static Result<Pack>
    zip(std::span<const SourceInput> inputs,
        const std::filesystem::path& output,
        const Limits& limits = {});

    [[nodiscard]] static Result<Pack> cpio(
        std::span<const SourceInput> inputs,
        PackCompression compression,
        PackSink sink,
        const Limits& limits = {}
    );

    Pack(const Pack&) = delete;
    Pack& operator=(const Pack&) = delete;
    Pack(Pack&&) noexcept;
    Pack& operator=(Pack&&) noexcept;
    ~Pack();

    [[nodiscard]] Result<bool> step();

    [[nodiscard]] PackProgress progress() const;

    [[nodiscard]] const std::vector<SkippedPath>& skipped() const;

  private:
    struct State;

    explicit Pack(std::unique_ptr<State> state);

    std::unique_ptr<State> state_;
};

}
