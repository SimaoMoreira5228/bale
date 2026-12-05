#pragma once

#include "base/error.hpp"
#include "transfer/chunks/source.hpp"

#include <cstdint>
#include <memory>
#include <span>

namespace bale::transfer {

struct ScanProgress {
    std::uint64_t hashedBytes = 0;
    std::uint64_t totalBytes = 0;
    std::uint64_t entries = 0;
    // NOTE: entries and totalBytes keep growing until the inputs are listed.
    bool listed = false;
};

class SourceScan {
  public:
    [[nodiscard]] static Result<SourceScan>
    start(std::span<const SourceInput> inputs, const SourceOptions& options = {});

    SourceScan(const SourceScan&) = delete;
    SourceScan& operator=(const SourceScan&) = delete;
    SourceScan(SourceScan&&) noexcept;
    SourceScan& operator=(SourceScan&&) noexcept;
    ~SourceScan();

    [[nodiscard]] Result<bool> step();

    [[nodiscard]] ScanProgress progress() const;

    [[nodiscard]] Result<ChunkSource> finish() &&;

  private:
    struct State;

    explicit SourceScan(std::unique_ptr<State> state);

    std::unique_ptr<State> state_;
};

}
