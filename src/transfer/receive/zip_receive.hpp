#pragma once

#include "base/error.hpp"
#include "extract/extractor.hpp"
#include "security/budget.hpp"
#include "transfer/receive/entry_writer.hpp"

#include <cstdint>
#include <filesystem>
#include <memory>

namespace bale::transfer {

struct ZipTotals {
    std::uint64_t entries = 0;
    std::uint64_t files = 0;
    std::uint64_t bytes = 0;
};

class ZipReceive {
  public:
    // Reads the central directory and refuses unsafe names and totals over the limits up front.
    [[nodiscard]] static Result<ZipReceive>
    open(const std::filesystem::path& archive, const Limits& limits = {});

    ZipReceive(const ZipReceive&) = delete;
    ZipReceive& operator=(const ZipReceive&) = delete;
    ZipReceive(ZipReceive&&) noexcept;
    ZipReceive& operator=(ZipReceive&&) noexcept;
    ~ZipReceive();

    [[nodiscard]] const ZipTotals& totals() const;

    [[nodiscard]] Result<void>
    start(const std::filesystem::path& destination, const ExtractPolicy& policy);

    [[nodiscard]] Result<bool> step();

    [[nodiscard]] WriteProgress progress() const;

  private:
    struct State;

    explicit ZipReceive(std::unique_ptr<State> state);

    std::unique_ptr<State> state_;
};

}
