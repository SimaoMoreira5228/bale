#pragma once

#include "base/error.hpp"
#include "extract/extractor.hpp"
#include "transfer/receive/entry_writer.hpp"

#include <cstddef>
#include <filesystem>
#include <memory>
#include <span>

namespace bale::transfer {

// A cpio body pushed in arbitrary pieces, plain or wrapped in gzip or DVZip, which are told apart
// by their first bytes. Destroying it before finish cancels and drops the unfinished file.
class CpioReceive {
  public:
    [[nodiscard]] static Result<CpioReceive>
    open(const std::filesystem::path& destination, const ExtractPolicy& policy);

    CpioReceive(const CpioReceive&) = delete;
    CpioReceive& operator=(const CpioReceive&) = delete;
    CpioReceive(CpioReceive&&) noexcept;
    CpioReceive& operator=(CpioReceive&&) noexcept;
    ~CpioReceive();

    [[nodiscard]] Result<void> write(std::span<const std::byte> data);

    [[nodiscard]] Result<void> finish();

    [[nodiscard]] const WriteProgress& progress() const;

  private:
    struct State;

    explicit CpioReceive(std::unique_ptr<State> state);

    std::unique_ptr<State> state_;
};

}
