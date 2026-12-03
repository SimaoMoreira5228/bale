#pragma once

#include "base/error.hpp"
#include "formats/cpio/header.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>

namespace bale::cpio {

enum class StreamEventKind : std::uint8_t {
    NeedInput,
    Entry,
    Data,
    EntryEnd,
};

struct StreamEvent {
    StreamEventKind kind = StreamEventKind::NeedInput;
    const Header* header = nullptr;
    std::span<const std::byte> data{};
};

class StreamParser {
  public:
    explicit StreamParser(const Limits& limits = {}) : limits_(limits) {
    }

    // NOTE: consumes from input; the header and its name live until the next call.
    [[nodiscard]] Result<StreamEvent> next(std::span<const std::byte>& input);

    [[nodiscard]] Result<void> finish() const;

  private:
    enum class State : std::uint8_t {
        Magic,
        Header,
        Name,
        Data,
        Padding,
        Trailer,
    };

    [[nodiscard]] bool gather(std::span<const std::byte>& input, std::size_t size);
    [[nodiscard]] Result<void> beginName();
    [[nodiscard]] Result<StreamEvent> beginEntry();
    [[nodiscard]] Result<StreamEvent> endEntry();
    [[nodiscard]] Result<void> skipTrailer(std::span<const std::byte>& input);

    Limits limits_;
    Header header_;
    std::string buffer_;
    std::uint64_t offset_ = 0;
    std::uint64_t entryStart_ = 0;
    std::uint64_t nameSize_ = 0;
    std::uint64_t left_ = 0;
    std::uint64_t padding_ = 0;
    std::uint64_t entries_ = 0;
    std::uint64_t totalBytes_ = 0;
    std::uint64_t trailingBytes_ = 0;
    std::uint32_t sum_ = 0;
    Variant variant_ = Variant::Odc;
    State state_ = State::Magic;
};

}
