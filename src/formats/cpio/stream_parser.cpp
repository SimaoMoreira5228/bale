#include "formats/cpio/stream_parser.hpp"

#include "base/checked.hpp"

#include <algorithm>

namespace bale::cpio {

namespace {

constexpr std::uint64_t maxTrailingBytes = std::uint64_t{1} << 20;

std::span<const std::byte> bytesOf(const std::string& text) {
    return std::as_bytes(std::span(text));
}

}

bool StreamParser::gather(std::span<const std::byte>& input, std::size_t size) {
    const std::size_t take = std::min(input.size(), size - buffer_.size());
    buffer_.append(reinterpret_cast<const char*>(input.data()), take);
    input = input.subspan(take);
    offset_ += take;
    return buffer_.size() == size;
}

Result<void> StreamParser::beginName() {
    auto size = parseNameSize(bytesOf(buffer_), entryStart_);
    if (!size) {
        return tl::unexpected<Error>(size.error());
    }
    if (*size < 2) {
        return fail(ErrorKind::Malformed, "cpio entry name is missing", entryStart_);
    }
    if (*size > limits_.maxNameBytes) {
        return fail(ErrorKind::LimitExceeded, "cpio entry name exceeds limit", entryStart_);
    }

    nameSize_ = *size;
    state_ = State::Name;
    return {};
}

Result<StreamEvent> StreamParser::beginEntry() {
    const std::size_t headerLength = headerBytes(variant_);
    const auto nameLength = static_cast<std::size_t>(nameSize_) - 1;
    const auto name = std::string_view(buffer_).substr(headerLength, nameLength);
    if (buffer_[headerLength + nameLength] != '\0' || name.find('\0') != std::string_view::npos) {
        return fail(ErrorKind::Malformed, "cpio entry name is not terminated once", entryStart_);
    }

    auto parsed = parseHeader(bytesOf(buffer_), name, entryStart_, offset_);
    if (!parsed) {
        return tl::unexpected<Error>(parsed.error());
    }
    header_ = *parsed;

    if (header_.trailer) {
        if (header_.size != 0) {
            return fail(ErrorKind::Malformed, "cpio trailer carries data", entryStart_);
        }
        state_ = State::Trailer;
        return StreamEvent{};
    }

    if (entries_ >= limits_.maxEntries) {
        return fail(ErrorKind::LimitExceeded, "cpio entry count exceeds limit", entryStart_);
    }
    if (header_.size > limits_.maxEntryBytes) {
        return fail(ErrorKind::LimitExceeded, "cpio entry exceeds size limit", entryStart_);
    }
    auto total = checkedAdd(totalBytes_, header_.size);
    if (!total || *total > limits_.maxTotalBytes) {
        return fail(ErrorKind::LimitExceeded, "cpio total size exceeds limit", entryStart_);
    }
    if (header_.kind == EntryKind::Directory && header_.size != 0) {
        return fail(ErrorKind::Malformed, "cpio directory carries data", entryStart_);
    }

    ++entries_;
    totalBytes_ = *total;
    left_ = header_.size;
    sum_ = 0;
    state_ = State::Data;
    return StreamEvent{.kind = StreamEventKind::Entry, .header = &header_};
}

Result<StreamEvent> StreamParser::endEntry() {
    if (header_.checksum && header_.kind == EntryKind::Regular && sum_ != header_.check) {
        return fail(ErrorKind::Integrity, "cpio checksum mismatch", entryStart_);
    }

    padding_ = dataPadding(variant_, header_.size);
    state_ = State::Padding;
    return StreamEvent{.kind = StreamEventKind::EntryEnd};
}

Result<void> StreamParser::skipTrailer(std::span<const std::byte>& input) {
    const bool zero = std::ranges::all_of(input, [](std::byte value) {
        return value == std::byte{0};
    });
    if (!zero) {
        return fail(ErrorKind::Malformed, "trailing data after cpio trailer", offset_);
    }

    trailingBytes_ += input.size();
    if (trailingBytes_ > maxTrailingBytes) {
        return fail(ErrorKind::LimitExceeded, "too much padding after cpio trailer", offset_);
    }
    offset_ += input.size();
    input = {};
    return {};
}

Result<StreamEvent> StreamParser::next(std::span<const std::byte>& input) {
    while (true) {
        switch (state_) {
        case State::Magic: {
            if (buffer_.empty()) {
                entryStart_ = offset_;
            }
            if (!gather(input, magicLength)) {
                return StreamEvent{};
            }
            auto variant = variantOf(bytesOf(buffer_), entryStart_);
            if (!variant) {
                return tl::unexpected<Error>(variant.error());
            }
            variant_ = *variant;
            state_ = State::Header;
            break;
        }
        case State::Header: {
            if (!gather(input, headerBytes(variant_))) {
                return StreamEvent{};
            }
            auto begun = beginName();
            if (!begun) {
                return tl::unexpected<Error>(begun.error());
            }
            break;
        }
        case State::Name: {
            const auto wanted =
                headerBytes(variant_) + nameSize_ + namePadding(variant_, nameSize_);
            if (!gather(input, static_cast<std::size_t>(wanted))) {
                return StreamEvent{};
            }
            return beginEntry();
        }
        case State::Data: {
            if (left_ == 0) {
                return endEntry();
            }
            if (input.empty()) {
                return StreamEvent{};
            }

            const auto take =
                static_cast<std::size_t>(std::min<std::uint64_t>(left_, input.size()));
            const auto data = input.first(take);
            input = input.subspan(take);
            offset_ += take;
            left_ -= take;
            if (header_.checksum) {
                for (std::byte byte : data) {
                    sum_ += static_cast<std::uint8_t>(byte);
                }
            }
            return StreamEvent{.kind = StreamEventKind::Data, .data = data};
        }
        case State::Padding: {
            const auto take =
                static_cast<std::size_t>(std::min<std::uint64_t>(padding_, input.size()));
            input = input.subspan(take);
            offset_ += take;
            padding_ -= take;
            if (padding_ != 0) {
                return StreamEvent{};
            }
            buffer_.clear();
            state_ = State::Magic;
            break;
        }
        case State::Trailer: {
            auto skipped = skipTrailer(input);
            if (!skipped) {
                return tl::unexpected<Error>(skipped.error());
            }
            return StreamEvent{};
        }
        }
    }
}

Result<void> StreamParser::finish() const {
    if (state_ != State::Trailer) {
        return fail(ErrorKind::Truncated, "cpio stream ends without a trailer", offset_);
    }
    return {};
}

}
