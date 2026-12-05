#include "transfer/receive/cpio_receive.hpp"

#include "formats/cpio/stream_parser.hpp"
#include "formats/dvzip/decoder.hpp"
#include "formats/gzip/decoder.hpp"

#include <algorithm>
#include <array>
#include <optional>
#include <string>
#include <utility>
#include <variant>

namespace bale::transfer {

namespace {

constexpr std::size_t maxSymlinkTargetBytes = 4096;
constexpr std::size_t sniffBytes = 2;
constexpr std::byte gzipFirst{0x1f};
constexpr std::byte gzipSecond{0x8b};

struct Plain {
    [[nodiscard]] Result<std::span<const std::byte>> next(std::span<const std::byte>& input) {
        return std::exchange(input, {});
    }

    [[nodiscard]] Result<void> finish() const {
        return {};
    }
};

using Decompressor = std::variant<Plain, gzip::Decoder, dvzip::Decoder>;

template <typename Decoder> Result<Decompressor> wrap(Result<Decoder> decoder) {
    if (!decoder) {
        return tl::unexpected<Error>(decoder.error());
    }
    return Decompressor(std::move(*decoder));
}

Result<Decompressor> sniff(std::span<const std::byte, sniffBytes> head) {
    if (head[0] == gzipFirst && head[1] == gzipSecond) {
        return wrap(gzip::Decoder::create());
    }
    // NOTE: "07" opens every cpio magic; as a DVZip prefix it would be an 800 MiB block.
    if (head[0] == std::byte{'0'} && head[1] == std::byte{'7'}) {
        return Decompressor(Plain{});
    }
    return wrap(dvzip::Decoder::create());
}

cpio::Limits parserLimits(const Limits& limits) {
    cpio::Limits result;
    result.maxEntries = limits.maxEntries;
    result.maxEntryBytes = limits.maxEntryBytes;
    result.maxTotalBytes = limits.maxTotalBytes;
    result.maxNameBytes = std::size_t{limits.maxPathBytes} + 16;
    return result;
}

}

struct CpioReceive::State {
    State(EntryWriter opened, const Limits& limits) :
        writer(std::move(opened)), parser(parserLimits(limits)) {
    }

    [[nodiscard]] Result<void> feed(std::span<const std::byte> input);
    [[nodiscard]] Result<void> decode(Decompressor& active, std::span<const std::byte> input);
    [[nodiscard]] Result<void> parse(std::span<const std::byte> input);
    [[nodiscard]] Result<void> beginEntry(const cpio::Header& header);
    [[nodiscard]] Result<void> takeData(std::span<const std::byte> data);
    [[nodiscard]] Result<void> endEntry();
    [[nodiscard]] Result<void> end();

    EntryWriter writer;
    cpio::StreamParser parser;
    std::optional<Decompressor> decompressor;
    std::array<std::byte, sniffBytes> head{};
    std::size_t headFilled = 0;
    std::string linkPath;
    std::string linkTarget;
    ManifestEntry link;
    std::optional<Error> failure;
    bool inLink = false;
    bool finished = false;
};

Result<void> CpioReceive::State::beginEntry(const cpio::Header& header) {
    if (header.kind == cpio::EntryKind::Directory && cpio::namesRoot(header.name)) {
        return {};
    }

    ManifestEntry entry{
        .path = header.name,
        .size = header.size,
        .mtimeNanoseconds = unixNanoseconds(header.mtimeSeconds),
        .mode = header.mode,
    };
    switch (header.kind) {
    case cpio::EntryKind::Regular:
        // NOTE: newc keeps hard link data with the last link only, which a stream cannot revisit.
        if (header.variant != cpio::Variant::Odc && header.nlink > 1) {
            return fail(ErrorKind::Unsupported, "hard links in a streamed newc archive");
        }
        return writer.begin(entry, header.size);
    case cpio::EntryKind::Directory:
        entry.kind = EntryKind::Directory;
        return writer.begin(entry);
    case cpio::EntryKind::Symlink:
        if (header.size > maxSymlinkTargetBytes) {
            return fail(ErrorKind::LimitExceeded, "symlink target too long");
        }
        linkPath.assign(header.name);
        linkTarget.clear();
        link = entry;
        link.kind = EntryKind::Symlink;
        inLink = true;
        return {};
    default:
        writer.skip();
        return {};
    }
}

Result<void> CpioReceive::State::takeData(std::span<const std::byte> data) {
    if (inLink) {
        linkTarget.append(reinterpret_cast<const char*>(data.data()), data.size());
        return {};
    }
    return writer.write(data);
}

Result<void> CpioReceive::State::endEntry() {
    if (!inLink) {
        return writer.end();
    }

    inLink = false;
    link.path = linkPath;
    link.target = linkTarget;
    return writer.begin(link);
}

Result<void> CpioReceive::State::parse(std::span<const std::byte> input) {
    while (true) {
        auto event = parser.next(input);
        if (!event) {
            return tl::unexpected<Error>(event.error());
        }

        Result<void> handled;
        switch (event->kind) {
        case cpio::StreamEventKind::NeedInput:
            return {};
        case cpio::StreamEventKind::Entry:
            handled = beginEntry(*event->header);
            break;
        case cpio::StreamEventKind::Data:
            handled = takeData(event->data);
            break;
        case cpio::StreamEventKind::EntryEnd:
            handled = endEntry();
            break;
        }
        if (!handled) {
            return handled;
        }
    }
}

Result<void> CpioReceive::State::decode(Decompressor& active, std::span<const std::byte> input) {
    while (true) {
        auto chunk = std::visit(
            [&input](auto& decoder) {
                return decoder.next(input);
            },
            active
        );
        if (!chunk) {
            return tl::unexpected<Error>(chunk.error());
        }
        if (chunk->empty()) {
            return {};
        }

        auto parsed = parse(*chunk);
        if (!parsed) {
            return parsed;
        }
    }
}

Result<void> CpioReceive::State::feed(std::span<const std::byte> input) {
    if (decompressor) {
        return decode(*decompressor, input);
    }

    const std::size_t take = std::min(input.size(), head.size() - headFilled);
    std::ranges::copy(input.first(take), head.data() + headFilled);
    headFilled += take;
    if (headFilled < head.size()) {
        return {};
    }

    auto chosen = sniff(head);
    if (!chosen) {
        return tl::unexpected<Error>(chosen.error());
    }
    Decompressor& active = decompressor.emplace(std::move(*chosen));

    auto sniffed = decode(active, head);
    if (!sniffed) {
        return sniffed;
    }
    return decode(active, input.subspan(take));
}

Result<void> CpioReceive::State::end() {
    if (!decompressor) {
        return fail(ErrorKind::Truncated, "stream ends before any cpio data");
    }
    auto decompressed = std::visit(
        [](const auto& decoder) {
            return decoder.finish();
        },
        *decompressor
    );
    if (!decompressed) {
        return decompressed;
    }

    auto parsed = parser.finish();
    if (!parsed) {
        return parsed;
    }
    return writer.finish();
}

CpioReceive::CpioReceive(std::unique_ptr<State> state) : state_(std::move(state)) {
}

CpioReceive::CpioReceive(CpioReceive&&) noexcept = default;

CpioReceive& CpioReceive::operator=(CpioReceive&&) noexcept = default;

CpioReceive::~CpioReceive() = default;

Result<CpioReceive>
CpioReceive::open(const std::filesystem::path& destination, const ExtractPolicy& policy) {
    auto writer = EntryWriter::open(destination, policy);
    if (!writer) {
        return tl::unexpected<Error>(writer.error());
    }
    return CpioReceive(std::make_unique<State>(std::move(*writer), policy.limits));
}

Result<void> CpioReceive::write(std::span<const std::byte> data) {
    State& state = *state_;
    if (state.failure) {
        return tl::unexpected<Error>(*state.failure);
    }
    if (state.finished) {
        return fail(ErrorKind::Malformed, "data after the stream was finished");
    }

    auto fed = state.feed(data);
    if (!fed) {
        state.failure = fed.error();
        state.writer.abort();
    }
    return fed;
}

Result<void> CpioReceive::finish() {
    State& state = *state_;
    if (state.failure) {
        return tl::unexpected<Error>(*state.failure);
    }
    if (state.finished) {
        return {};
    }

    auto ended = state.end();
    if (!ended) {
        state.failure = ended.error();
        state.writer.abort();
        return ended;
    }
    state.finished = true;
    return {};
}

const WriteProgress& CpioReceive::progress() const {
    return state_->writer.progress();
}

}
