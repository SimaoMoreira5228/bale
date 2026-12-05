#include "transfer/receive/zip_receive.hpp"

#include "extract/zip_entry.hpp"
#include "formats/zip/reader.hpp"
#include "io/file.hpp"
#include "security/archive_path.hpp"

#include <algorithm>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace bale::transfer {

namespace {

constexpr std::size_t scratchSize = std::size_t{256} << 10;
constexpr std::uint64_t stepSize = std::uint64_t{8} << 20;
constexpr std::uint64_t entryCost = std::uint64_t{64} << 10;

Result<ZipTotals> measure(const zip::Reader& reader, const Limits& limits, bool windowsNames) {
    Budget budget(limits);
    ZipTotals totals;
    std::string name;
    std::string normalized;
    zip::Entry entry;
    auto cursor = reader.entries();
    while (true) {
        auto more = cursor.next(entry);
        if (!more) {
            return tl::unexpected<Error>(more.error());
        }
        if (!*more) {
            totals.entries = budget.entries();
            totals.bytes = budget.totalBytes();
            return totals;
        }

        auto decoded = zip::nameAsUtf8(entry, name);
        if (!decoded) {
            return tl::unexpected<Error>(decoded.error());
        }
        auto raw = std::as_bytes(std::span(*decoded));
        auto path =
            normalizeArchivePath(raw, PathPolicy{.windowsSafe = windowsNames}, limits, normalized);
        if (!path) {
            return tl::unexpected<Error>(path.error());
        }

        auto charged = budget.chargeEntry();
        if (charged) {
            charged = budget.chargeBytes(entry.uncompressedSize);
        }
        if (!charged) {
            return tl::unexpected<Error>(charged.error());
        }
        if (!path->directory && !isZipSymlink(entry)) {
            ++totals.files;
        }
    }
}

}

struct ZipReceive::State {
    State(zip::Reader opened, const ZipTotals& measured) :
        reader(std::move(opened)), cursor(reader.entries()), totals(measured),
        scratch(scratchSize) {
    }

    [[nodiscard]] Result<bool> advance(EntryWriter& out);
    [[nodiscard]] Result<void> begin(EntryWriter& out);

    zip::Reader reader;
    zip::Cursor cursor;
    ZipTotals totals;
    std::vector<std::byte> scratch;
    zip::Entry entry;
    std::string name;
    std::string linkTarget;
    std::optional<EntryWriter> writer;
    std::optional<zip::Reader::EntryStream> stream;
    std::optional<Error> failure;
    bool finished = false;
};

Result<void> ZipReceive::State::begin(EntryWriter& out) {
    auto decoded = zip::nameAsUtf8(entry, name);
    if (!decoded) {
        return tl::unexpected<Error>(decoded.error());
    }

    EntryMetadata metadata = zipMetadata(entry);
    ManifestEntry described{
        .path = *decoded,
        .size = entry.uncompressedSize,
        .mtimeNanoseconds = metadata.mtimeNanoseconds,
        .mode = metadata.mode,
    };
    if (decoded->ends_with('/')) {
        described.kind = EntryKind::Directory;
        return out.begin(described);
    }
    if (isZipSymlink(entry)) {
        auto read = readZipLinkTarget(reader, entry, scratch, linkTarget);
        if (!read) {
            return read;
        }
        described.kind = EntryKind::Symlink;
        described.target = linkTarget;
        return out.begin(described);
    }

    auto begun = out.begin(described, entry.uncompressedSize);
    if (!begun) {
        return begun;
    }
    if (!out.needsData()) {
        return out.end();
    }

    auto opened = reader.beginEntry(entry, scratch);
    if (!opened) {
        return tl::unexpected<Error>(opened.error());
    }
    stream.emplace(*opened);
    return {};
}

Result<bool> ZipReceive::State::advance(EntryWriter& out) {
    std::uint64_t budget = stepSize;
    while (budget != 0) {
        if (!stream) {
            auto more = cursor.next(entry);
            if (!more) {
                return tl::unexpected<Error>(more.error());
            }
            if (!*more) {
                auto ended = out.finish();
                if (!ended) {
                    return tl::unexpected<Error>(ended.error());
                }
                finished = true;
                return true;
            }

            auto begun = begin(out);
            if (!begun) {
                return tl::unexpected<Error>(begun.error());
            }
            budget -= std::min(budget, entryCost);
            continue;
        }

        auto chunk = reader.nextChunk(*stream);
        if (!chunk) {
            return tl::unexpected<Error>(chunk.error());
        }
        if (chunk->empty()) {
            stream.reset();
            auto committed = out.end();
            if (!committed) {
                return tl::unexpected<Error>(committed.error());
            }
            continue;
        }

        auto written = out.write(*chunk);
        if (!written) {
            return tl::unexpected<Error>(written.error());
        }
        budget -= std::min<std::uint64_t>(budget, chunk->size());
    }
    return false;
}

ZipReceive::ZipReceive(std::unique_ptr<State> state) : state_(std::move(state)) {
}

ZipReceive::ZipReceive(ZipReceive&&) noexcept = default;

ZipReceive& ZipReceive::operator=(ZipReceive&&) noexcept = default;

ZipReceive::~ZipReceive() = default;

Result<ZipReceive> ZipReceive::open(const std::filesystem::path& archive, const Limits& limits) {
    auto file = File::openRead(archive);
    if (!file) {
        return tl::unexpected<Error>(file.error());
    }

    zip::Limits readerLimits;
    readerLimits.maxEntries = std::min(readerLimits.maxEntries, limits.maxEntries);
    readerLimits.maxNameLength = limits.maxPathBytes;
    auto reader = zip::Reader::open(std::move(*file), readerLimits);
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    auto totals = measure(*reader, limits, hostWindowsNames);
    if (!totals) {
        return tl::unexpected<Error>(totals.error());
    }
    return ZipReceive(std::make_unique<State>(std::move(*reader), *totals));
}

const ZipTotals& ZipReceive::totals() const {
    return state_->totals;
}

Result<void>
ZipReceive::start(const std::filesystem::path& destination, const ExtractPolicy& policy) {
    State& state = *state_;
    if (state.writer) {
        return fail(ErrorKind::AlreadyExists, "extraction already started");
    }
    if (state.totals.entries > policy.limits.maxEntries ||
        state.totals.bytes > policy.limits.maxTotalBytes) {
        return fail(ErrorKind::LimitExceeded, "archive totals exceed the extraction limits");
    }

    if (policy.windowsNames && !hostWindowsNames) {
        auto checked = measure(state.reader, policy.limits, true);
        if (!checked) {
            return tl::unexpected<Error>(checked.error());
        }
    }

    auto writer = EntryWriter::open(destination, policy);
    if (!writer) {
        return tl::unexpected<Error>(writer.error());
    }
    state.writer.emplace(std::move(*writer));
    return {};
}

Result<bool> ZipReceive::step() {
    State& state = *state_;
    if (state.failure) {
        return tl::unexpected<Error>(*state.failure);
    }
    if (!state.writer) {
        return fail(ErrorKind::Truncated, "extraction has not been started");
    }
    if (state.finished) {
        return true;
    }

    EntryWriter& active = *state.writer;
    auto advanced = state.advance(active);
    if (!advanced) {
        state.failure = advanced.error();
        state.stream.reset();
        active.abort();
    }
    return advanced;
}

WriteProgress ZipReceive::progress() const {
    return state_->writer ? state_->writer->progress() : WriteProgress{};
}

}
