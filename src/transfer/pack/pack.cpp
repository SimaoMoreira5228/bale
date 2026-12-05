#include "transfer/pack/pack.hpp"

#include "checksum/crc.hpp"
#include "codecs/encoders.hpp"
#include "formats/cpio/writer.hpp"
#include "formats/dvzip/writer.hpp"
#include "formats/gzip/header.hpp"
#include "formats/zip/writer.hpp"
#include "io/file.hpp"
#include "security/archive_path.hpp"
#include "transfer/source/changed.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <system_error>
#include <utility>
#include <variant>

namespace bale::transfer {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t readSize = std::size_t{1} << 20;
constexpr std::uint64_t stepSize = std::uint64_t{8} << 20;
constexpr std::uint64_t entryCost = std::uint64_t{64} << 10;
constexpr std::size_t gzipBufferSize = std::size_t{128} << 10;
constexpr int gzipLevel = 6;
constexpr std::int64_t nanosecondsPerSecond = 1'000'000'000;

std::optional<std::int64_t> secondsOf(std::optional<std::int64_t> nanoseconds) {
    if (!nanoseconds) {
        return std::nullopt;
    }
    std::int64_t seconds = *nanoseconds / nanosecondsPerSecond;
    if (*nanoseconds % nanosecondsPerSecond < 0) {
        --seconds;
    }
    return seconds;
}

Result<void> checkPaths(const std::vector<SourceEntry>& entries, const Limits& limits) {
    std::string normalized;
    for (const auto& entry : entries) {
        auto raw = std::as_bytes(std::span(entry.path));
        auto path = normalizeArchivePath(raw, PathPolicy{.windowsSafe = false}, limits, normalized);
        if (!path) {
            return tl::unexpected<Error>(path.error());
        }
    }
    return {};
}

class SinkPort {
  public:
    explicit SinkPort(PackSink sink) : sink_(std::move(sink)) {
    }

    [[nodiscard]] Result<void> operator()(std::span<const std::byte> data) {
        if (data.empty()) {
            return {};
        }
        int refused = sink_(data);
        if (refused != 0) {
            return tl::unexpected<Error>(Error{
                .kind = ErrorKind::Io,
                .what = "output sink refused data",
                .systemCode = refused,
            });
        }
        bytes_ += data.size();
        return {};
    }

    [[nodiscard]] std::uint64_t bytes() const {
        return bytes_;
    }

  private:
    PackSink sink_;
    std::uint64_t bytes_ = 0;
};

class GzipCompressor {
  public:
    explicit GzipCompressor(DeflateEncoder encoder) :
        encoder_(std::move(encoder)), buffer_(gzipBufferSize) {
        auto header = gzip::encodeHeader(gzipLevel);
        std::ranges::copy(header, buffer_.begin());
        used_ = header.size();
    }

    [[nodiscard]] Result<void> write(std::span<const std::byte> data, SinkPort& sink) {
        crc_.update(data);
        size_ += data.size();
        return deflate(data, EncodeFlush::None, sink);
    }

    [[nodiscard]] Result<void> finish(SinkPort& sink) {
        auto ended = deflate({}, EncodeFlush::Finish, sink);
        if (!ended) {
            return ended;
        }
        auto sent = sink(std::span(buffer_).first(used_));
        if (!sent) {
            return sent;
        }
        return sink(gzip::encodeTrailer(crc_.value(), size_));
    }

  private:
    [[nodiscard]] Result<void>
    deflate(std::span<const std::byte> data, EncodeFlush flush, SinkPort& sink) {
        while (true) {
            auto step = encoder_.stream(data, std::span(buffer_).subspan(used_), flush);
            if (!step) {
                return tl::unexpected<Error>(step.error());
            }
            data = data.subspan(step->consumed);
            used_ += step->produced;
            if (used_ == buffer_.size()) {
                auto sent = sink(buffer_);
                if (!sent) {
                    return sent;
                }
                used_ = 0;
            }
            if (data.empty() && step->finished) {
                return {};
            }
        }
    }

    DeflateEncoder encoder_;
    std::vector<std::byte> buffer_;
    Crc32 crc_;
    std::uint64_t size_ = 0;
    std::size_t used_ = 0;
};

using Compressor = std::variant<dvzip::Writer, GzipCompressor>;

class CpioOutput {
  private:
    [[nodiscard]] auto compress() {
        return [this](std::span<const std::byte> data) -> Result<void> {
            return std::visit(
                [this, data](auto& compressor) {
                    return compressor.write(data, sink_);
                },
                compressor_
            );
        };
    }

  public:
    CpioOutput(Compressor compressor, PackSink sink) :
        compressor_(std::move(compressor)), sink_(std::move(sink)) {
    }

    [[nodiscard]] Result<void> add(const SourceEntry& entry) {
        std::int64_t seconds = secondsOf(entry.mtimeNanoseconds).value_or(0);
        cpio::WriteEntry written{
            .path = entry.path,
            .linkTarget = entry.target,
            .size = entry.size,
            .mtimeSeconds = std::max<std::int64_t>(seconds, 0),
            .mode = entry.mode.value_or(entry.kind == EntryKind::Directory ? 0755 : 0644),
        };
        if (entry.kind == EntryKind::Directory) {
            written.kind = cpio::EntryKind::Directory;
        } else if (entry.kind == EntryKind::Symlink) {
            written.kind = cpio::EntryKind::Symlink;
        }
        return archive_.add(written, compress());
    }

    [[nodiscard]] Result<void> write(std::span<const std::byte> data) {
        return archive_.write(data, compress());
    }

    [[nodiscard]] Result<void> finish() {
        auto ended = archive_.finish(compress());
        if (!ended) {
            return ended;
        }
        return std::visit(
            [this](auto& compressor) {
                return compressor.finish(sink_);
            },
            compressor_
        );
    }

    [[nodiscard]] std::uint64_t bytes() const {
        return sink_.bytes();
    }

  private:
    cpio::Writer archive_{cpio::airdropOptions};
    Compressor compressor_;
    SinkPort sink_;
};

class ZipOutput {
  public:
    ZipOutput(zip::Writer writer, fs::path path) :
        writer_(std::move(writer)), path_(std::move(path)) {
    }

    ZipOutput(const ZipOutput&) = delete;
    ZipOutput& operator=(const ZipOutput&) = delete;

    ZipOutput(ZipOutput&& other) noexcept :
        writer_(std::move(other.writer_)), path_(std::move(other.path_)), bytes_(other.bytes_) {
        other.writer_.reset();
    }

    ZipOutput& operator=(ZipOutput&&) = delete;

    ~ZipOutput() {
        if (writer_) {
            writer_.reset();
            std::error_code ignored;
            fs::remove(path_, ignored);
        }
    }

    [[nodiscard]] Result<void> add(const SourceEntry& entry) {
        zip::WriteEntry written{
            .path = entry.path,
            .linkTarget = entry.target,
            .size = entry.size,
            .mtimeSeconds = secondsOf(entry.mtimeNanoseconds),
            .mode = entry.mode,
        };
        if (entry.kind == EntryKind::Directory) {
            written.kind = zip::WriteKind::Directory;
            // NOTE: peers chmod each entry as it is extracted, before writing its children.
            written.mode = entry.mode.value_or(0755) | 0700;
        }
        if (!writer_) {
            return fail(ErrorKind::Malformed, "zip output already finished");
        }
        return writer_->add(written);
    }

    [[nodiscard]] Result<void> write(std::span<const std::byte> data) {
        if (!writer_) {
            return fail(ErrorKind::Malformed, "zip output already finished");
        }
        return writer_->write(data);
    }

    [[nodiscard]] Result<void> finish() {
        if (!writer_) {
            return fail(ErrorKind::Malformed, "zip output already finished");
        }
        auto size = writer_->finish();
        if (!size) {
            return tl::unexpected<Error>(size.error());
        }
        bytes_ = *size;
        writer_.reset();
        return {};
    }

    [[nodiscard]] std::uint64_t bytes() const {
        return bytes_;
    }

  private:
    std::optional<zip::Writer> writer_;
    fs::path path_;
    std::uint64_t bytes_ = 0;
};

using Output = std::variant<ZipOutput, CpioOutput>;

Result<Compressor> makeCompressor(PackCompression compression) {
    if (compression == PackCompression::Dvzip) {
        auto writer = dvzip::Writer::create();
        if (!writer) {
            return tl::unexpected<Error>(writer.error());
        }
        return Compressor(std::move(*writer));
    }

    auto encoder = DeflateEncoder::create(gzipLevel);
    if (!encoder) {
        return tl::unexpected<Error>(encoder.error());
    }
    return Compressor(std::in_place_type<GzipCompressor>, std::move(*encoder));
}

}

struct Pack::State {
    State(SourceWalk listing, Output target, const Limits& chosen) :
        walk(std::move(listing)), limits(chosen), output(std::move(target)), buffer(readSize) {
    }

    [[nodiscard]] Result<void> list(SourceWalk& active);
    [[nodiscard]] Result<bool> advance();
    [[nodiscard]] Result<void> begin(const SourceEntry& entry);
    [[nodiscard]] Result<std::uint64_t> copy(const SourceEntry& entry, std::uint64_t budget);

    std::optional<SourceWalk> walk;
    Limits limits;
    SourceList sources;
    Output output;
    std::vector<std::byte> buffer;
    std::optional<File> file;
    PackProgress totals;
    std::optional<Error> failure;
    std::size_t index = 0;
    std::uint64_t offset = 0;
    bool open = false;
    bool finished = false;
};

Result<void> Pack::State::begin(const SourceEntry& entry) {
    if (entry.kind == EntryKind::Regular) {
        auto opened = File::openRegularNoFollow(entry.source);
        if (!opened) {
            return meansSourceChanged(opened.error()) ? sourceChanged(opened.error().systemCode)
                                                      : tl::unexpected<Error>(opened.error());
        }
        auto size = opened->size();
        if (!size) {
            return tl::unexpected<Error>(size.error());
        }
        if (*size != entry.size) {
            return sourceChanged();
        }
        file.emplace(std::move(*opened));
    }

    offset = 0;
    open = true;
    return std::visit(
        [&entry](auto& target) {
            return target.add(entry);
        },
        output
    );
}

Result<std::uint64_t> Pack::State::copy(const SourceEntry& entry, std::uint64_t budget) {
    if (!file) {
        return fail(ErrorKind::Malformed, "entry data without an open source file");
    }
    auto want = static_cast<std::size_t>(
        std::min<std::uint64_t>({buffer.size(), entry.size - offset, budget})
    );
    auto data = std::span(buffer).first(want);
    auto read = file->readExactAt(offset, data);
    if (!read) {
        return meansSourceChanged(read.error()) ? sourceChanged()
                                                : tl::unexpected<Error>(read.error());
    }

    auto written = std::visit(
        [data](auto& target) {
            return target.write(data);
        },
        output
    );
    if (!written) {
        return tl::unexpected<Error>(written.error());
    }
    offset += want;
    totals.bytes += want;
    return std::uint64_t{want};
}

Result<void> Pack::State::list(SourceWalk& active) {
    auto listed = active.step();
    if (!listed) {
        return tl::unexpected<Error>(listed.error());
    }
    totals.totalBytes = active.bytes();
    totals.totalFiles = active.files();
    totals.totalEntries = active.entries();
    if (!*listed) {
        return {};
    }

    sources = std::move(active).take();
    walk.reset();
    totals.listed = true;
    return checkPaths(sources.entries, limits);
}

Result<bool> Pack::State::advance() {
    if (walk) {
        auto listed = list(*walk);
        if (!listed) {
            return tl::unexpected<Error>(listed.error());
        }
        return false;
    }

    std::uint64_t budget = stepSize;
    while (budget != 0 && index < sources.entries.size()) {
        const SourceEntry& entry = sources.entries[index];
        if (!open) {
            auto begun = begin(entry);
            if (!begun) {
                return tl::unexpected<Error>(begun.error());
            }
            budget -= std::min(budget, entryCost);
        }

        if (offset < entry.size && budget != 0) {
            auto copied = copy(entry, budget);
            if (!copied) {
                return tl::unexpected<Error>(copied.error());
            }
            budget -= *copied;
        }

        if (offset == entry.size) {
            file.reset();
            open = false;
            ++index;
        }
    }
    if (index < sources.entries.size()) {
        return false;
    }

    auto ended = std::visit(
        [](auto& target) {
            return target.finish();
        },
        output
    );
    if (!ended) {
        return tl::unexpected<Error>(ended.error());
    }
    finished = true;
    return true;
}

Pack::Pack(std::unique_ptr<State> state) : state_(std::move(state)) {
}

Pack::Pack(Pack&&) noexcept = default;

Pack& Pack::operator=(Pack&&) noexcept = default;

Pack::~Pack() = default;

Result<Pack>
Pack::zip(std::span<const SourceInput> inputs, const fs::path& output, const Limits& limits) {
    auto file = File::createNew(output);
    if (!file) {
        return tl::unexpected<Error>(file.error());
    }
    auto writer = zip::Writer::create(std::move(*file));
    if (!writer) {
        std::error_code ignored;
        fs::remove(output, ignored);
        return tl::unexpected<Error>(writer.error());
    }

    Output target(std::in_place_type<ZipOutput>, std::move(*writer), output);
    SourceWalk walk(inputs, limits, output, SourceLinks::FollowContained);
    return Pack(std::make_unique<State>(std::move(walk), std::move(target), limits));
}

Result<Pack> Pack::cpio(
    std::span<const SourceInput> inputs,
    PackCompression compression,
    PackSink sink,
    const Limits& limits
) {
    auto compressor = makeCompressor(compression);
    if (!compressor) {
        return tl::unexpected<Error>(compressor.error());
    }

    Output target(std::in_place_type<CpioOutput>, std::move(*compressor), std::move(sink));
    SourceWalk walk(inputs, limits);
    return Pack(std::make_unique<State>(std::move(walk), std::move(target), limits));
}

Result<bool> Pack::step() {
    State& state = *state_;
    if (state.failure) {
        return tl::unexpected<Error>(*state.failure);
    }
    if (state.finished) {
        return true;
    }

    auto advanced = state.advance();
    if (!advanced) {
        state.failure = advanced.error();
    }
    return advanced;
}

PackProgress Pack::progress() const {
    PackProgress progress = state_->totals;
    progress.outputBytes = std::visit(
        [](const auto& target) {
            return target.bytes();
        },
        state_->output
    );
    return progress;
}

const std::vector<SkippedPath>& Pack::skipped() const {
    return state_->sources.skipped;
}

}
