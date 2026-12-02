#include "transfer/source_scan.hpp"

#include "base/checked.hpp"
#include "transfer/source_changed.hpp"

#include <algorithm>
#include <atomic>
#include <thread>
#include <utility>

namespace bale::transfer {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t readSize = std::size_t{1} << 20;
constexpr std::uint64_t segmentSize = std::uint64_t{8} << 20;
constexpr std::uint64_t stepSize = std::uint64_t{8} << 20;
constexpr std::uint64_t openCost = std::uint64_t{64} << 10;

struct Scanned {
    std::string path;
    std::string target;
    fs::path source;
    std::uint64_t size = 0;
    std::optional<std::int64_t> mtimeNanoseconds;
    std::optional<std::uint32_t> mode;
    EntryKind kind = EntryKind::Regular;
};

struct Segment {
    std::size_t entry = 0;
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
    std::vector<ChunkKey> keys;
    std::optional<Error> error;
};

struct Lane {
    explicit Lane(const ChunkingParams& chunking) : cutter(chunking), buffer(readSize) {
    }

    Blake3 hasher{HashDomain::Chunk};
    archive::ChunkCutter cutter;
    std::vector<std::byte> buffer;
    std::optional<File> file;
    Segment* segment = nullptr;
    std::uint64_t done = 0;
    std::uint64_t pending = 0;
    std::uint64_t hashed = 0;
};

fs::path joined(const fs::path& root, std::string_view relative) {
    return root / fs::path(std::u8string(relative.begin(), relative.end()));
}

Scanned scannedFrom(const WalkEntry& entry, std::string path, fs::path source) {
    Scanned scanned{
        .path = std::move(path),
        .target = std::string(entry.target),
        .source = std::move(source),
        .size = entry.size,
        .mtimeNanoseconds = entry.mtimeNanoseconds,
        .mode = entry.mode,
    };
    if (entry.kind == WalkKind::Directory) {
        scanned.kind = EntryKind::Directory;
    } else if (entry.kind == WalkKind::Symlink) {
        scanned.kind = EntryKind::Symlink;
    }
    return scanned;
}

Result<void> walkInput(
    const SourceInput& input,
    const Limits& limits,
    std::vector<Scanned>& out,
    std::vector<SkippedPath>& skipped
) {
    WalkOptions options;
    options.limits = limits;
    options.hardLinks = false;
    auto walker = TreeWalker::open(input.path, options);
    if (!walker) {
        return tl::unexpected<Error>(walker.error());
    }

    std::string prefix = input.name.empty() ? std::string() : input.name + '/';
    while (true) {
        auto next = walker->next();
        if (!next) {
            return tl::unexpected<Error>(next.error());
        }
        if (*next == nullptr) {
            break;
        }
        if (out.size() >= limits.maxEntries) {
            return fail(ErrorKind::LimitExceeded, "entry count limit exceeded");
        }

        const WalkEntry& entry = **next;
        out.push_back(scannedFrom(entry, prefix + std::string(entry.path), {}));
        if (entry.kind == WalkKind::Regular) {
            out.back().source = joined(input.path, entry.path);
        }
    }

    for (const auto& item : walker->skipped()) {
        skipped.push_back(SkippedPath{.path = prefix + item.path, .reason = item.reason});
    }
    return {};
}

Result<void> collect(
    const SourceInput& input,
    const Limits& limits,
    std::vector<Scanned>& out,
    std::vector<SkippedPath>& skipped
) {
    if (input.name.find('/') != std::string::npos) {
        return fail(ErrorKind::UnsafePath, "input name must be a single path component");
    }

    auto status = statPath(input.path, limits);
    if (!status) {
        return tl::unexpected<Error>(status.error());
    }
    bool directory = status->kind == WalkKind::Directory;
    if (input.name.empty() && !directory) {
        return fail(ErrorKind::UnsafePath, "only a directory input may omit its name");
    }

    if (!input.name.empty()) {
        WalkEntry root{
            .target = status->target,
            .size = status->size,
            .mtimeNanoseconds = status->mtimeNanoseconds,
            .mode = status->mode,
            .kind = status->kind,
        };
        out.push_back(scannedFrom(root, input.name, input.path));
    }
    if (!directory) {
        return {};
    }
    return walkInput(input, limits, out, skipped);
}

Result<void> checkTotals(const std::vector<Scanned>& entries, const Limits& limits) {
    auto duplicate = std::ranges::adjacent_find(entries, {}, &Scanned::path);
    if (duplicate != entries.end()) {
        return fail(ErrorKind::Malformed, "two inputs produce the same path");
    }

    Budget budget(limits);
    for (const auto& entry : entries) {
        auto charged = budget.chargeEntry();
        if (charged && entry.kind == EntryKind::Regular) {
            charged = budget.chargeBytes(entry.size);
        }
        if (!charged) {
            return charged;
        }
    }
    return {};
}

std::vector<Segment>
planSegments(const std::vector<Scanned>& entries, const ChunkingParams& chunking) {
    std::uint64_t stride = 0;
    if (chunking.policy == archive::ChunkPolicy::Fixed) {
        stride = std::max<std::uint64_t>(1, segmentSize / chunking.chunkSize) * chunking.chunkSize;
    }

    std::vector<Segment> segments;
    for (std::size_t index = 0; index < entries.size(); ++index) {
        const Scanned& entry = entries[index];
        if (entry.kind != EntryKind::Regular) {
            continue;
        }

        std::uint64_t step = stride == 0 ? entry.size : stride;
        std::uint64_t offset = 0;
        do {
            std::uint64_t length = std::min(step, entry.size - offset);
            Segment& segment = segments.emplace_back();
            segment.entry = index;
            segment.offset = offset;
            segment.length = length;
            offset += length;
        } while (offset < entry.size);
    }
    return segments;
}

Result<void> openSegment(Lane& lane, const Scanned& entry, Segment& segment) {
    auto file = File::openRegularNoFollow(entry.source);
    if (!file) {
        return meansSourceChanged(file.error()) ? sourceChanged(file.error().systemCode)
                                                : tl::unexpected<Error>(file.error());
    }
    auto size = file->size();
    if (!size) {
        return tl::unexpected<Error>(size.error());
    }
    if (*size != entry.size) {
        return sourceChanged();
    }

    lane.file.emplace(std::move(*file));
    lane.segment = &segment;
    lane.hasher.reset();
    lane.cutter.reset();
    lane.done = 0;
    lane.pending = 0;
    return {};
}

void emitKey(Lane& lane) {
    lane.segment->keys.push_back(ChunkKey{.digest = lane.hasher.digest(), .length = lane.pending});
    lane.hasher.reset();
    lane.pending = 0;
}

Result<void> hashSome(Lane& lane, std::size_t want) {
    if (!lane.file) {
        return sourceChanged();
    }
    auto data = std::span(lane.buffer).first(want);
    auto read = lane.file->readExactAt(lane.segment->offset + lane.done, data);
    if (!read) {
        return meansSourceChanged(read.error()) ? sourceChanged() : read;
    }
    lane.done += want;
    lane.hashed += want;

    std::span<const std::byte> rest = data;
    while (!rest.empty()) {
        auto cut = lane.cutter.next(rest);
        lane.hasher.update(rest.first(cut.size));
        lane.pending += cut.size;
        rest = rest.subspan(cut.size);
        if (cut.complete) {
            emitKey(lane);
        }
    }
    return {};
}

}

struct SourceScan::State {
    State(const SourceOptions& chosen, ChunkPacker created) :
        options(chosen), packer(std::move(created)) {
    }

    void run(Lane& lane);

    [[nodiscard]] bool hashed() const {
        return !failed.load() && next.load() >= segments.size() &&
            std::ranges::all_of(lanes, [](const Lane& lane) {
                return lane.segment == nullptr;
            });
    }

    SourceOptions options;
    ChunkPacker packer;
    std::vector<Scanned> scanned;
    std::vector<SkippedPath> skipped;
    std::vector<Segment> segments;
    std::vector<Lane> lanes;
    std::atomic<std::size_t> next = 0;
    std::atomic<bool> failed = false;
    std::uint64_t totalBytes = 0;
};

void SourceScan::State::run(Lane& lane) {
    std::uint64_t budget = stepSize;
    while (budget != 0 && !failed.load()) {
        if (lane.segment == nullptr) {
            std::size_t index = next.fetch_add(1);
            if (index >= segments.size()) {
                return;
            }
            Segment& segment = segments[index];
            auto opened = openSegment(lane, scanned[segment.entry], segment);
            if (!opened) {
                segment.error = opened.error();
                failed.store(true);
                return;
            }
            budget -= std::min(budget, openCost);
        }

        std::uint64_t left = lane.segment->length - lane.done;
        auto want =
            static_cast<std::size_t>(std::min<std::uint64_t>({lane.buffer.size(), left, budget}));
        if (want != 0) {
            auto hashed = hashSome(lane, want);
            if (!hashed) {
                lane.segment->error = hashed.error();
                failed.store(true);
                return;
            }
            budget -= want;
        }

        if (lane.done == lane.segment->length) {
            if (lane.pending != 0) {
                emitKey(lane);
            }
            lane.file.reset();
            lane.segment = nullptr;
        }
    }
}

SourceScan::SourceScan(std::unique_ptr<State> state) : state_(std::move(state)) {
}

SourceScan::SourceScan(SourceScan&&) noexcept = default;

SourceScan& SourceScan::operator=(SourceScan&&) noexcept = default;

SourceScan::~SourceScan() = default;

Result<SourceScan>
SourceScan::start(std::span<const SourceInput> inputs, const SourceOptions& options) {
    auto chunking = archive::validateChunking(options.chunking);
    if (!chunking) {
        return tl::unexpected<Error>(chunking.error());
    }
    if (options.workers == 0 || options.workers > archive::maxWorkers) {
        return fail(ErrorKind::LimitExceeded, "worker count outside the supported range");
    }
    auto packer = ChunkPacker::create(options.compression, options.chunking.maxLength());
    if (!packer) {
        return tl::unexpected<Error>(packer.error());
    }

    auto state = std::make_unique<State>(options, std::move(*packer));
    for (const auto& input : inputs) {
        auto collected = collect(input, options.limits, state->scanned, state->skipped);
        if (!collected) {
            return tl::unexpected<Error>(collected.error());
        }
    }
    std::ranges::sort(state->scanned, {}, &Scanned::path);
    auto totals = checkTotals(state->scanned, options.limits);
    if (!totals) {
        return tl::unexpected<Error>(totals.error());
    }

    state->segments = planSegments(state->scanned, options.chunking);
    for (const auto& segment : state->segments) {
        state->totalBytes += segment.length;
    }

    std::size_t laneCount = std::min<std::size_t>(options.workers, state->segments.size());
    state->lanes.reserve(laneCount);
    for (std::size_t index = 0; index < laneCount; ++index) {
        state->lanes.emplace_back(options.chunking);
    }
    return SourceScan(std::move(state));
}

Result<bool> SourceScan::step() {
    State& state = *state_;
    std::size_t claimed = std::min(state.next.load(), state.segments.size());
    std::size_t unclaimed = state.segments.size() - claimed;

    std::vector<Lane*> busy;
    for (auto& lane : state.lanes) {
        if (lane.segment != nullptr) {
            busy.push_back(&lane);
        } else if (unclaimed != 0) {
            busy.push_back(&lane);
            --unclaimed;
        }
    }

    if (!state.failed.load() && !busy.empty()) {
        std::vector<std::thread> threads;
        for (std::size_t index = 1; index < busy.size(); ++index) {
            threads.emplace_back([&state, lane = busy[index]] {
                state.run(*lane);
            });
        }
        state.run(*busy.front());
        for (auto& thread : threads) {
            thread.join();
        }
    }

    for (const auto& segment : state.segments) {
        if (segment.error) {
            return tl::unexpected<Error>(*segment.error);
        }
    }
    return state.hashed();
}

ScanProgress SourceScan::progress() const {
    ScanProgress progress{.totalBytes = state_->totalBytes};
    for (const auto& lane : state_->lanes) {
        progress.hashedBytes += lane.hashed;
    }
    return progress;
}

Result<ChunkSource> SourceScan::finish() && {
    State& state = *state_;
    if (!state.hashed()) {
        return fail(ErrorKind::Truncated, "source scan is not finished");
    }

    std::vector<ChunkKey> chunks;
    std::vector<ManifestEntry> entries;
    entries.reserve(state.scanned.size());
    auto segment = state.segments.begin();
    for (std::size_t index = 0; index < state.scanned.size(); ++index) {
        const Scanned& item = state.scanned[index];
        ManifestEntry& entry = entries.emplace_back();
        entry.path = item.path;
        entry.target = item.target;
        entry.size = item.kind == EntryKind::Regular ? item.size : 0;
        entry.mtimeNanoseconds = item.mtimeNanoseconds;
        entry.mode = item.mode;
        entry.kind = item.kind;
        entry.firstChunk = static_cast<std::uint32_t>(chunks.size());
        for (; segment != state.segments.end() && segment->entry == index; ++segment) {
            chunks.insert(chunks.end(), segment->keys.begin(), segment->keys.end());
        }
        if (!checkedCast<std::uint32_t>(chunks.size())) {
            return fail(ErrorKind::LimitExceeded, "too many chunk references");
        }
        entry.chunkCount = static_cast<std::uint32_t>(chunks.size()) - entry.firstChunk;
    }

    auto encoded = encodeManifest(state.options.chunking, entries, chunks);
    if (!encoded) {
        return tl::unexpected<Error>(encoded.error());
    }
    auto manifest = Manifest::decode(std::move(*encoded), state.options.limits);
    if (!manifest) {
        return tl::unexpected<Error>(manifest.error());
    }

    std::vector<fs::path> files;
    files.reserve(state.scanned.size());
    for (auto& item : state.scanned) {
        files.push_back(std::move(item.source));
    }
    return ChunkSource(
        std::move(*manifest),
        std::move(state.packer),
        std::move(files),
        std::move(state.skipped)
    );
}

}
