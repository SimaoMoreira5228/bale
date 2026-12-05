#include "transfer/source/scan.hpp"

#include "base/checked.hpp"
#include "transfer/source/changed.hpp"

#include <algorithm>
#include <atomic>
#include <exception>
#include <thread>
#include <utility>

namespace bale::transfer {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t readSize = std::size_t{1} << 20;
constexpr std::uint64_t segmentSize = std::uint64_t{8} << 20;
constexpr std::uint64_t stepSize = std::uint64_t{8} << 20;
constexpr std::uint64_t openCost = std::uint64_t{64} << 10;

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
    std::exception_ptr thrown;
};

class Workers {
  public:
    Workers() = default;
    Workers(const Workers&) = delete;
    Workers& operator=(const Workers&) = delete;

    ~Workers() {
        for (auto& thread : threads_) {
            thread.join();
        }
    }

    template <typename Task> void spawn(Task&& task) {
        threads_.emplace_back(std::forward<Task>(task));
    }

  private:
    std::vector<std::thread> threads_;
};

std::vector<Segment>
planSegments(const std::vector<SourceEntry>& entries, const ChunkingParams& chunking) {
    std::uint64_t stride = 0;
    if (chunking.policy == archive::ChunkPolicy::Fixed) {
        stride = std::max<std::uint64_t>(1, segmentSize / chunking.chunkSize) * chunking.chunkSize;
    }

    std::vector<Segment> segments;
    for (std::size_t index = 0; index < entries.size(); ++index) {
        const SourceEntry& entry = entries[index];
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

Result<void> openSegment(Lane& lane, const SourceEntry& entry, Segment& segment) {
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

    [[nodiscard]] Result<bool> advance();
    [[nodiscard]] Result<void> list(SourceWalk& active);
    [[nodiscard]] Result<bool> hash();
    void run(Lane& lane);
    void guardedRun(Lane& lane) noexcept;

    [[nodiscard]] bool hashed() const {
        return !walk && !failed.load() && next.load() >= segments.size() &&
            std::ranges::all_of(lanes, [](const Lane& lane) {
                return lane.segment == nullptr;
            });
    }

    SourceOptions options;
    ChunkPacker packer;
    std::optional<SourceWalk> walk;
    std::optional<Error> failure;
    SourceList sources;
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
            auto opened = openSegment(lane, sources.entries[segment.entry], segment);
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

void SourceScan::State::guardedRun(Lane& lane) noexcept {
    try {
        run(lane);
    } catch (...) {
        lane.thrown = std::current_exception();
        failed.store(true);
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
    state->walk.emplace(inputs, options.limits);
    return SourceScan(std::move(state));
}

Result<void> SourceScan::State::list(SourceWalk& active) {
    auto listed = active.step();
    if (!listed) {
        return tl::unexpected<Error>(listed.error());
    }
    if (!*listed) {
        return {};
    }

    sources = std::move(active).take();
    walk.reset();
    segments = planSegments(sources.entries, options.chunking);
    for (const auto& segment : segments) {
        totalBytes += segment.length;
    }

    std::size_t laneCount = std::min<std::size_t>(options.workers, segments.size());
    lanes.reserve(laneCount);
    for (std::size_t index = 0; index < laneCount; ++index) {
        lanes.emplace_back(options.chunking);
    }
    return {};
}

Result<bool> SourceScan::State::hash() {
    std::size_t claimed = std::min(next.load(), segments.size());
    std::size_t unclaimed = segments.size() - claimed;

    std::vector<Lane*> busy;
    for (auto& lane : lanes) {
        if (lane.segment != nullptr) {
            busy.push_back(&lane);
        } else if (unclaimed != 0) {
            busy.push_back(&lane);
            --unclaimed;
        }
    }

    if (!failed.load() && !busy.empty()) {
        {
            Workers workers;
            for (std::size_t index = 1; index < busy.size(); ++index) {
                workers.spawn([this, lane = busy[index]] {
                    guardedRun(*lane);
                });
            }
            guardedRun(*busy.front());
        }
        for (const Lane* lane : busy) {
            if (lane->thrown) {
                std::rethrow_exception(lane->thrown);
            }
        }
    }

    for (const auto& segment : segments) {
        if (segment.error) {
            return tl::unexpected<Error>(*segment.error);
        }
    }
    return hashed();
}

Result<bool> SourceScan::State::advance() {
    if (!walk) {
        return hash();
    }
    auto listed = list(*walk);
    if (!listed) {
        return tl::unexpected<Error>(listed.error());
    }
    return hashed();
}

Result<bool> SourceScan::step() {
    State& state = *state_;
    if (state.failure) {
        return tl::unexpected<Error>(*state.failure);
    }

    auto advanced = state.advance();
    if (!advanced) {
        state.failure = advanced.error();
    }
    return advanced;
}

ScanProgress SourceScan::progress() const {
    if (state_->walk) {
        return {.totalBytes = state_->walk->bytes(), .entries = state_->walk->entries()};
    }

    ScanProgress progress{
        .totalBytes = state_->totalBytes,
        .entries = state_->sources.entries.size(),
        .listed = true,
    };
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
    entries.reserve(state.sources.entries.size());
    auto segment = state.segments.begin();
    for (std::size_t index = 0; index < state.sources.entries.size(); ++index) {
        const SourceEntry& item = state.sources.entries[index];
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
    files.reserve(state.sources.entries.size());
    for (auto& item : state.sources.entries) {
        files.push_back(std::move(item.source));
    }
    return ChunkSource(
        std::move(*manifest),
        std::move(state.packer),
        std::move(files),
        std::move(state.sources.skipped)
    );
}

}
