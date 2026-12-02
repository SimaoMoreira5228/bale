#include "transfer/chunk_source.hpp"

#include "base/checked.hpp"

#include <algorithm>
#include <atomic>
#include <system_error>
#include <thread>
#include <utility>

namespace bale::transfer {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t readSize = std::size_t{1} << 20;
constexpr std::uint64_t segmentSize = std::uint64_t{8} << 20;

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

tl::unexpected<Error> changed(int systemCode = 0) {
    return tl::unexpected<Error>(Error{
        .kind = ErrorKind::Integrity,
        .what = "source file changed since hashing",
        .systemCode = systemCode,
    });
}

bool meansChanged(const Error& error) {
    if (error.kind == ErrorKind::Unsupported || error.kind == ErrorKind::Truncated) {
        return true;
    }
    std::error_code code(error.systemCode, std::system_category());
    return code == std::errc::no_such_file_or_directory || code == std::errc::not_a_directory ||
        code == std::errc::too_many_symbolic_link_levels || code == std::errc::too_many_links;
}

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

Result<void> hashSegment(
    const Scanned& entry,
    Segment& segment,
    archive::ChunkCutter& cutter,
    std::span<std::byte> buffer
) {
    auto file = File::openRegularNoFollow(entry.source);
    if (!file) {
        return meansChanged(file.error()) ? changed(file.error().systemCode)
                                          : tl::unexpected<Error>(file.error());
    }
    auto size = file->size();
    if (!size) {
        return tl::unexpected<Error>(size.error());
    }
    if (*size != entry.size) {
        return changed();
    }

    Blake3 hasher(HashDomain::Chunk);
    cutter.reset();
    std::uint64_t pending = 0;
    auto emit = [&] {
        segment.keys.push_back(ChunkKey{.digest = hasher.digest(), .length = pending});
        hasher.reset();
        pending = 0;
    };

    std::uint64_t done = 0;
    while (done < segment.length) {
        auto want =
            static_cast<std::size_t>(std::min<std::uint64_t>(buffer.size(), segment.length - done));
        auto data = buffer.first(want);
        auto read = file->readExactAt(segment.offset + done, data);
        if (!read) {
            return meansChanged(read.error()) ? changed() : read;
        }
        done += want;

        std::span<const std::byte> rest = data;
        while (!rest.empty()) {
            auto cut = cutter.next(rest);
            hasher.update(rest.first(cut.size));
            pending += cut.size;
            rest = rest.subspan(cut.size);
            if (cut.complete) {
                emit();
            }
        }
    }
    if (pending != 0) {
        emit();
    }
    return {};
}

Result<void> hashSegments(
    const std::vector<Scanned>& entries,
    std::vector<Segment>& segments,
    const ChunkingParams& chunking,
    std::uint32_t workers
) {
    std::atomic<std::size_t> next = 0;
    std::atomic<bool> failed = false;
    auto work = [&] {
        std::vector<std::byte> buffer(readSize);
        archive::ChunkCutter cutter(chunking);
        while (!failed.load()) {
            std::size_t index = next.fetch_add(1);
            if (index >= segments.size()) {
                return;
            }
            Segment& segment = segments[index];
            auto hashed = hashSegment(entries[segment.entry], segment, cutter, buffer);
            if (!hashed) {
                segment.error = hashed.error();
                failed.store(true);
            }
        }
    };

    std::size_t threadCount = std::min<std::size_t>(workers, segments.size());
    std::vector<std::thread> threads;
    for (std::size_t index = 1; index < threadCount; ++index) {
        threads.emplace_back(work);
    }
    work();
    for (auto& thread : threads) {
        thread.join();
    }

    for (const auto& segment : segments) {
        if (segment.error) {
            return tl::unexpected<Error>(*segment.error);
        }
    }
    return {};
}

}

ChunkSource::ChunkSource(
    Manifest manifest,
    ChunkPacker packer,
    std::vector<fs::path> files,
    std::vector<SkippedPath> skipped
) :
    manifest_(std::move(manifest)), packer_(std::move(packer)), files_(std::move(files)),
    skipped_(std::move(skipped)), buffer_(manifest_.chunking().maxLength()) {
    locations_.reserve(manifest_.chunks().size());
    auto entries = manifest_.entries();
    for (std::uint32_t index = 0; index < entries.size(); ++index) {
        std::uint64_t offset = 0;
        std::uint32_t chunk = entries[index].firstChunk;
        for (const auto& key : manifest_.chunksOf(entries[index])) {
            locations_.push_back(Location{.offset = offset, .chunk = chunk++, .entry = index});
            offset += key.length;
        }
    }
    std::ranges::sort(locations_, {}, [this](const Location& location) {
        return manifest_.chunks()[location.chunk];
    });
}

Result<ChunkSource>
ChunkSource::open(std::span<const SourceInput> inputs, const SourceOptions& options) {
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

    std::vector<Scanned> scanned;
    std::vector<SkippedPath> skipped;
    for (const auto& input : inputs) {
        auto collected = collect(input, options.limits, scanned, skipped);
        if (!collected) {
            return tl::unexpected<Error>(collected.error());
        }
    }
    std::ranges::sort(scanned, {}, &Scanned::path);
    auto totals = checkTotals(scanned, options.limits);
    if (!totals) {
        return tl::unexpected<Error>(totals.error());
    }

    auto segments = planSegments(scanned, options.chunking);
    auto hashed = hashSegments(scanned, segments, options.chunking, options.workers);
    if (!hashed) {
        return tl::unexpected<Error>(hashed.error());
    }

    std::vector<ChunkKey> chunks;
    std::vector<ManifestEntry> entries;
    entries.reserve(scanned.size());
    auto segment = segments.begin();
    for (std::size_t index = 0; index < scanned.size(); ++index) {
        const Scanned& item = scanned[index];
        ManifestEntry& entry = entries.emplace_back();
        entry.path = item.path;
        entry.target = item.target;
        entry.size = item.kind == EntryKind::Regular ? item.size : 0;
        entry.mtimeNanoseconds = item.mtimeNanoseconds;
        entry.mode = item.mode;
        entry.kind = item.kind;
        entry.firstChunk = static_cast<std::uint32_t>(chunks.size());
        for (; segment != segments.end() && segment->entry == index; ++segment) {
            chunks.insert(chunks.end(), segment->keys.begin(), segment->keys.end());
        }
        if (!checkedCast<std::uint32_t>(chunks.size())) {
            return fail(ErrorKind::LimitExceeded, "too many chunk references");
        }
        entry.chunkCount = static_cast<std::uint32_t>(chunks.size()) - entry.firstChunk;
    }

    auto encoded = encodeManifest(options.chunking, entries, chunks);
    if (!encoded) {
        return tl::unexpected<Error>(encoded.error());
    }
    auto manifest = Manifest::decode(std::move(*encoded), options.limits);
    if (!manifest) {
        return tl::unexpected<Error>(manifest.error());
    }

    std::vector<fs::path> files;
    files.reserve(scanned.size());
    for (auto& item : scanned) {
        files.push_back(std::move(item.source));
    }
    return ChunkSource(
        std::move(*manifest),
        std::move(*packer),
        std::move(files),
        std::move(skipped)
    );
}

Result<std::span<const std::byte>>
ChunkSource::load(const Location& location, const ChunkKey& key) {
    if (!file_ || openEntry_ != location.entry) {
        file_.reset();
        auto opened = File::openRegularNoFollow(files_[location.entry]);
        if (!opened) {
            return meansChanged(opened.error()) ? changed(opened.error().systemCode)
                                                : tl::unexpected<Error>(opened.error());
        }
        file_.emplace(std::move(*opened));
        openEntry_ = location.entry;
    }

    auto data = std::span(buffer_).first(static_cast<std::size_t>(key.length));
    auto read = file_->readExactAt(location.offset, data);
    if (!read) {
        file_.reset();
        return meansChanged(read.error()) ? changed() : tl::unexpected<Error>(read.error());
    }

    // SECURITY: only bytes matching the key leave, even if a path was swapped after hashing.
    if (archive::chunkKeyOf(data) != key) {
        file_.reset();
        return changed();
    }
    return std::span<const std::byte>(data);
}

Result<PackedChunk> ChunkSource::read(const ChunkKey& key) {
    auto matches = std::ranges::equal_range(locations_, key, {}, [this](const Location& location) {
        return manifest_.chunks()[location.chunk];
    });
    if (matches.empty()) {
        return fail(ErrorKind::Malformed, "chunk is not part of the manifest");
    }

    Error last{.kind = ErrorKind::Integrity, .what = "source file changed since hashing"};
    for (const auto& location : matches) {
        auto data = load(location, key);
        if (data) {
            return packer_.pack(key, *data);
        }
        last = data.error();
    }
    return tl::unexpected<Error>(last);
}

}
