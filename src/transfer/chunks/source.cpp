#include "transfer/chunks/source.hpp"

#include "transfer/source/changed.hpp"
#include "transfer/source/scan.hpp"

#include <algorithm>
#include <utility>

namespace bale::transfer {

namespace {

namespace fs = std::filesystem;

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
    auto scan = SourceScan::start(inputs, options);
    if (!scan) {
        return tl::unexpected<Error>(scan.error());
    }
    while (true) {
        auto finished = scan->step();
        if (!finished) {
            return tl::unexpected<Error>(finished.error());
        }
        if (*finished) {
            return std::move(*scan).finish();
        }
    }
}

Result<std::span<const std::byte>>
ChunkSource::load(const Location& location, const ChunkKey& key) {
    if (!file_ || openEntry_ != location.entry) {
        file_.reset();
        auto opened = File::openRegularNoFollow(files_[location.entry]);
        if (!opened) {
            return meansSourceChanged(opened.error()) ? sourceChanged(opened.error().systemCode)
                                                      : tl::unexpected<Error>(opened.error());
        }
        file_.emplace(std::move(*opened));
        openEntry_ = location.entry;
    }

    auto data = std::span(buffer_).first(static_cast<std::size_t>(key.length));
    auto read = file_->readExactAt(location.offset, data);
    if (!read) {
        file_.reset();
        return meansSourceChanged(read.error()) ? sourceChanged()
                                                : tl::unexpected<Error>(read.error());
    }

    // SECURITY: only bytes matching the key leave, even if a path was swapped after hashing.
    if (archive::chunkKeyOf(data) != key) {
        file_.reset();
        return sourceChanged();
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
