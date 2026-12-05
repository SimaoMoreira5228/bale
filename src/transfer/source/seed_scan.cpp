#include "transfer/source/seed_scan.hpp"

#include "archive/chunking/chunk.hpp"
#include "fswalk/tree_walker.hpp"

#include <algorithm>
#include <cstring>
#include <system_error>
#include <utility>

#ifdef _WIN32
#include <windows.h>
#endif

namespace bale::transfer {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t readSize = std::size_t{1} << 20;
constexpr std::uint64_t stepSize = std::uint64_t{8} << 20;
constexpr std::uint64_t openCost = std::uint64_t{64} << 10;

// NOTE: std::filesystem does not report every Windows junction as a symlink.
bool redirects([[maybe_unused]] const fs::path& path) {
#ifdef _WIN32
    DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    return false;
#endif
}

}

SeedScan::SeedScan(std::span<const fs::path> sources, const ChunkingParams& chunking) :
    sources_(sources.begin(), sources.end()), cutter_(chunking),
    buffer_(std::size_t{chunking.maxLength()} + readSize) {
}

Result<bool> SeedScan::step(ChunkStore& store) {
    std::uint64_t budget = stepSize;
    while (budget != 0) {
        if (store.heldChunks() == store.catalog().keys().size()) {
            return true;
        }

        std::uint64_t cost = openCost;
        if (file_) {
            auto read = readSome(store, *file_);
            if (!read) {
                return tl::unexpected<Error>(read.error());
            }
            cost = *read;
        } else if (!files_.empty()) {
            openNext();
        } else if (!directories_.empty()) {
            Directory directory = std::move(directories_.back());
            directories_.pop_back();
            list(directory);
        } else if (nextSource_ < sources_.size()) {
            openRoot();
        } else {
            return true;
        }
        budget -= std::min(budget, cost);
    }
    return false;
}

void SeedScan::openRoot() {
    root_ = sources_[nextSource_++];
    auto status = statPath(root_, limits_);
    if (status && status->kind == WalkKind::Directory) {
        directories_.push_back({});
    } else if (status && status->kind == WalkKind::Regular) {
        start(File::openRegularNoFollow(root_));
    } else {
        ++progress_.skipped;
    }
}

void SeedScan::list(const Directory& directory) {
    std::error_code error;
    fs::path path = directory.relative.empty() ? root_ : root_ / directory.relative;
    for (fs::directory_iterator entry(path, error), end; !error && entry != end;
         entry.increment(error)) {
        std::error_code unknown;
        auto type = entry->symlink_status(unknown).type();
        fs::path relative = directory.relative / entry->path().filename();
        if (type == fs::file_type::regular) {
            files_.push_back(std::move(relative));
        } else if (
            type == fs::file_type::directory && directory.depth < limits_.maxDepth &&
            !redirects(entry->path())
        ) {
            directories_.push_back({std::move(relative), directory.depth + 1});
        } else {
            ++progress_.skipped;
        }
    }
    if (error) {
        ++progress_.skipped;
    }
}

void SeedScan::openNext() {
    fs::path relative = std::move(files_.back());
    files_.pop_back();
    start(File::openRegularBeneath(root_, relative));
}

void SeedScan::start(Result<File> file) {
    if (!file) {
        ++progress_.skipped;
        return;
    }
    auto size = file->size();
    if (!size) {
        ++progress_.skipped;
        return;
    }

    ++progress_.files;
    if (*size == 0) {
        return;
    }
    file_.emplace(std::move(*file));
    // NOTE: the size is fixed here so that a file that keeps growing cannot hold the scan.
    left_ = *size;
    offset_ = 0;
    held_ = 0;
    cutter_.reset();
}

Result<std::size_t> SeedScan::readSome(ChunkStore& store, File& file) {
    auto want = static_cast<std::size_t>(std::min<std::uint64_t>(readSize, left_));
    auto fresh = std::span(buffer_).subspan(held_, want);
    if (!file.readExactAt(offset_, fresh)) {
        file_.reset();
        ++progress_.skipped;
        return want;
    }
    offset_ += want;
    left_ -= want;
    progress_.bytes += want;

    std::size_t start = 0;
    std::size_t end = held_;
    std::span<const std::byte> rest = fresh;
    while (!rest.empty()) {
        auto cut = cutter_.next(rest);
        end += cut.size;
        rest = rest.subspan(cut.size);
        if (!cut.complete) {
            continue;
        }
        auto offered = offer(store, std::span(buffer_).subspan(start, end - start));
        if (!offered) {
            return tl::unexpected<Error>(offered.error());
        }
        start = end;
    }

    held_ = end - start;
    if (left_ != 0) {
        std::memmove(buffer_.data(), buffer_.data() + start, held_);
        return want;
    }

    file_.reset();
    if (held_ != 0) {
        auto offered = offer(store, std::span(buffer_).subspan(start, held_));
        if (!offered) {
            return tl::unexpected<Error>(offered.error());
        }
    }
    return want;
}

Result<void> SeedScan::offer(ChunkStore& store, std::span<const std::byte> chunk) {
    auto key = archive::chunkKeyOf(chunk);
    auto index = store.catalog().find(key);
    if (!index || store.holds(*index)) {
        return {};
    }

    auto stored = store.put(*index, PackedChunk{.key = key, .bytes = chunk});
    if (!stored) {
        return stored;
    }
    ++progress_.reusedChunks;
    progress_.reusedBytes += chunk.size();
    return {};
}

}
