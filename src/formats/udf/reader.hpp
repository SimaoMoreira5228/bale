#pragma once

#include "base/error.hpp"
#include "formats/udf/header.hpp"
#include "formats/udf/volume.hpp"
#include "io/chunk_sink.hpp"
#include "io/file.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace bale::udf {

struct Extent {
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
    bool hole = false;
};

struct Entry {
    std::string_view name;
    std::string_view linkTarget;
    std::string_view embedded;
    std::uint64_t size = 0;
    std::int64_t mtimeSeconds = 0;
    std::uint32_t mode = 0;
    EntryKind kind = EntryKind::Regular;
    std::size_t extentBegin = 0;
    std::size_t extentEnd = 0;
};

[[nodiscard]] Result<std::string>
decodeSymlinkTarget(std::span<const std::byte> data, std::uint32_t maxBytes = 4096);

class Reader {
  public:
    [[nodiscard]] static Result<Reader> open(File file, const Limits& limits = {});

    Reader(const Reader&) = delete;
    Reader& operator=(const Reader&) = delete;
    Reader(Reader&&) noexcept = default;
    Reader& operator=(Reader&&) noexcept = default;

    [[nodiscard]] std::uint64_t entryCount() const {
        return entries_.size();
    }

    [[nodiscard]] std::span<const Entry> entries() const {
        return entries_;
    }

    template <ChunkSink Sink>
    [[nodiscard]] Result<void>
    streamEntry(const Entry& entry, std::span<std::byte> scratch, Sink&& sink) {
        if (!entry.embedded.empty()) {
            return sink(
                std::span<const std::byte>(
                    reinterpret_cast<const std::byte*>(entry.embedded.data()),
                    entry.embedded.size()
                )
            );
        }
        if (entry.kind != EntryKind::Regular || entry.size == 0) {
            return {};
        }
        if (scratch.empty()) {
            return fail(ErrorKind::LimitExceeded, "scratch buffer is empty");
        }

        std::uint64_t remaining = entry.size;
        for (std::size_t index = entry.extentBegin; index < entry.extentEnd && remaining > 0;
             ++index) {
            const Extent& extent = extents_[index];
            std::uint64_t take = extent.length < remaining ? extent.length : remaining;
            if (extent.hole) {
                std::fill(scratch.begin(), scratch.end(), std::byte{0});
                while (take > 0) {
                    std::size_t chunk =
                        static_cast<std::size_t>(take < scratch.size() ? take : scratch.size());
                    auto sunk = sink(std::span<const std::byte>(scratch.data(), chunk));
                    if (!sunk) {
                        return sunk;
                    }
                    take -= chunk;
                    remaining -= chunk;
                }
                continue;
            }

            std::uint64_t position = extent.offset;
            while (take > 0) {
                std::size_t chunk =
                    static_cast<std::size_t>(take < scratch.size() ? take : scratch.size());
                auto count = file_.readAt(position, scratch.first(chunk));
                if (!count) {
                    return tl::unexpected<Error>(count.error());
                }
                if (*count == 0) {
                    return fail(ErrorKind::Truncated, "UDF file ends inside its extent", position);
                }

                auto sunk = sink(std::span<const std::byte>(scratch.data(), *count));
                if (!sunk) {
                    return sunk;
                }
                position += *count;
                take -= *count;
                remaining -= *count;
            }
        }

        if (remaining != 0) {
            return fail(ErrorKind::Malformed, "UDF extent map does not cover the file");
        }
        return {};
    }

  private:
    struct RawExtent {
        std::uint8_t type = 0;
        std::uint32_t length = 0;
        std::uint32_t block = 0;
        std::uint16_t partition = 0;
    };

    struct FileEntry {
        std::uint8_t type = 0;
        std::uint16_t flags = 0;
        std::uint32_t permissions = 0;
        std::uint64_t informationLength = 0;
        std::int64_t mtimeSeconds = 0;
        bool embedded = false;
        std::span<const std::byte> embeddedData;
        std::vector<Extent> extents;
    };

    Reader(File file, VolumeInfo volume, const Limits& limits) :
        file_(std::move(file)), volume_(std::move(volume)), limits_(limits) {
    }

    [[nodiscard]] Result<void> walk();
    [[nodiscard]] Result<void> walkDirectory(
        const FileEntry& directory,
        std::string_view parent,
        std::uint32_t depth,
        std::unordered_set<std::uint64_t>& visited
    );
    [[nodiscard]] Result<FileEntry>
    readFileEntry(std::uint32_t block, std::uint16_t partition, std::uint32_t length);
    [[nodiscard]] Result<std::vector<std::byte>>
    readData(const FileEntry& entry, std::uint64_t maxBytes);
    [[nodiscard]] Result<void> addEntry(
        std::string path,
        EntryKind kind,
        std::uint64_t size,
        const FileEntry& fileEntry,
        std::string_view target,
        std::span<const std::byte> embeddedData
    );

    File file_;
    VolumeInfo volume_;
    Limits limits_;
    std::vector<Entry> entries_;
    std::vector<Extent> extents_;
    std::deque<std::string> names_;
    std::deque<std::string> targets_;
    std::deque<std::string> embedded_;
    std::vector<std::byte> buffer_;
    std::uint64_t totalBytes_ = 0;
};

}
