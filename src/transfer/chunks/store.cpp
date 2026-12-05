#include "transfer/chunks/store.hpp"

#include "base/endian.hpp"
#include "checksum/crc.hpp"
#include "fswalk/tree_walker.hpp"

#include <algorithm>
#include <array>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace bale::transfer {

namespace {

// NOTE: on disk: magic and manifest digest, then records of a header (stored size, chunk length,
// NOTE: codec, digest, body CRC32C, header CRC32C; little endian) and the chunk as received.
constexpr std::string_view magic = "BALEPRT1";
constexpr std::size_t fileHeaderSize = magic.size() + blake3DigestSize;

constexpr std::size_t lengthAt = 4;
constexpr std::size_t codecAt = 8;
constexpr std::size_t digestAt = 12;
constexpr std::size_t bodyCrcAt = digestAt + blake3DigestSize;
constexpr std::size_t headerCrcAt = bodyCrcAt + 4;
constexpr std::size_t recordHeaderSize = headerCrcAt + 4;

constexpr std::string_view stateSuffix = ".bale-partial";

constexpr std::uint64_t resumeStep = std::uint64_t{16} << 20;

using RecordHeader = std::array<std::byte, recordHeaderSize>;
using FileHeader = std::array<std::byte, fileHeaderSize>;

std::string fileName(const Blake3Digest& digest) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string name;
    for (std::byte byte : digest) {
        auto value = std::to_integer<unsigned>(byte);
        name.push_back(digits[value >> 4]);
        name.push_back(digits[value & 0xF]);
    }
    return name.append(stateSuffix);
}

bool isStateName(std::string_view name) {
    if (name.size() != 2 * blake3DigestSize + stateSuffix.size() || !name.ends_with(stateSuffix)) {
        return false;
    }
    name.remove_suffix(stateSuffix.size());
    return name.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}

std::int64_t nowSeconds() {
    auto since = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::seconds>(since).count();
}

std::optional<PartialState> stateAt(const std::filesystem::path& path) {
    std::u8string wide = path.filename().u8string();
    std::string name(wide.begin(), wide.end());
    if (!isStateName(name)) {
        return std::nullopt;
    }
    auto status = statPath(path);
    if (!status || status->kind != WalkKind::Regular) {
        return std::nullopt;
    }
    std::optional<std::int64_t> modified = status->mtimeNanoseconds;
    if (!modified) {
        return std::nullopt;
    }
    return PartialState{
        .name = std::move(name),
        .size = status->size,
        .lastUsedSeconds = *modified / 1'000'000'000,
    };
}

FileHeader fileHeaderOf(const Blake3Digest& digest) {
    FileHeader header{};
    auto text = std::as_bytes(std::span(magic));
    auto rest = std::ranges::copy(text, header.begin()).out;
    std::ranges::copy(digest, rest);
    return header;
}

}

Result<std::vector<PartialState>> listPartialStates(const std::filesystem::path& directory) {
    std::vector<PartialState> states;
    std::error_code error;
    std::filesystem::directory_iterator entry(directory, error);
    if (error == std::errc::no_such_file_or_directory) {
        return states;
    }
    for (; !error && entry != std::filesystem::directory_iterator(); entry.increment(error)) {
        auto state = stateAt(entry->path());
        if (state) {
            states.push_back(std::move(*state));
        }
    }
    if (error) {
        return tl::unexpected<Error>(Error{
            .kind = ErrorKind::Io,
            .what = "cannot read the state directory",
            .systemCode = error.value(),
        });
    }
    std::ranges::sort(states, {}, &PartialState::name);
    return states;
}

Result<PrunedStates>
prunePartialStates(const std::filesystem::path& directory, std::chrono::seconds minimumAge) {
    auto states = listPartialStates(directory);
    if (!states) {
        return tl::unexpected<Error>(states.error());
    }

    PrunedStates pruned;
    for (const auto& listed : *states) {
        auto path = directory / listed.name;
        auto file = File::openExistingExclusive(path);
        if (!file) {
            continue;
        }

        auto state = stateAt(path);
        std::uint64_t size = state ? state->size : listed.size;
        std::int64_t lastUsed = state ? state->lastUsedSeconds : listed.lastUsedSeconds;
        if (nowSeconds() - lastUsed < minimumAge.count()) {
            continue;
        }
        auto removed = file->removeExclusive(path);
        if (!removed) {
            return tl::unexpected<Error>(removed.error());
        }
        ++pruned.states;
        pruned.bytes += size;
    }
    return pruned;
}

ChunkStore::ChunkStore(std::filesystem::path path, File file, ChunkCatalog catalog) :
    path_(std::move(path)), file_(std::move(file)), catalog_(std::move(catalog)),
    slots_(catalog_.keys().size()) {
}

Result<ChunkStore>
ChunkStore::open(const std::filesystem::path& directory, const Manifest& manifest) {
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if (error) {
        return tl::unexpected<Error>(Error{
            .kind = ErrorKind::Io,
            .what = "cannot create the state directory",
            .systemCode = error.value(),
        });
    }

    auto path = directory / fileName(manifest.digest());
    auto file = File::openExclusive(path);
    if (!file) {
        return tl::unexpected<Error>(file.error());
    }
    auto touched = file->touch();
    if (!touched) {
        return tl::unexpected<Error>(touched.error());
    }
    auto size = file->size();
    if (!size) {
        return tl::unexpected<Error>(size.error());
    }
    ChunkStore store(std::move(path), std::move(*file), ChunkCatalog(manifest));

    FileHeader found{};
    bool usable = *size >= fileHeaderSize;
    if (usable) {
        auto read = store.file_.readExactAt(0, found);
        if (!read) {
            return tl::unexpected<Error>(read.error());
        }
        usable = found == fileHeaderOf(manifest.digest());
    }
    if (!usable) {
        auto reset = store.reset(manifest.digest());
        if (!reset) {
            return tl::unexpected<Error>(reset.error());
        }
        return store;
    }

    store.scanned_ = fileHeaderSize;
    store.end_ = *size;
    return store;
}

Result<void> ChunkStore::reset(const Blake3Digest& manifest) {
    auto truncated = file_.truncate(0);
    if (!truncated) {
        return truncated;
    }
    auto written = file_.writeAt(0, fileHeaderOf(manifest));
    if (!written) {
        return written;
    }
    scanned_ = fileHeaderSize;
    end_ = fileHeaderSize;
    return {};
}

Result<bool> ChunkStore::resume() {
    std::uint64_t budget = resumeStep;
    while (!resumed() && budget != 0) {
        auto size = scanRecord();
        if (!size) {
            return tl::unexpected<Error>(size.error());
        }
        budget -= std::min(budget, *size);
    }
    return resumed();
}

Result<std::uint64_t> ChunkStore::discardTail() {
    auto truncated = file_.truncate(scanned_);
    if (!truncated) {
        return tl::unexpected<Error>(truncated.error());
    }
    end_ = scanned_;
    return std::uint64_t{0};
}

Result<std::uint64_t> ChunkStore::scanRecord() {
    std::uint64_t left = end_ - scanned_;
    if (left < recordHeaderSize) {
        return discardTail();
    }

    RecordHeader header{};
    auto read = file_.readExactAt(scanned_, header);
    if (!read) {
        return tl::unexpected<Error>(read.error());
    }
    auto headerCrc = Crc32c::of(std::span(header).first(headerCrcAt));
    if (headerCrc != loadLe<std::uint32_t>(header.data() + headerCrcAt)) {
        return discardTail();
    }

    auto storedSize = loadLe<std::uint32_t>(header.data());
    if (storedSize > archive::maxChunkSize || storedSize > left - recordHeaderSize) {
        return discardTail();
    }

    ChunkKey key;
    key.length = loadLe<std::uint32_t>(header.data() + lengthAt);
    std::ranges::copy(std::span(header).subspan(digestAt, blake3DigestSize), key.digest.begin());
    std::uint64_t offset = scanned_ + recordHeaderSize;
    auto index = catalog_.find(key);
    if (index && storedSize <= key.length) {
        buffer_.resize(storedSize);
        auto body = file_.readExactAt(offset, buffer_);
        if (!body) {
            return tl::unexpected<Error>(body.error());
        }
        if (Crc32c::of(buffer_) == loadLe<std::uint32_t>(header.data() + bodyCrcAt)) {
            auto codec = static_cast<CodecId>(header[codecAt]);
            keep(*index, Slot{.offset = offset, .storedSize = storedSize, .codec = codec});
        }
    }

    std::uint64_t recordSize = recordHeaderSize + std::uint64_t{storedSize};
    scanned_ += recordSize;
    return recordSize;
}

void ChunkStore::keep(std::uint32_t index, const Slot& slot) {
    if (!holds(index)) {
        ++heldChunks_;
        heldBytes_ += catalog_.keys()[index].length;
    }
    slots_[index] = slot;
}

void ChunkStore::drop(std::uint32_t index) {
    if (!holds(index)) {
        return;
    }
    --heldChunks_;
    heldBytes_ -= catalog_.keys()[index].length;
    slots_[index] = Slot{};
}

Result<void> ChunkStore::put(std::uint32_t index, const PackedChunk& chunk) {
    auto storedSize = static_cast<std::uint32_t>(chunk.bytes.size());
    RecordHeader header{};
    storeLe(header.data(), storedSize);
    storeLe(header.data() + lengthAt, static_cast<std::uint32_t>(chunk.key.length));
    header[codecAt] = static_cast<std::byte>(chunk.codec);
    std::ranges::copy(chunk.key.digest, header.begin() + digestAt);
    storeLe(header.data() + bodyCrcAt, Crc32c::of(chunk.bytes));
    storeLe(header.data() + headerCrcAt, Crc32c::of(std::span(header).first(headerCrcAt)));

    std::uint64_t offset = end_ + recordHeaderSize;
    auto written = file_.writeAt(end_, header);
    if (written) {
        written = file_.writeAt(offset, chunk.bytes);
    }
    if (!written) {
        static_cast<void>(file_.truncate(end_));
        return written;
    }

    end_ = offset + storedSize;
    scanned_ = end_;
    keep(index, Slot{.offset = offset, .storedSize = storedSize, .codec = chunk.codec});
    return {};
}

Result<PackedChunk> ChunkStore::read(std::uint32_t index) {
    const Slot& slot = slots_[index];
    if (slot.offset == 0) {
        return fail(ErrorKind::Truncated, "chunk has not been received");
    }

    buffer_.resize(slot.storedSize);
    auto read = file_.readExactAt(slot.offset, buffer_);
    if (!read) {
        return tl::unexpected<Error>(read.error());
    }
    return PackedChunk{.key = catalog_.keys()[index], .codec = slot.codec, .bytes = buffer_};
}

Result<void> ChunkStore::remove() {
    return file_.removeExclusive(path_);
}

}
