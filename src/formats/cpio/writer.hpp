#pragma once

#include "base/error.hpp"
#include "formats/cpio/header.hpp"
#include "io/chunk_sink.hpp"
#include "security/archive_path.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace bale::cpio {

enum class Format : std::uint8_t {
    Newc,
    Odc,
};

struct WriteOptions {
    Format format = Format::Newc;
    bool dotPrefix = false;
    PathPolicy pathPolicy{};
};

// NOTE: AirDrop /Upload bodies are odc with "./name" members, not newc.
inline constexpr WriteOptions airdropOptions{
    .format = Format::Odc,
    .dotPrefix = true,
    .pathPolicy = {.windowsSafe = false},
};

struct WriteEntry {
    std::string_view path{};
    std::string_view linkTarget{};
    std::uint64_t size = 0;
    std::uint64_t uid = 0;
    std::uint64_t gid = 0;
    std::int64_t mtimeSeconds = 0;
    std::uint32_t mode = 0;
    EntryKind kind = EntryKind::Regular;
};

class Writer {
  public:
    explicit Writer(const WriteOptions& options = {}) : options_(options) {
    }

    [[nodiscard]] std::uint64_t entries() const {
        return entries_;
    }

    template <ChunkSink Sink> [[nodiscard]] Result<void> add(const WriteEntry& entry, Sink&& sink) {
        auto record = encodeEntry(entry);
        if (!record) {
            return tl::unexpected<Error>(record.error());
        }
        return emit(*record, sink);
    }

    template <ChunkSink Sink>
    [[nodiscard]] Result<void> write(std::span<const std::byte> data, Sink&& sink) {
        auto accepted = acceptData(data.size());
        if (!accepted) {
            return accepted;
        }
        return emit(data, sink);
    }

    template <ChunkSink Sink> [[nodiscard]] Result<void> finish(Sink&& sink) {
        auto record = encodeTrailer();
        if (!record) {
            return tl::unexpected<Error>(record.error());
        }
        return emit(*record, sink);
    }

  private:
    struct Fields {
        std::uint64_t ino = 0;
        std::uint64_t mode = 0;
        std::uint64_t uid = 0;
        std::uint64_t gid = 0;
        std::uint64_t nlink = 1;
        std::uint64_t mtime = 0;
        std::uint64_t size = 0;
    };

    template <ChunkSink Sink>
    [[nodiscard]] Result<void> emit(std::span<const std::byte> data, Sink& sink) {
        auto sunk = sink(data);
        if (!sunk) {
            failure_ = sunk.error();
        }
        return sunk;
    }

    [[nodiscard]] Result<void> check() const;
    [[nodiscard]] Result<void> acceptData(std::size_t count);
    [[nodiscard]] Result<std::span<const std::byte>> encodeEntry(const WriteEntry& entry);
    [[nodiscard]] Result<std::span<const std::byte>> encodeTrailer();
    [[nodiscard]] Result<void> resolveName(const WriteEntry& entry);
    [[nodiscard]] Result<void> checkRange(const Fields& fields, std::string_view name) const;
    void appendHeader(const Fields& fields, std::string_view name);
    void appendPadding(std::uint64_t count);

    WriteOptions options_;
    std::string name_;
    std::string normalized_;
    std::string record_;
    std::uint64_t entries_ = 0;
    std::uint64_t dataLeft_ = 0;
    std::uint64_t dataPad_ = 0;
    std::optional<Error> failure_;
    bool finished_ = false;
};

}
