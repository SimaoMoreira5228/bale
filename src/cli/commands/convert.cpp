#include "archive/reader/reader.hpp"
#include "cli/archives/commands.hpp"
#include "cli/archives/filesystem_path.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/output.hpp"
#include "cli/archives/owner.hpp"
#include "cli/terminal/terminal_text.hpp"
#include "formats/ar/reader.hpp"
#include "formats/cab/reader.hpp"
#include "formats/cpio/reader.hpp"
#include "formats/iso/reader.hpp"
#include "formats/rpm/reader.hpp"
#include "formats/sevenzip/reader.hpp"
#include "formats/tar/reader.hpp"
#include "formats/udf/reader.hpp"
#include "formats/wim/reader.hpp"
#include "formats/zip/reader.hpp"
#include "security/archive_path.hpp"

#include <chrono>
#include <cstdio>
#include <filesystem>
#include <format>
#include <limits>
#include <print>
#include <set>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

namespace bale::cli {

namespace {

constexpr std::size_t convertChunkSize = std::size_t{256} * 1024;
constexpr std::uint64_t maxSymlinkTargetBytes = 4096;
constexpr std::uint32_t permissionBits = 07777;
constexpr std::int64_t nanosecondsPerSecond = 1'000'000'000;
constexpr std::uint16_t fileTypeMask = 0170000;
constexpr std::uint16_t symlinkType = 0120000;

constexpr PathPolicy convertPathPolicy{
    .backslash = Backslash::Reject,
    .syntax = PathSyntax::Lenient,
    .windowsSafe = false,
};

std::optional<std::int64_t> joinTime(std::int64_t seconds, std::uint32_t nanoseconds) {
    constexpr auto max = std::numeric_limits<std::int64_t>::max();
    constexpr auto min = std::numeric_limits<std::int64_t>::min();
    if (seconds > (max - nanoseconds) / nanosecondsPerSecond ||
        seconds < min / nanosecondsPerSecond) {
        return std::nullopt;
    }
    return seconds * nanosecondsPerSecond + nanoseconds;
}

std::optional<std::uint32_t> maskedMode(std::optional<std::uint32_t> mode) {
    if (!mode) {
        return std::nullopt;
    }
    return *mode & permissionBits;
}

std::int64_t dosToUnix(std::uint16_t date, std::uint16_t time) {
    auto dos = zip::decodeDosDateTime(date, time);
    std::chrono::year_month_day day{
        std::chrono::year{dos.year},
        std::chrono::month{dos.month},
        std::chrono::day{dos.day},
    };
    if (!day.ok()) {
        return 0;
    }

    auto midnight = std::chrono::sys_days(day).time_since_epoch();
    auto seconds = std::chrono::duration_cast<std::chrono::seconds>(midnight).count();
    return seconds + std::int64_t{dos.hour} * 3600 + std::int64_t{dos.minute} * 60 + dos.second;
}

class Conversion {
  public:
    explicit Conversion(ArchiveOutput& output, PathPolicy policy = convertPathPolicy) :
        output_(output), pathPolicy_(policy), scratch_(convertChunkSize) {
    }

    [[nodiscard]] ArchiveOutput& output() {
        return output_;
    }

    [[nodiscard]] std::span<std::byte> scratch() {
        return scratch_;
    }

    [[nodiscard]] std::string& text() {
        return text_;
    }

    [[nodiscard]] std::optional<ArchivePath> path(std::string_view raw) {
        return normalize(raw, path_);
    }

    [[nodiscard]] std::optional<ArchivePath> linkPath(std::string_view raw) {
        return normalize(raw, link_);
    }

    void skip(std::string_view name, std::string_view reason) {
        ++skipped_;
        std::println(stderr, "bale: skipped {}: {}", escapeForTerminal(name, escaped_), reason);
    }

    [[nodiscard]] std::uint64_t skipped() const {
        return skipped_;
    }

    template <typename Stream>
    [[nodiscard]] Result<void> copyFile(
        const ArchivePath& path,
        std::uint64_t size,
        const archive::EntryAttributes& attributes,
        Stream&& stream
    ) {
        auto begun = output_.beginFile(path.path, size, attributes);
        if (!begun) {
            return begun;
        }

        auto copied = stream([this](std::span<const std::byte> chunk) {
            return output_.writeFile(chunk);
        });
        if (!copied) {
            return copied;
        }
        return output_.endFile();
    }

  private:
    [[nodiscard]] std::optional<ArchivePath> normalize(std::string_view raw, std::string& out) {
        auto normalized =
            normalizeArchivePath(std::as_bytes(std::span(raw)), pathPolicy_, limits_, out);
        if (!normalized) {
            skip(raw, normalized.error().what);
            return std::nullopt;
        }
        return *normalized;
    }

    ArchiveOutput& output_;
    PathPolicy pathPolicy_;
    Limits limits_;
    std::vector<std::byte> scratch_;
    std::string path_;
    std::string link_;
    std::string text_;
    std::string escaped_;
    std::uint64_t skipped_ = 0;
};

Result<void> convertTarEntry(Conversion& conversion, tar::Reader& reader, const tar::Entry& entry) {
    auto path = conversion.path(entry.path);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = joinTime(entry.mtimeSeconds, entry.mtimeNanoseconds),
        .mode = entry.mode & permissionBits,
        .uid = ownerId(entry.uid),
        .gid = ownerId(entry.gid),
    };
    switch (entry.kind) {
    case tar::EntryKind::Directory:
        return conversion.output().addDirectory(path->path, attributes);
    case tar::EntryKind::Regular:
        return conversion.copyFile(*path, entry.size, attributes, [&](auto&& sink) {
            return reader.streamData(conversion.scratch(), sink);
        });
    case tar::EntryKind::Symlink:
        if (entry.linkTarget.empty()) {
            conversion.skip(entry.path, "symlink without a target");
            return {};
        }
        return conversion.output().addSymlink(path->path, entry.linkTarget, attributes);
    case tar::EntryKind::HardLink: {
        if (!conversion.output().storesHardLinks()) {
            conversion.skip(entry.path, "the output format cannot store hard links");
            return {};
        }
        auto target = conversion.linkPath(entry.linkTarget);
        if (!target) {
            return {};
        }
        return conversion.output().addHardLink(path->path, target->path, attributes);
    }
    case tar::EntryKind::CharDevice:
    case tar::EntryKind::BlockDevice:
    case tar::EntryKind::Fifo:
    case tar::EntryKind::Other:
        break;
    }
    conversion.skip(entry.path, "special or unknown tar entry");
    return {};
}

Result<void> convertTar(Conversion& conversion, OpenedArchive archive) {
    auto source = openTarSource(std::move(archive.file), archive.format.compression);
    if (!source) {
        return tl::unexpected<Error>(source.error());
    }

    tar::Reader reader(std::move(*source));
    while (true) {
        auto next = reader.next();
        if (!next) {
            return tl::unexpected<Error>(next.error());
        }
        if (*next == nullptr) {
            return {};
        }

        auto converted = convertTarEntry(conversion, reader, **next);
        if (!converted) {
            return converted;
        }
    }
}

Result<void> convertZipEntry(
    Conversion& conversion,
    zip::Reader& reader,
    const zip::Entry& entry,
    std::string_view name
) {
    auto path = conversion.path(name);
    if (!path) {
        return {};
    }

    std::optional<std::uint32_t> mode;
    if (entry.unixMode) {
        mode = *entry.unixMode;
    }
    std::int64_t seconds =
        entry.modifiedUnixTime ? *entry.modifiedUnixTime : dosToUnix(entry.dosDate, entry.dosTime);
    archive::EntryAttributes attributes{
        .mtimeNanoseconds = joinTime(seconds, 0),
        .mode = maskedMode(mode),
    };
    if (path->directory) {
        return conversion.output().addDirectory(path->path, attributes);
    }

    if (entry.unixMode && (*entry.unixMode & fileTypeMask) == symlinkType) {
        if (entry.uncompressedSize == 0 || entry.uncompressedSize > maxSymlinkTargetBytes) {
            conversion.skip(name, "symlink target empty or too long");
            return {};
        }

        std::string& target = conversion.text();
        target.clear();
        auto read = reader.streamEntry(entry, conversion.scratch(), [&target](auto chunk) {
            target.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return Result<void>{};
        });
        if (!read) {
            return read;
        }
        attributes.mode.reset();
        return conversion.output().addSymlink(path->path, target, attributes);
    }

    return conversion.copyFile(*path, entry.uncompressedSize, attributes, [&](auto&& sink) {
        return reader.streamEntry(entry, conversion.scratch(), sink);
    });
}

Result<void> convertZip(Conversion& conversion, File file) {
    auto reader = zip::Reader::open(std::move(file));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    auto cursor = reader->entries();
    zip::Entry entry;
    std::string nameStorage;
    while (true) {
        auto more = cursor.next(entry);
        if (!more) {
            return tl::unexpected<Error>(more.error());
        }
        if (!*more) {
            return {};
        }

        auto name = zip::nameAsUtf8(entry, nameStorage);
        if (!name) {
            return tl::unexpected<Error>(name.error());
        }
        auto converted = convertZipEntry(conversion, *reader, entry, *name);
        if (!converted) {
            return converted;
        }
    }
}

Result<void> convertSevenZipEntry(
    Conversion& conversion,
    sevenzip::Reader& reader,
    const sevenzip::Entry& entry
) {
    auto path = conversion.path(entry.name);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = entry.mtimeNanoseconds,
        .mode = maskedMode(entry.mode),
    };
    if (path->directory || entry.directory) {
        return conversion.output().addDirectory(path->path, attributes);
    }

    if (entry.mode && (*entry.mode & fileTypeMask) == symlinkType) {
        if (entry.size == 0 || entry.size > maxSymlinkTargetBytes) {
            conversion.skip(entry.name, "symlink target empty or too long");
            return {};
        }

        std::string& target = conversion.text();
        target.clear();
        auto read = reader.streamEntry(entry, conversion.scratch(), [&target](auto chunk) {
            target.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return Result<void>{};
        });
        if (!read) {
            return read;
        }
        attributes.mode.reset();
        return conversion.output().addSymlink(path->path, target, attributes);
    }

    return conversion.copyFile(*path, entry.size, attributes, [&](auto&& sink) {
        return reader.streamEntry(entry, conversion.scratch(), sink);
    });
}

Result<void> convertSevenZip(Conversion& conversion, File file) {
    auto reader = sevenzip::Reader::open(std::move(file));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto converted = convertSevenZipEntry(conversion, *reader, entry);
        if (!converted) {
            return converted;
        }
    }
    return {};
}

Result<void> convertArEntry(Conversion& conversion, ar::Reader& reader, const ar::Entry& entry) {
    auto path = conversion.path(entry.name);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = joinTime(entry.mtimeSeconds, 0),
        .mode = maskedMode(entry.mode),
    };
    return conversion.copyFile(*path, entry.size, attributes, [&](auto&& sink) {
        return reader.streamEntry(entry, conversion.scratch(), sink);
    });
}

Result<void> convertAr(Conversion& conversion, File file) {
    auto reader = ar::Reader::open(std::move(file));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto converted = convertArEntry(conversion, *reader, entry);
        if (!converted) {
            return converted;
        }
    }
    return {};
}

Result<void>
convertCpioEntry(Conversion& conversion, cpio::Reader& reader, const cpio::Entry& entry) {
    auto path = conversion.path(entry.name);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = joinTime(entry.mtimeSeconds, 0),
        .mode = maskedMode(entry.mode),
    };
    switch (entry.kind) {
    case cpio::EntryKind::Directory:
        return conversion.output().addDirectory(path->path, attributes);
    case cpio::EntryKind::Regular:
        return conversion.copyFile(*path, entry.size, attributes, [&](auto&& sink) {
            return reader.streamEntry(entry, conversion.scratch(), sink);
        });
    case cpio::EntryKind::Symlink: {
        if (entry.size == 0 || entry.size > maxSymlinkTargetBytes) {
            conversion.skip(entry.name, "symlink target empty or too long");
            return {};
        }

        std::string& target = conversion.text();
        target.clear();
        auto read = reader.streamEntry(entry, conversion.scratch(), [&target](auto chunk) {
            target.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return Result<void>{};
        });
        if (!read) {
            return read;
        }
        attributes.mode.reset();
        return conversion.output().addSymlink(path->path, target, attributes);
    }
    case cpio::EntryKind::HardLink: {
        if (!conversion.output().storesHardLinks()) {
            conversion.skip(entry.name, "the output format cannot store hard links");
            return {};
        }
        auto target = conversion.linkPath(entry.linkTarget);
        if (!target) {
            return {};
        }
        return conversion.output().addHardLink(path->path, target->path, attributes);
    }
    case cpio::EntryKind::CharDevice:
    case cpio::EntryKind::BlockDevice:
    case cpio::EntryKind::Fifo:
    case cpio::EntryKind::Socket:
    case cpio::EntryKind::Other:
        break;
    }
    conversion.skip(entry.name, "special or unknown cpio entry");
    return {};
}

Result<void> convertCpio(Conversion& conversion, File file) {
    auto reader = cpio::Reader::open(std::move(file));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto converted = convertCpioEntry(conversion, *reader, entry);
        if (!converted) {
            return converted;
        }
    }
    return {};
}

Result<void> convertRpmEntry(
    Conversion& conversion,
    rpm::Reader& reader,
    const rpm::Entry& entry,
    std::set<std::string>& directories
) {
    auto path = conversion.path(entry.name);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = joinTime(entry.mtimeSeconds, 0),
        .mode = maskedMode(entry.mode),
    };
    // NOTE: rpm payloads normally carry no directory entries, but the
    // output requires every parent, so synthesize missing ancestors.
    if (entry.kind != rpm::EntryKind::Directory) {
        std::string_view rest = path->path;
        while (true) {
            auto slash = rest.find('/');
            if (slash == std::string_view::npos) {
                break;
            }
            std::string parent(path->path.substr(0, path->path.size() - rest.size() + slash));
            rest.remove_prefix(slash + 1);
            if (!directories.insert(parent).second) {
                continue;
            }
            auto made = conversion.output().addDirectory(parent, archive::EntryAttributes{});
            if (!made) {
                return made;
            }
        }
    }
    switch (entry.kind) {
    case rpm::EntryKind::Directory:
        if (!directories.insert(std::string(path->path)).second) {
            return {};
        }
        return conversion.output().addDirectory(path->path, attributes);
    case rpm::EntryKind::Regular:
        return conversion.copyFile(*path, entry.size, attributes, [&](auto&& sink) {
            return reader.streamEntry(entry, conversion.scratch(), sink);
        });
    case rpm::EntryKind::Symlink: {
        if (entry.size == 0 || entry.size > maxSymlinkTargetBytes) {
            conversion.skip(entry.name, "symlink target empty or too long");
            return {};
        }

        std::string& target = conversion.text();
        target.clear();
        auto read = reader.streamEntry(entry, conversion.scratch(), [&target](auto chunk) {
            target.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return Result<void>{};
        });
        if (!read) {
            return read;
        }
        attributes.mode.reset();
        return conversion.output().addSymlink(path->path, target, attributes);
    }
    case rpm::EntryKind::HardLink: {
        if (!conversion.output().storesHardLinks()) {
            conversion.skip(entry.name, "the output format cannot store hard links");
            return {};
        }
        auto target = conversion.linkPath(entry.linkTarget);
        if (!target) {
            return {};
        }
        return conversion.output().addHardLink(path->path, target->path, attributes);
    }
    case rpm::EntryKind::CharDevice:
    case rpm::EntryKind::BlockDevice:
    case rpm::EntryKind::Fifo:
    case rpm::EntryKind::Socket:
    case rpm::EntryKind::Other:
        break;
    }
    conversion.skip(entry.name, "special or unknown rpm entry");
    return {};
}

Result<void> convertRpm(Conversion& conversion, File file) {
    auto reader = rpm::Reader::open(std::move(file));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    std::set<std::string> directories;
    for (const auto& entry : reader->entries()) {
        auto converted = convertRpmEntry(conversion, *reader, entry, directories);
        if (!converted) {
            return converted;
        }
    }
    return {};
}

Result<void> convertIsoEntry(Conversion& conversion, iso::Reader& reader, const iso::Entry& entry) {
    auto path = conversion.path(entry.name);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = joinTime(entry.mtimeSeconds, 0),
        .mode = maskedMode(entry.mode),
    };
    switch (entry.kind) {
    case iso::EntryKind::Directory:
        return conversion.output().addDirectory(path->path, attributes);
    case iso::EntryKind::Regular:
        return conversion.copyFile(*path, entry.size, attributes, [&](auto&& sink) {
            return reader.streamEntry(entry, conversion.scratch(), sink);
        });
    case iso::EntryKind::Symlink: {
        if (entry.linkTarget.empty()) {
            conversion.skip(entry.name, "symlink without a target");
            return {};
        }
        return conversion.output().addSymlink(path->path, entry.linkTarget, attributes);
    }
    case iso::EntryKind::CharDevice:
    case iso::EntryKind::BlockDevice:
    case iso::EntryKind::Fifo:
    case iso::EntryKind::Socket:
    case iso::EntryKind::Other:
        break;
    }
    conversion.skip(entry.name, "special or unknown iso entry");
    return {};
}

Result<void> convertIso(Conversion& conversion, File file) {
    auto reader = iso::Reader::open(std::move(file));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto converted = convertIsoEntry(conversion, *reader, entry);
        if (!converted) {
            return converted;
        }
    }
    return {};
}

Result<void> convertUdfEntry(Conversion& conversion, udf::Reader& reader, const udf::Entry& entry) {
    auto path = conversion.path(entry.name);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = joinTime(entry.mtimeSeconds, 0),
        .mode = maskedMode(entry.mode),
    };
    switch (entry.kind) {
    case udf::EntryKind::Directory:
        return conversion.output().addDirectory(path->path, attributes);
    case udf::EntryKind::Regular:
        return conversion.copyFile(*path, entry.size, attributes, [&](auto&& sink) {
            return reader.streamEntry(entry, conversion.scratch(), sink);
        });
    case udf::EntryKind::Symlink: {
        if (entry.linkTarget.empty()) {
            conversion.skip(entry.name, "symlink without a target");
            return {};
        }
        return conversion.output().addSymlink(path->path, entry.linkTarget, attributes);
    }
    case udf::EntryKind::CharDevice:
    case udf::EntryKind::BlockDevice:
    case udf::EntryKind::Fifo:
    case udf::EntryKind::Socket:
    case udf::EntryKind::Other:
        break;
    }
    conversion.skip(entry.name, "special or unknown udf entry");
    return {};
}

Result<void> convertUdf(Conversion& conversion, File file) {
    auto reader = udf::Reader::open(std::move(file));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto converted = convertUdfEntry(conversion, *reader, entry);
        if (!converted) {
            return converted;
        }
    }
    return {};
}

Result<void> convertCabEntry(Conversion& conversion, cab::Reader& reader, const cab::Entry& entry) {
    auto path = conversion.path(entry.name);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = joinTime(entry.mtimeSeconds, 0),
        .mode = maskedMode(entry.mode),
    };
    if (path->directory || entry.directory) {
        return conversion.output().addDirectory(path->path, attributes);
    }
    return conversion.copyFile(*path, entry.size, attributes, [&](auto&& sink) {
        return reader.streamEntry(entry, conversion.scratch(), sink);
    });
}

Result<void> convertCab(Conversion& conversion, File file) {
    auto reader = cab::Reader::open(std::move(file));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto converted = convertCabEntry(conversion, *reader, entry);
        if (!converted) {
            return converted;
        }
    }
    return {};
}

Result<void> convertWimEntry(Conversion& conversion, wim::Reader& reader, const wim::Entry& entry) {
    auto path = conversion.path(entry.name);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = joinTime(entry.mtimeSeconds, 0),
        .mode = maskedMode(entry.mode),
    };
    switch (entry.kind) {
    case wim::EntryKind::Directory:
        return conversion.output().addDirectory(path->path, attributes);
    case wim::EntryKind::Regular:
        return conversion.copyFile(*path, entry.size, attributes, [&](auto&& sink) {
            return reader.streamEntry(entry, conversion.scratch(), sink);
        });
    case wim::EntryKind::AlternateStream:
        conversion.skip(entry.name, "alternate data stream (only the default stream converts)");
        return {};
    case wim::EntryKind::Symlink: {
        if (entry.linkTarget.empty()) {
            conversion.skip(entry.name, "symlink without a target");
            return {};
        }
        return conversion.output().addSymlink(path->path, entry.linkTarget, attributes);
    }
    case wim::EntryKind::HardLink: {
        if (!conversion.output().storesHardLinks()) {
            conversion.skip(entry.name, "the output format cannot store hard links");
            return {};
        }
        auto target = conversion.linkPath(entry.linkTarget);
        if (!target) {
            return {};
        }
        return conversion.output().addHardLink(path->path, target->path, attributes);
    }
    case wim::EntryKind::Other:
        break;
    }
    conversion.skip(entry.name, "special or unsupported WIM entry");
    return {};
}

Result<void> convertWim(Conversion& conversion, File file, std::uint32_t imageIndex) {
    auto reader = wim::Reader::open(std::move(file), {}, imageIndex);
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }

    for (const auto& entry : reader->entries()) {
        if (entry.kind == wim::EntryKind::HardLink) {
            continue;
        }
        auto converted = convertWimEntry(conversion, *reader, entry);
        if (!converted) {
            return converted;
        }
    }
    for (const auto& entry : reader->entries()) {
        if (entry.kind != wim::EntryKind::HardLink) {
            continue;
        }
        auto converted = convertWimEntry(conversion, *reader, entry);
        if (!converted) {
            return converted;
        }
    }
    return {};
}

using BaleEntries = std::unordered_map<std::string_view, const archive::ManifestEntry*>;

Result<void> convertBaleEntry(
    Conversion& conversion,
    archive::Reader& reader,
    const BaleEntries& entries,
    const archive::ManifestEntry& entry
) {
    auto path = conversion.path(entry.path);
    if (!path) {
        return {};
    }

    archive::EntryAttributes attributes{
        .mtimeNanoseconds = entry.mtimeNanoseconds,
        .mode = maskedMode(entry.mode),
        .uid = entry.uid,
        .gid = entry.gid,
    };
    switch (entry.kind) {
    case archive::EntryKind::Directory:
        return conversion.output().addDirectory(path->path, attributes);
    case archive::EntryKind::Regular:
        return conversion.copyFile(*path, entry.length, attributes, [&](auto&& sink) {
            return reader.streamFile(entry, sink);
        });
    case archive::EntryKind::Symlink:
        return conversion.output().addSymlink(path->path, entry.target, attributes);
    case archive::EntryKind::HardLink: {
        if (!conversion.output().storesHardLinks()) {
            auto source = entries.find(entry.target);
            bool copyable =
                source != entries.end() && source->second->kind == archive::EntryKind::Regular;
            if (!copyable) {
                conversion.skip(entry.path, "hard link target is not a regular file");
                return {};
            }
            const archive::ManifestEntry& original = *source->second;
            archive::EntryAttributes shared{
                .mtimeNanoseconds = original.mtimeNanoseconds,
                .mode = maskedMode(original.mode),
                .uid = original.uid,
                .gid = original.gid,
            };
            return conversion.copyFile(*path, original.length, shared, [&](auto&& sink) {
                return reader.streamFile(original, sink);
            });
        }
        auto target = conversion.linkPath(entry.target);
        if (!target) {
            return {};
        }
        return conversion.output().addHardLink(path->path, target->path, attributes);
    }
    }
    conversion.skip(entry.path, "unknown bale entry kind");
    return {};
}

Result<void>
convertBale(Conversion& conversion, File file, std::optional<std::uint64_t> generation) {
    auto reader = archive::Reader::open(std::move(file));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }
    if (generation) {
        auto selected = reader->selectGeneration(*generation);
        if (!selected) {
            return tl::unexpected<Error>(selected.error());
        }
    }

    BaleEntries entries;
    if (!conversion.output().storesHardLinks()) {
        entries.reserve(reader->manifest().entries.size());
        for (const auto& entry : reader->manifest().entries) {
            entries.emplace(entry.path, &entry);
        }
    }

    for (const auto& entry : reader->manifest().entries) {
        auto converted = convertBaleEntry(conversion, *reader, entries, entry);
        if (!converted) {
            return converted;
        }
    }
    return {};
}

Result<OutputSummary> convert(OpenedArchive archive, File file, const ConvertOptions& options) {
    if (archive.format.container != Container::Wim && options.imageIndex != 0) {
        return fail(ErrorKind::Malformed, "--image applies only to wim archives");
    }
    if (options.generation && archive.format.container != Container::Bale) {
        return fail(ErrorKind::Malformed, "--generation applies only to bale archives");
    }
    OutputOptions outputOptions;
    outputOptions.format = options.format;
    outputOptions.level = options.level;
    outputOptions.sevenZipCodec = options.sevenZipCodec;
    outputOptions.sevenZipLevel = options.sevenZipLevel;
    outputOptions.sevenZipSolid = options.sevenZipSolid;
    auto output = ArchiveOutput::create(std::move(file), outputOptions);
    if (!output) {
        return tl::unexpected<Error>(output.error());
    }

    PathPolicy policy = convertPathPolicy;
    if (archive.format.container == Container::Cab) {
        policy.backslash = Backslash::Separator;
    }
    if (archive.format.container == Container::Wim) {
        policy.backslash = Backslash::Separator;
    }
    Conversion conversion(*output, policy);
    Result<void> converted;
    switch (archive.format.container) {
    case Container::Bale:
        converted = convertBale(conversion, std::move(archive.file), options.generation);
        break;
    case Container::Zip:
        converted = convertZip(conversion, std::move(archive.file));
        break;
    case Container::SevenZip:
        converted = convertSevenZip(conversion, std::move(archive.file));
        break;
    case Container::Tar:
        converted = convertTar(conversion, std::move(archive));
        break;
    case Container::Ar:
        converted = convertAr(conversion, std::move(archive.file));
        break;
    case Container::Cpio:
        converted = convertCpio(conversion, std::move(archive.file));
        break;
    case Container::Rpm:
        converted = convertRpm(conversion, std::move(archive.file));
        break;
    case Container::Cab:
        converted = convertCab(conversion, std::move(archive.file));
        break;
    case Container::Iso:
        converted = convertIso(conversion, std::move(archive.file));
        break;
    case Container::Udf:
        converted = convertUdf(conversion, std::move(archive.file));
        break;
    case Container::Wim:
        converted = convertWim(conversion, std::move(archive.file), options.imageIndex);
        break;
    case Container::SingleFile:
    case Container::Unknown:
        converted = fail(ErrorKind::Unsupported, "only archives can be converted");
        break;
    }
    if (!converted) {
        return tl::unexpected<Error>(converted.error());
    }
    auto finished = output->finish();
    if (!finished) {
        return tl::unexpected<Error>(finished.error());
    }
    finished->skipped = conversion.skipped();
    return finished;
}

}

ExitCode
convertArchive(std::string_view input, std::string_view output, const ConvertOptions& options) {
    auto archive = openArchive(input);
    if (!archive) {
        return reportFailure(input, archive.error());
    }

    const bool streamed = isStandardStream(output);
    auto file = openOutputFile(output);
    if (!file) {
        return reportFailure(output, file.error());
    }

    auto summary = convert(std::move(*archive), std::move(*file), options);
    if (!summary) {
        if (!streamed) {
            std::error_code ignored;
            std::filesystem::remove(pathFromUtf8(output), ignored);
        }
        return reportFailure(input, summary.error());
    }

    std::string escapedInput;
    std::string escapedOutput;
    std::string skipped;
    if (summary->skipped != 0) {
        skipped = std::format(", {} skipped", summary->skipped);
    }
    std::println(
        streamed ? stderr : stdout,
        "converted {} to {} ({}): {} entries, {} bytes total{}",
        escapeForTerminal(input, escapedInput),
        escapeForTerminal(output, escapedOutput),
        name(options.format),
        summary->entries,
        summary->archiveSize,
        skipped
    );
    return ExitCode::Ok;
}

}
