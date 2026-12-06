#include "cli/commands/extract_session.hpp"

#include "archive/reader/reader.hpp"
#include "cli/archives/commands.hpp"
#include "cli/archives/filesystem_path.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/unlock.hpp"
#include "cli/terminal/terminal_text.hpp"
#include "extract/entry_filter.hpp"
#include "extract/zip_entry.hpp"
#include "formats/ar/reader.hpp"
#include "formats/cab/reader.hpp"
#include "formats/compressed/stream.hpp"
#include "formats/cpio/reader.hpp"
#include "formats/iso/reader.hpp"
#include "formats/rpm/reader.hpp"
#include "formats/sevenzip/reader.hpp"
#include "formats/tar/reader.hpp"
#include "formats/udf/reader.hpp"
#include "formats/wim/reader.hpp"
#include "formats/zip/reader.hpp"
#include "security/archive_path.hpp"

#include <cstdint>
#include <filesystem>
#include <limits>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace bale::cli {

[[nodiscard]] Result<EntryResult>
extractTarEntry(Session& session, tar::Reader& reader, const tar::Entry& entry) {
    auto path = session.path(entry.path);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!session.selected(path->path)) {
        return filteredEntry();
    }

    EntryMetadata metadata{
        .mode = entry.mode,
        .mtimeNanoseconds = unixNanoseconds(entry.mtimeSeconds, entry.mtimeNanoseconds),
        .uid = ownerId(entry.uid),
        .gid = ownerId(entry.gid),
    };
    switch (entry.kind) {
    case tar::EntryKind::Directory:
        return session.extractor().createDirectory(*path, metadata);
    case tar::EntryKind::Regular:
        return writeFile(session, *path, metadata, [&](auto&& sink) {
            return reader.streamData(session.scratch(), sink);
        });
    case tar::EntryKind::Symlink:
        return session.extractor().createSymlink(*path, entry.linkTarget, metadata);
    case tar::EntryKind::HardLink: {
        auto target = session.linkPath(entry.linkTarget);
        if (!target) {
            return tl::unexpected<Error>(target.error());
        }
        if (!session.selected(target->path)) {
            return filteredEntry();
        }
        return session.extractor().createHardLink(*path, *target);
    }
    case tar::EntryKind::CharDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::CharacterDevice);
    case tar::EntryKind::BlockDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::BlockDevice);
    case tar::EntryKind::Fifo:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::Fifo);
    case tar::EntryKind::Other:
        return EntryResult{
            .outcome = EntryOutcome::Skipped,
            .reason = "unknown tar entry type",
        };
    }
    return EntryResult{
        .outcome = EntryOutcome::Skipped,
        .reason = "unknown tar entry type",
    };
}

ExitCode extractTar(std::string_view argument, OpenedArchive archive, Session& session) {
    auto source = openTarSource(std::move(archive.file), archive.format.compression);
    if (!source) {
        return reportFailure(argument, source.error());
    }

    tar::Reader reader(std::move(*source));
    while (true) {
        auto next = reader.next();
        if (!next) {
            session.fail(argument, next.error());
            return session.finish();
        }

        const tar::Entry* entry = *next;
        if (entry == nullptr) {
            return session.finish();
        }

        auto result = extractTarEntry(session, reader, *entry);
        session.record(entry->path, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
}

ExitCode extractSingleFile(std::string_view argument, OpenedArchive archive, Session& session) {
    auto stream = CompressedStream::open(std::move(archive.file), archive.format.compression);
    if (!stream) {
        return reportFailure(argument, stream.error());
    }

    std::string normalized;
    auto path = singleFileName(argument, *stream, session.windowsNames(), normalized);
    if (!path) {
        session.fail(argument, path.error());
        return session.finish();
    }
    if (!session.selected(path->path)) {
        session.record(path->path, filteredEntry());
        return session.finish();
    }

    EntryMetadata metadata;
    const auto* header = stream->gzipHeader();
    if (header != nullptr && header->mtime != 0) {
        metadata.mtimeNanoseconds = unixNanoseconds(header->mtime);
    }

    auto result = writeFile(session, *path, metadata, [&](auto&& sink) {
        return stream->readAll(session.scratch(), sink);
    });
    session.record(path->path, result);
    return session.finish();
}

[[nodiscard]] Result<EntryResult> extractZipEntry(
    Session& session,
    zip::Reader& reader,
    const zip::Entry& entry,
    std::string_view name
) {
    auto path = session.path(name);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!session.selected(path->path)) {
        return filteredEntry();
    }

    EntryMetadata metadata = zipMetadata(entry);
    if (path->directory) {
        return session.extractor().createDirectory(*path, metadata);
    }

    if (isZipSymlink(entry)) {
        std::string& target = session.linkTarget();
        auto read = readZipLinkTarget(reader, entry, session.scratch(), target);
        if (!read) {
            return tl::unexpected<Error>(read.error());
        }
        return session.extractor().createSymlink(*path, target, metadata);
    }

    return writeFile(session, *path, metadata, [&](auto&& sink) {
        return reader.streamEntry(entry, session.scratch(), sink);
    });
}

ExitCode extractZip(std::string_view argument, File file, Session& session) {
    auto reader = zip::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    auto cursor = reader->entries();
    zip::Entry entry;
    while (true) {
        auto more = cursor.next(entry);
        if (!more) {
            session.fail(argument, more.error());
            return session.finish();
        }
        if (!*more) {
            return session.finish();
        }

        auto name = zip::nameAsUtf8(entry, session.zipName());
        if (!name) {
            session.fail(argument, name.error());
            continue;
        }
        auto result = extractZipEntry(session, *reader, entry, *name);
        session.record(*name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
}

[[nodiscard]] bool isSevenZipSymlink(const sevenzip::Entry& entry) {
    constexpr std::uint32_t fileTypeMask = 0170000;
    constexpr std::uint32_t symlinkType = 0120000;
    return entry.mode && (*entry.mode & fileTypeMask) == symlinkType;
}

[[nodiscard]] Result<EntryResult>
extractSevenZipEntry(Session& session, sevenzip::Reader& reader, const sevenzip::Entry& entry) {
    auto path = session.path(entry.name);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!session.selected(path->path)) {
        return filteredEntry();
    }

    EntryMetadata metadata{
        .mode = entry.mode,
        .mtimeNanoseconds = entry.mtimeNanoseconds,
    };
    if (path->directory || entry.directory) {
        return session.extractor().createDirectory(*path, metadata);
    }

    if (isSevenZipSymlink(entry)) {
        if (entry.size > maxSymlinkTargetBytes) {
            return fail(ErrorKind::LimitExceeded, "symlink target too long");
        }

        std::string& target = session.linkTarget();
        target.clear();
        auto read = reader.streamEntry(entry, session.scratch(), [&target](auto chunk) {
            target.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return Result<void>{};
        });
        if (!read) {
            return tl::unexpected<Error>(read.error());
        }
        return session.extractor().createSymlink(*path, target, metadata);
    }

    return writeFile(session, *path, metadata, [&](auto&& sink) {
        return reader.streamEntry(entry, session.scratch(), sink);
    });
}

ExitCode extractSevenZip(std::string_view argument, File file, Session& session) {
    auto reader = sevenzip::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto result = extractSevenZipEntry(session, *reader, entry);
        session.record(entry.name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
    return session.finish();
}

[[nodiscard]] Result<EntryResult>
extractArEntry(Session& session, ar::Reader& reader, const ar::Entry& entry) {
    auto path = session.path(entry.name);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!session.selected(path->path)) {
        return filteredEntry();
    }

    EntryMetadata metadata{
        .mode = entry.mode,
        .mtimeNanoseconds = unixNanoseconds(entry.mtimeSeconds),
    };
    return writeFile(session, *path, metadata, [&](auto&& sink) {
        return reader.streamEntry(entry, session.scratch(), sink);
    });
}

ExitCode extractAr(std::string_view argument, File file, Session& session) {
    auto reader = ar::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto result = extractArEntry(session, *reader, entry);
        session.record(entry.name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
    return session.finish();
}

[[nodiscard]] Result<EntryResult>
extractCpioEntry(Session& session, cpio::Reader& reader, const cpio::Entry& entry) {
    if (entry.kind == cpio::EntryKind::Directory && cpio::namesRoot(entry.name)) {
        return filteredEntry();
    }

    auto path = session.path(entry.name);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!session.selected(path->path)) {
        return filteredEntry();
    }

    EntryMetadata metadata{
        .mode = entry.mode,
        .mtimeNanoseconds = unixNanoseconds(entry.mtimeSeconds),
    };
    switch (entry.kind) {
    case cpio::EntryKind::Directory:
        return session.extractor().createDirectory(*path, metadata);
    case cpio::EntryKind::Regular:
        return writeFile(session, *path, metadata, [&](auto&& sink) {
            return reader.streamEntry(entry, session.scratch(), sink);
        });
    case cpio::EntryKind::Symlink: {
        if (entry.size > maxSymlinkTargetBytes) {
            return fail(ErrorKind::LimitExceeded, "symlink target too long");
        }

        std::string& target = session.linkTarget();
        target.clear();
        auto read = reader.streamEntry(entry, session.scratch(), [&target](auto chunk) {
            target.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return Result<void>{};
        });
        if (!read) {
            return tl::unexpected<Error>(read.error());
        }
        return session.extractor().createSymlink(*path, target, metadata);
    }
    case cpio::EntryKind::HardLink: {
        auto target = session.linkPath(entry.linkTarget);
        if (!target) {
            return tl::unexpected<Error>(target.error());
        }
        if (!session.selected(target->path)) {
            return filteredEntry();
        }
        return session.extractor().createHardLink(*path, *target);
    }
    case cpio::EntryKind::CharDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::CharacterDevice);
    case cpio::EntryKind::BlockDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::BlockDevice);
    case cpio::EntryKind::Fifo:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::Fifo);
    case cpio::EntryKind::Socket:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::Socket);
    case cpio::EntryKind::Other:
        return EntryResult{
            .outcome = EntryOutcome::Skipped,
            .reason = "unknown cpio entry type",
        };
    }
    return EntryResult{
        .outcome = EntryOutcome::Skipped,
        .reason = "unknown cpio entry type",
    };
}
ExitCode extractCpio(std::string_view argument, File file, Session& session) {
    auto reader = cpio::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    // NOTE: cpio stores hardlink data with the last link, so earlier links
    // point at files that do not exist yet; create those links last.
    std::vector<const cpio::Entry*> deferred;
    for (const auto& entry : reader->entries()) {
        if (entry.kind == cpio::EntryKind::HardLink) {
            deferred.push_back(&entry);
            continue;
        }

        auto result = extractCpioEntry(session, *reader, entry);
        session.record(entry.name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }

    for (const auto* entry : deferred) {
        auto result = extractCpioEntry(session, *reader, *entry);
        session.record(entry->name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
    return session.finish();
}

[[nodiscard]] Result<EntryResult>
extractRpmEntry(Session& session, rpm::Reader& reader, const rpm::Entry& entry) {
    auto path = session.path(entry.name);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!session.selected(path->path)) {
        return filteredEntry();
    }

    EntryMetadata metadata{
        .mode = entry.mode,
        .mtimeNanoseconds = unixNanoseconds(entry.mtimeSeconds),
    };
    switch (entry.kind) {
    case rpm::EntryKind::Directory:
        return session.extractor().createDirectory(*path, metadata);
    case rpm::EntryKind::Regular:
        return writeFile(session, *path, metadata, [&](auto&& sink) {
            return reader.streamEntry(entry, session.scratch(), sink);
        });
    case rpm::EntryKind::Symlink: {
        if (entry.size > maxSymlinkTargetBytes) {
            return fail(ErrorKind::LimitExceeded, "symlink target too long");
        }

        std::string& target = session.linkTarget();
        target.clear();
        auto read = reader.streamEntry(entry, session.scratch(), [&target](auto chunk) {
            target.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
            return Result<void>{};
        });
        if (!read) {
            return tl::unexpected<Error>(read.error());
        }
        return session.extractor().createSymlink(*path, target, metadata);
    }
    case rpm::EntryKind::HardLink: {
        auto target = session.linkPath(entry.linkTarget);
        if (!target) {
            return tl::unexpected<Error>(target.error());
        }
        if (!session.selected(target->path)) {
            return filteredEntry();
        }
        return session.extractor().createHardLink(*path, *target);
    }
    case rpm::EntryKind::CharDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::CharacterDevice);
    case rpm::EntryKind::BlockDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::BlockDevice);
    case rpm::EntryKind::Fifo:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::Fifo);
    case rpm::EntryKind::Socket:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::Socket);
    case rpm::EntryKind::Other:
        return EntryResult{
            .outcome = EntryOutcome::Skipped,
            .reason = "unknown rpm entry type",
        };
    }
    return EntryResult{
        .outcome = EntryOutcome::Skipped,
        .reason = "unknown rpm entry type",
    };
}

ExitCode extractRpm(std::string_view argument, File file, Session& session) {
    auto reader = rpm::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    // NOTE: rpm payloads are cpio archives, so hardlink data lives with the
    // last link; create those links after every other entry, like cpio links.
    std::vector<const rpm::Entry*> deferred;
    for (const auto& entry : reader->entries()) {
        if (entry.kind == rpm::EntryKind::HardLink) {
            deferred.push_back(&entry);
            continue;
        }

        auto result = extractRpmEntry(session, *reader, entry);
        session.record(entry.name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }

    for (const auto* entry : deferred) {
        auto result = extractRpmEntry(session, *reader, *entry);
        session.record(entry->name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
    return session.finish();
}

}
