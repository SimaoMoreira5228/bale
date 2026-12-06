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
extractIsoEntry(Session& session, iso::Reader& reader, const iso::Entry& entry) {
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
    case iso::EntryKind::Directory:
        return session.extractor().createDirectory(*path, metadata);
    case iso::EntryKind::Regular:
        return writeFile(session, *path, metadata, [&](auto&& sink) {
            return reader.streamEntry(entry, session.scratch(), sink);
        });
    case iso::EntryKind::Symlink:
        return session.extractor().createSymlink(*path, entry.linkTarget, metadata);
    case iso::EntryKind::CharDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::CharacterDevice);
    case iso::EntryKind::BlockDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::BlockDevice);
    case iso::EntryKind::Fifo:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::Fifo);
    case iso::EntryKind::Socket:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::Socket);
    case iso::EntryKind::Other:
        return EntryResult{
            .outcome = EntryOutcome::Skipped,
            .reason = "unknown iso entry type",
        };
    }
    return EntryResult{
        .outcome = EntryOutcome::Skipped,
        .reason = "unknown iso entry type",
    };
}

ExitCode extractIso(std::string_view argument, File file, Session& session) {
    auto reader = iso::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto result = extractIsoEntry(session, *reader, entry);
        session.record(entry.name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
    return session.finish();
}

[[nodiscard]] Result<EntryResult>
extractUdfEntry(Session& session, udf::Reader& reader, const udf::Entry& entry) {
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
    case udf::EntryKind::Directory:
        return session.extractor().createDirectory(*path, metadata);
    case udf::EntryKind::Regular:
        return writeFile(session, *path, metadata, [&](auto&& sink) {
            return reader.streamEntry(entry, session.scratch(), sink);
        });
    case udf::EntryKind::Symlink:
        return session.extractor().createSymlink(*path, entry.linkTarget, metadata);
    case udf::EntryKind::CharDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::CharacterDevice);
    case udf::EntryKind::BlockDevice:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::BlockDevice);
    case udf::EntryKind::Fifo:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::Fifo);
    case udf::EntryKind::Socket:
        return session.extractor().skipOrRefuseSpecialFile(*path, SpecialFileKind::Socket);
    case udf::EntryKind::Other:
        return EntryResult{
            .outcome = EntryOutcome::Skipped,
            .reason = "unknown udf entry type",
        };
    }
    return EntryResult{
        .outcome = EntryOutcome::Skipped,
        .reason = "unknown udf entry type",
    };
}

ExitCode extractUdf(std::string_view argument, File file, Session& session) {
    auto reader = udf::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto result = extractUdfEntry(session, *reader, entry);
        session.record(entry.name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
    return session.finish();
}

[[nodiscard]] Result<EntryResult>
extractCabEntry(Session& session, cab::Reader& reader, const cab::Entry& entry) {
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
    if (path->directory || entry.directory) {
        return session.extractor().createDirectory(*path, metadata);
    }
    return writeFile(session, *path, metadata, [&](auto&& sink) {
        return reader.streamEntry(entry, session.scratch(), sink);
    });
}

ExitCode extractCab(std::string_view argument, File file, Session& session) {
    auto reader = cab::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        auto result = extractCabEntry(session, *reader, entry);
        session.record(entry.name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
    return session.finish();
}

[[nodiscard]] Result<EntryResult>
extractWimEntry(Session& session, wim::Reader& reader, const wim::Entry& entry) {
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
    case wim::EntryKind::Directory:
        return session.extractor().createDirectory(*path, metadata);
    case wim::EntryKind::Regular:
    case wim::EntryKind::AlternateStream:
        if (entry.kind == wim::EntryKind::AlternateStream) {
            return EntryResult{
                .outcome = EntryOutcome::Skipped,
                .reason = "alternate data stream (only the default stream is extracted)",
            };
        }
        return writeFile(session, *path, metadata, [&](auto&& sink) {
            return reader.streamEntry(entry, session.scratch(), sink);
        });
    case wim::EntryKind::Symlink:
        if (entry.linkTarget.empty()) {
            return EntryResult{
                .outcome = EntryOutcome::Skipped,
                .reason = "symlink without a target",
            };
        }
        return session.extractor().createSymlink(*path, entry.linkTarget, metadata);
    case wim::EntryKind::HardLink: {
        auto target = session.linkPath(entry.linkTarget);
        if (!target) {
            return tl::unexpected<Error>(target.error());
        }
        if (!session.selected(target->path)) {
            return filteredEntry();
        }
        return session.extractor().createHardLink(*path, *target);
    }
    case wim::EntryKind::Other:
        return EntryResult{
            .outcome = EntryOutcome::Skipped,
            .reason = "special or unsupported WIM entry",
        };
    }
    return EntryResult{
        .outcome = EntryOutcome::Skipped,
        .reason = "special or unsupported WIM entry",
    };
}

ExitCode
extractWim(std::string_view argument, File file, Session& session, std::uint32_t imageIndex) {
    auto reader = wim::Reader::open(std::move(file), {}, imageIndex);
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    // NOTE: WIM hard links can point either way in archive order, so links
    // are created after every other entry, like cpio links.
    std::vector<const wim::Entry*> deferred;
    for (const auto& entry : reader->entries()) {
        if (entry.kind == wim::EntryKind::HardLink) {
            deferred.push_back(&entry);
            continue;
        }

        auto result = extractWimEntry(session, *reader, entry);
        session.record(entry.name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }

    for (const auto* entry : deferred) {
        auto result = extractWimEntry(session, *reader, *entry);
        session.record(entry->name, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            return session.finish();
        }
    }
    return session.finish();
}

[[nodiscard]] Result<EntryResult>
extractBaleEntry(Session& session, archive::Reader& reader, const archive::ManifestEntry& entry) {
    auto path = session.path(entry.path);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!session.selected(path->path)) {
        return filteredEntry();
    }

    EntryMetadata metadata{
        .mode = entry.mode,
        .mtimeNanoseconds = entry.mtimeNanoseconds,
        .uid = entry.uid,
        .gid = entry.gid,
    };
    switch (entry.kind) {
    case archive::EntryKind::Directory:
        return session.extractor().createDirectory(*path, metadata);
    case archive::EntryKind::Regular:
        return writeFile(session, *path, metadata, [&](auto&& sink) {
            return reader.streamFile(entry, sink);
        });
    case archive::EntryKind::Symlink:
        return session.extractor().createSymlink(*path, entry.target, metadata);
    case archive::EntryKind::HardLink: {
        auto target = session.linkPath(entry.target);
        if (!target) {
            return tl::unexpected<Error>(target.error());
        }
        if (!session.selected(target->path)) {
            return filteredEntry();
        }
        return session.extractor().createHardLink(*path, *target);
    }
    }
    return EntryResult{
        .outcome = EntryOutcome::Skipped,
        .reason = "unknown bale entry kind",
    };
}

ExitCode extractBale(
    std::string_view argument,
    File file,
    Session& session,
    const std::optional<std::string>& keyFile,
    const VerifyKeys& verifyKeys,
    std::optional<std::uint64_t> generation
) {
    auto reader = archive::Reader::open(std::move(file));
    std::optional<archive::Reader> encrypted;
    if (!reader && reader.error().kind == ErrorKind::PasswordRequired) {
        auto unlock = buildUnlock(keyFile, true);
        if (!unlock) {
            return reportFailure(argument, unlock.error());
        }
        auto retry = openInputFile(argument);
        if (!retry) {
            return reportFailure(argument, retry.error());
        }
        auto opened = archive::Reader::openEncrypted(
            std::move(*retry),
            archive::ReaderOptions{},
            std::move(*unlock)
        );
        if (!opened) {
            return reportFailure(argument, opened.error());
        }
        encrypted.emplace(std::move(*opened));
    } else if (!reader) {
        return reportFailure(argument, reader.error());
    }
    archive::Reader& active = encrypted ? *encrypted : *reader;

    if (generation) {
        auto selected = active.selectGeneration(*generation);
        if (!selected) {
            session.fail(argument, selected.error());
            return session.finish();
        }
    }

    if (auto signed_ = requireSignatures(active, verifyKeys); !signed_) {
        session.fail(argument, signed_.error());
        return session.finish();
    }

    for (const auto& entry : active.manifest().entries) {
        auto result = extractBaleEntry(session, active, entry);
        session.record(entry.path, result);
        if (!result && result.error().kind == ErrorKind::LimitExceeded) {
            break;
        }
    }
    return session.finish();
}

}
