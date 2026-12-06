#include "cli/archives/commands.hpp"

#include "archive/reader/reader.hpp"
#include "cli/archives/filesystem_path.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/unlock.hpp"
#include "cli/terminal/json.hpp"
#include "cli/terminal/terminal_text.hpp"
#include "formats/ar/reader.hpp"
#include "formats/cab/reader.hpp"
#include "formats/compressed/stream.hpp"
#include "formats/cpio/reader.hpp"
#include "formats/detect.hpp"
#include "formats/iso/reader.hpp"
#include "formats/rpm/reader.hpp"
#include "formats/sevenzip/reader.hpp"
#include "formats/tar/reader.hpp"
#include "formats/tar/source.hpp"
#include "formats/udf/reader.hpp"
#include "formats/wim/reader.hpp"
#include "formats/zip/reader.hpp"
#include "io/file.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <optional>
#include <print>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace bale::cli {

namespace {

constexpr std::size_t testChunkSize = std::size_t{64} * 1024;

ExitCode testBale(
    std::string_view argument,
    File file,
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
    archive::Reader* activePtr = encrypted ? &*encrypted : &*reader;
    archive::Reader& active = *activePtr;

    if (generation) {
        auto selected = active.selectGeneration(*generation);
        if (!selected) {
            return reportFailure(argument, selected.error());
        }
    }

    if (auto signed_ = requireSignatures(active, verifyKeys); !signed_) {
        return reportFailure(argument, signed_.error());
    }

    auto report = active.verify(archive::VerifyMode::Content);
    if (!report) {
        return reportFailure(argument, report.error());
    }

    std::println(
        "ok: {} entries, {} chunks ({} bytes) match their BLAKE3 digests",
        active.manifest().entries.size(),
        report->chunksVerified,
        report->bytesVerified
    );
    if (!verifyKeys.empty()) {
        std::println("signature: ok, signed by the verification key");
    }
    if (!generation) {
        if (report->unindexedDataRecords != 0) {
            std::println("note: {} unreferenced data records", report->unindexedDataRecords);
        }
        if (active.ignoredTrailingBytes() != 0) {
            std::println(
                "note: ignored {} trailing bytes after the footer",
                active.ignoredTrailingBytes()
            );
        }
    }
    return ExitCode::Ok;
}

ExitCode testZip(std::string_view argument, File file) {
    auto reader = zip::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto discard = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };

    auto cursor = reader->entries();
    zip::Entry entry;
    std::string escaped;
    std::uint64_t failures = 0;
    ExitCode result = ExitCode::Ok;
    std::string nameStorage;
    while (true) {
        auto more = cursor.next(entry);
        if (!more) {
            return reportFailure(argument, more.error());
        }
        if (!*more) {
            break;
        }
        auto utf8Name = zip::nameAsUtf8(entry, nameStorage);
        if (!utf8Name) {
            return reportFailure(argument, utf8Name.error());
        }
        if (entry.name.ends_with('/') && entry.uncompressedSize == 0) {
            continue;
        }

        auto checked = reader->streamEntry(entry, scratch, discard);
        if (checked) {
            continue;
        }

        ++failures;
        if (result == ExitCode::Ok) {
            result = exitCodeFor(checked.error().kind);
        }
        reportError(escapeForTerminal(*utf8Name, escaped), checked.error());
    }

    if (failures == 0) {
        std::println("ok: {} entries", reader->entryCount());
    } else {
        std::println("{} of {} entries failed", failures, reader->entryCount());
    }
    return result;
}

ExitCode testSevenZip(std::string_view argument, File file) {
    auto reader = sevenzip::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto discard = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };

    std::uint64_t failures = 0;
    ExitCode result = ExitCode::Ok;
    std::string escaped;
    for (const auto& entry : reader->entries()) {
        if (!entry.folder) {
            continue;
        }

        auto checked = reader->streamEntry(entry, scratch, discard);
        if (checked) {
            continue;
        }

        ++failures;
        if (result == ExitCode::Ok) {
            result = exitCodeFor(checked.error().kind);
        }
        reportError(escapeForTerminal(entry.name, escaped), checked.error());
    }

    if (failures == 0) {
        std::println("ok: {} entries", reader->entryCount());
    } else {
        std::println("{} of {} entries failed", failures, reader->entryCount());
    }
    return result;
}

ExitCode testAr(std::string_view argument, File file) {
    auto reader = ar::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto discard = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };

    std::uint64_t failures = 0;
    ExitCode result = ExitCode::Ok;
    std::string escaped;
    for (const auto& entry : reader->entries()) {
        auto checked = reader->streamEntry(entry, scratch, discard);
        if (checked) {
            continue;
        }

        ++failures;
        if (result == ExitCode::Ok) {
            result = exitCodeFor(checked.error().kind);
        }
        reportError(escapeForTerminal(entry.name, escaped), checked.error());
    }

    if (failures == 0) {
        std::println("ok: {} entries", reader->entryCount());
    } else {
        std::println("{} of {} entries failed", failures, reader->entryCount());
    }
    return result;
}

ExitCode testCpio(std::string_view argument, File file) {
    auto reader = cpio::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto discard = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };

    std::uint64_t failures = 0;
    ExitCode result = ExitCode::Ok;
    std::string escaped;
    for (const auto& entry : reader->entries()) {
        if (entry.kind != cpio::EntryKind::Regular && entry.kind != cpio::EntryKind::Symlink) {
            continue;
        }

        auto checked = reader->streamEntry(entry, scratch, discard);
        if (checked) {
            continue;
        }

        ++failures;
        if (result == ExitCode::Ok) {
            result = exitCodeFor(checked.error().kind);
        }
        reportError(escapeForTerminal(entry.name, escaped), checked.error());
    }

    if (failures == 0) {
        std::println("ok: {} entries", reader->entryCount());
    } else {
        std::println("{} of {} entries failed", failures, reader->entryCount());
    }
    return result;
}

ExitCode testRpm(std::string_view argument, File file) {
    auto reader = rpm::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto discard = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };

    std::uint64_t failures = 0;
    ExitCode result = ExitCode::Ok;
    std::string escaped;
    for (const auto& entry : reader->entries()) {
        if (entry.kind != rpm::EntryKind::Regular && entry.kind != rpm::EntryKind::Symlink) {
            continue;
        }

        auto checked = reader->streamEntry(entry, scratch, discard);
        if (checked) {
            continue;
        }

        ++failures;
        if (result == ExitCode::Ok) {
            result = exitCodeFor(checked.error().kind);
        }
        reportError(escapeForTerminal(entry.name, escaped), checked.error());
    }

    if (failures == 0) {
        std::println("ok: {} entries", reader->entryCount());
    } else {
        std::println("{} of {} entries failed", failures, reader->entryCount());
    }
    return result;
}

ExitCode testCab(std::string_view argument, File file) {
    auto reader = cab::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto discard = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };

    std::uint64_t failures = 0;
    ExitCode result = ExitCode::Ok;
    std::string escaped;
    for (const auto& entry : reader->entries()) {
        if (entry.directory) {
            continue;
        }

        auto checked = reader->streamEntry(entry, scratch, discard);
        if (checked) {
            continue;
        }

        ++failures;
        if (result == ExitCode::Ok) {
            result = exitCodeFor(checked.error().kind);
        }
        reportError(escapeForTerminal(entry.name, escaped), checked.error());
    }

    if (failures == 0) {
        std::println("ok: {} entries", reader->entryCount());
    } else {
        std::println("{} of {} entries failed", failures, reader->entryCount());
    }
    return result;
}

ExitCode testIso(std::string_view argument, File file) {
    auto reader = iso::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto discard = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };

    std::uint64_t failures = 0;
    ExitCode result = ExitCode::Ok;
    std::string escaped;
    for (const auto& entry : reader->entries()) {
        if (entry.kind != iso::EntryKind::Regular) {
            continue;
        }

        auto checked = reader->streamEntry(entry, scratch, discard);
        if (checked) {
            continue;
        }

        ++failures;
        if (result == ExitCode::Ok) {
            result = exitCodeFor(checked.error().kind);
        }
        reportError(escapeForTerminal(entry.name, escaped), checked.error());
    }

    if (failures == 0) {
        std::println("ok: {} entries", reader->entryCount());
    } else {
        std::println("{} of {} entries failed", failures, reader->entryCount());
    }
    return result;
}

ExitCode testUdf(std::string_view argument, File file) {
    auto reader = udf::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto discard = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };

    std::uint64_t failures = 0;
    ExitCode result = ExitCode::Ok;
    std::string escaped;
    for (const auto& entry : reader->entries()) {
        if (entry.kind != udf::EntryKind::Regular) {
            continue;
        }

        auto checked = reader->streamEntry(entry, scratch, discard);
        if (checked) {
            continue;
        }

        ++failures;
        if (result == ExitCode::Ok) {
            result = exitCodeFor(checked.error().kind);
        }
        reportError(escapeForTerminal(entry.name, escaped), checked.error());
    }

    if (failures == 0) {
        std::println("ok: {} entries", reader->entryCount());
    } else {
        std::println("{} of {} entries failed", failures, reader->entryCount());
    }
    return result;
}

ExitCode testWim(std::string_view argument, File file, std::uint32_t imageIndex) {
    auto reader = wim::Reader::open(std::move(file), {}, imageIndex);
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto discard = [](std::span<const std::byte>) -> Result<void> {
        return {};
    };

    std::uint64_t failures = 0;
    ExitCode result = ExitCode::Ok;
    std::string escaped;
    for (const auto& entry : reader->entries()) {
        if (entry.kind != wim::EntryKind::Regular &&
            entry.kind != wim::EntryKind::AlternateStream) {
            continue;
        }

        auto checked = reader->streamEntry(entry, scratch, discard);
        if (checked) {
            continue;
        }

        ++failures;
        if (result == ExitCode::Ok) {
            result = exitCodeFor(checked.error().kind);
        }
        reportError(escapeForTerminal(entry.name, escaped), checked.error());
    }

    if (failures == 0) {
        std::println("ok: {} entries", reader->entryCount());
    } else {
        std::println("{} of {} entries failed", failures, reader->entryCount());
    }
    return result;
}

ExitCode testTar(std::string_view argument, OpenedArchive archive) {
    auto source = openTarSource(std::move(archive.file), archive.format.compression);
    if (!source) {
        return reportFailure(argument, source.error());
    }

    tar::Reader reader(std::move(*source));
    std::uint64_t count = 0;
    while (true) {
        auto next = reader.next();
        if (!next) {
            return reportFailure(argument, next.error());
        }
        if (*next == nullptr) {
            break;
        }
        ++count;
    }

    std::println("ok: {} entries", count);
    return ExitCode::Ok;
}

ExitCode testSingleFile(std::string_view argument, OpenedArchive archive) {
    auto stream = CompressedStream::open(std::move(archive.file), archive.format.compression);
    if (!stream) {
        return reportFailure(argument, stream.error());
    }

    std::vector<std::byte> scratch(testChunkSize);
    auto checked = stream->readAll(scratch, [](std::span<const std::byte>) -> Result<void> {
        return {};
    });
    if (!checked) {
        return reportFailure(argument, checked.error());
    }

    std::println("ok: {} bytes", stream->outputBytes());
    return ExitCode::Ok;
}

}

ExitCode testArchive(
    std::string_view argument,
    const std::optional<std::string>& keyFile,
    const VerifyKeys& verifyKeys,
    std::uint32_t imageIndex,
    std::optional<std::uint64_t> generation
) {
    auto archive = openArchive(argument);
    if (!archive) {
        return reportFailure(argument, archive.error());
    }
    if (archive->format.container != Container::Bale && !verifyKeys.empty()) {
        return reportFailure(
            argument,
            Error{
                .kind = ErrorKind::Malformed,
                .what = "--verify-key applies only to bale archives"
            }
        );
    }
    if (archive->format.container != Container::Wim && imageIndex != 0) {
        return reportFailure(
            argument,
            Error{.kind = ErrorKind::Malformed, .what = "--image applies only to wim archives"}
        );
    }
    if (generation && archive->format.container != Container::Bale) {
        return reportFailure(
            argument,
            Error{
                .kind = ErrorKind::Malformed,
                .what = "--generation applies only to bale archives"
            }
        );
    }

    switch (archive->format.container) {
    case Container::Bale:
        return testBale(argument, std::move(archive->file), keyFile, verifyKeys, generation);
    case Container::Zip:
        return testZip(argument, std::move(archive->file));
    case Container::SevenZip:
        return testSevenZip(argument, std::move(archive->file));
    case Container::SingleFile:
        return testSingleFile(argument, std::move(*archive));
    case Container::Tar:
        return testTar(argument, std::move(*archive));
    case Container::Ar:
        return testAr(argument, std::move(archive->file));
    case Container::Cpio:
        return testCpio(argument, std::move(archive->file));
    case Container::Rpm:
        return testRpm(argument, std::move(archive->file));
    case Container::Cab:
        return testCab(argument, std::move(archive->file));
    case Container::Iso:
        return testIso(argument, std::move(archive->file));
    case Container::Udf:
        return testUdf(argument, std::move(archive->file));
    case Container::Wim:
        return testWim(argument, std::move(archive->file), imageIndex);
    case Container::Unknown:
    default:
        return reportFailure(
            argument,
            Error{.kind = ErrorKind::Unsupported, .what = "unrecognized archive format"}
        );
    }
}

}
