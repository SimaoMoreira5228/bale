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

Result<void> requireSignatures(const archive::Reader& reader, const VerifyKeys& keys) {
    if (keys.empty()) {
        return {};
    }
    std::vector<std::array<std::byte, archive::signerIdSize>> keyViews(keys.begin(), keys.end());
    return reader.verifySignatures(keyViews);
}

namespace {

constexpr std::int64_t earliestPrintableTime = -62135596800;
constexpr std::int64_t latestPrintableTime = 253402300799;
constexpr std::size_t testChunkSize = std::size_t{64} * 1024;

struct CivilTime {
    int year = 0;
    unsigned month = 0;
    unsigned day = 0;
    unsigned hour = 0;
    unsigned minute = 0;
    unsigned second = 0;
};

[[nodiscard]] std::optional<CivilTime> civilFromUnix(std::int64_t seconds) {
    if (seconds < earliestPrintableTime || seconds > latestPrintableTime) {
        return std::nullopt;
    }

    std::chrono::sys_seconds point{std::chrono::seconds{seconds}};
    auto midnight = std::chrono::floor<std::chrono::days>(point);
    std::chrono::year_month_day date{midnight};
    std::chrono::hh_mm_ss time{point - midnight};
    return CivilTime{
        .year = static_cast<int>(date.year()),
        .month = static_cast<unsigned>(date.month()),
        .day = static_cast<unsigned>(date.day()),
        .hour = static_cast<unsigned>(time.hours().count()),
        .minute = static_cast<unsigned>(time.minutes().count()),
        .second = static_cast<unsigned>(time.seconds().count()),
    };
}

void printRow(
    char kind,
    std::optional<std::uint64_t> size,
    std::optional<CivilTime> time,
    std::string_view name,
    std::string_view linkTarget = {}
) {
    if (size) {
        std::print("{} {:>14} ", kind, *size);
    } else {
        std::print("{} {:>14} ", kind, "-");
    }

    if (time) {
        std::print(
            "{:04}-{:02}-{:02} {:02}:{:02} {}",
            time->year,
            time->month,
            time->day,
            time->hour,
            time->minute,
            name
        );
    } else {
        std::print("{:16} {}", "", name);
    }

    if (linkTarget.empty()) {
        std::println("");
    } else {
        std::println(" -> {}", linkTarget);
    }
}

std::string_view kindName(char kind) {
    switch (kind) {
    case '-':
        return "file";
    case 'd':
        return "directory";
    case 'l':
        return "symlink";
    case 'h':
        return "hardlink";
    case 'c':
        return "character-device";
    case 'b':
        return "block-device";
    case 'p':
        return "fifo";
    case 's':
        return "socket";
    default:
        return "other";
    }
}

std::string civilTimeText(const CivilTime& time) {
    char buffer[32];
    std::snprintf(
        buffer,
        sizeof(buffer),
        "%04d-%02u-%02uT%02u:%02u:%02u",
        time.year,
        time.month,
        time.day,
        time.hour,
        time.minute,
        time.second
    );
    return buffer;
}

class Listing {
  public:
    Listing(bool json, bool detailed) : json_(json), detailed_(detailed) {
        if (json_) {
            writer_.beginArray();
        }
    }

    Listing(const Listing&) = delete;
    Listing& operator=(const Listing&) = delete;

    ~Listing() {
        if (!json_) {
            return;
        }
        writer_.endArray();
        std::fputc('\n', stdout);
    }

    void
    row(char kind,
        std::optional<std::uint64_t> size,
        std::optional<CivilTime> time,
        std::string_view name,
        std::string_view target = {}) {
        if (json_) {
            writer_.beginObject();
            writer_.key("path");
            writer_.string(name);
            writer_.key("kind");
            writer_.string(kindName(kind));
            writer_.key("size");
            if (size) {
                writer_.number(*size);
            } else {
                writer_.null();
            }
            writer_.key("modified");
            if (time) {
                writer_.string(civilTimeText(*time));
            } else {
                writer_.null();
            }
            writer_.key("target");
            if (target.empty()) {
                writer_.null();
            } else {
                writer_.string(target);
            }
            writer_.endObject();
            return;
        }

        std::string escapedName;
        auto displayed = escapeForTerminal(name, escapedName);
        if (!detailed_) {
            std::println("{}", displayed);
            return;
        }

        std::string escapedTarget;
        auto targetText = escapeForTerminal(target, escapedTarget);
        printRow(kind, size, time, displayed, targetText);
    }

  private:
    bool json_;
    bool detailed_;
    JsonWriter writer_{stdout};
};

[[nodiscard]] bool isZipDirectory(const zip::Entry& entry) {
    return entry.name.ends_with('/');
}

[[nodiscard]] char zipKind(const zip::Entry& entry) {
    constexpr std::uint16_t fileTypeMask = 0170000;
    constexpr std::uint16_t symlinkType = 0120000;

    if (entry.unixMode && (*entry.unixMode & fileTypeMask) == symlinkType) {
        return 'l';
    }
    if (isZipDirectory(entry)) {
        return 'd';
    }
    return '-';
}

[[nodiscard]] std::optional<CivilTime> zipTime(const zip::Entry& entry) {
    if (entry.modifiedUnixTime) {
        return civilFromUnix(*entry.modifiedUnixTime);
    }

    auto dos = zip::decodeDosDateTime(entry.dosDate, entry.dosTime);
    return CivilTime{
        .year = dos.year,
        .month = dos.month,
        .day = dos.day,
        .hour = dos.hour,
        .minute = dos.minute,
        .second = dos.second,
    };
}

[[nodiscard]] char tarKind(tar::EntryKind kind) {
    switch (kind) {
    case tar::EntryKind::Regular:
        return '-';
    case tar::EntryKind::HardLink:
        return 'h';
    case tar::EntryKind::Symlink:
        return 'l';
    case tar::EntryKind::CharDevice:
        return 'c';
    case tar::EntryKind::BlockDevice:
        return 'b';
    case tar::EntryKind::Directory:
        return 'd';
    case tar::EntryKind::Fifo:
        return 'p';
    case tar::EntryKind::Other:
        return '?';
    }
    return '?';
}

ExitCode listZip(std::string_view argument, File file, Listing& listing) {
    auto reader = zip::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    auto cursor = reader->entries();
    zip::Entry entry;
    std::string nameStorage;
    while (true) {
        auto more = cursor.next(entry);
        if (!more) {
            return reportFailure(argument, more.error());
        }
        if (!*more) {
            return ExitCode::Ok;
        }

        auto utf8Name = zip::nameAsUtf8(entry, nameStorage);
        if (!utf8Name) {
            return reportFailure(argument, utf8Name.error());
        }
        listing.row(zipKind(entry), entry.uncompressedSize, zipTime(entry), *utf8Name);
    }
}

[[nodiscard]] std::optional<CivilTime> sevenZipTime(const sevenzip::Entry& entry) {
    if (!entry.mtimeNanoseconds) {
        return std::nullopt;
    }

    constexpr std::int64_t perSecond = 1'000'000'000;
    std::int64_t seconds = *entry.mtimeNanoseconds / perSecond;
    if (*entry.mtimeNanoseconds % perSecond < 0) {
        --seconds;
    }
    return civilFromUnix(seconds);
}

ExitCode listSevenZip(std::string_view argument, File file, Listing& listing) {
    auto reader = sevenzip::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        listing.row(entry.directory ? 'd' : '-', entry.size, sevenZipTime(entry), entry.name);
    }
    return ExitCode::Ok;
}

ExitCode listTar(std::string_view argument, OpenedArchive archive, Listing& listing) {
    auto source = openTarSource(std::move(archive.file), archive.format.compression);
    if (!source) {
        return reportFailure(argument, source.error());
    }

    tar::Reader reader(std::move(*source));
    while (true) {
        auto next = reader.next();
        if (!next) {
            return reportFailure(argument, next.error());
        }

        const tar::Entry* entry = *next;
        if (entry == nullptr) {
            return ExitCode::Ok;
        }

        listing.row(
            tarKind(entry->kind),
            entry->size,
            civilFromUnix(entry->mtimeSeconds),
            entry->path,
            entry->linkTarget
        );
    }
}

[[nodiscard]] char isoKind(iso::EntryKind kind) {
    switch (kind) {
    case iso::EntryKind::Regular:
        return '-';
    case iso::EntryKind::Directory:
        return 'd';
    case iso::EntryKind::Symlink:
        return 'l';
    case iso::EntryKind::CharDevice:
        return 'c';
    case iso::EntryKind::BlockDevice:
        return 'b';
    case iso::EntryKind::Fifo:
        return 'p';
    case iso::EntryKind::Socket:
        return 's';
    case iso::EntryKind::Other:
        return '?';
    }
    return '?';
}

[[nodiscard]] char cpioKind(cpio::EntryKind kind) {
    switch (kind) {
    case cpio::EntryKind::Regular:
        return '-';
    case cpio::EntryKind::Directory:
        return 'd';
    case cpio::EntryKind::Symlink:
        return 'l';
    case cpio::EntryKind::HardLink:
        return 'h';
    case cpio::EntryKind::CharDevice:
        return 'c';
    case cpio::EntryKind::BlockDevice:
        return 'b';
    case cpio::EntryKind::Fifo:
        return 'p';
    case cpio::EntryKind::Socket:
        return 's';
    case cpio::EntryKind::Other:
        return '?';
    }
    return '?';
}

[[nodiscard]] char rpmKind(rpm::EntryKind kind) {
    switch (kind) {
    case rpm::EntryKind::Regular:
        return '-';
    case rpm::EntryKind::Directory:
        return 'd';
    case rpm::EntryKind::Symlink:
        return 'l';
    case rpm::EntryKind::HardLink:
        return 'h';
    case rpm::EntryKind::CharDevice:
        return 'c';
    case rpm::EntryKind::BlockDevice:
        return 'b';
    case rpm::EntryKind::Fifo:
        return 'p';
    case rpm::EntryKind::Socket:
        return 's';
    case rpm::EntryKind::Other:
        return '?';
    }
    return '?';
}

ExitCode listAr(std::string_view argument, File file, Listing& listing) {
    auto reader = ar::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        listing.row('-', entry.size, civilFromUnix(entry.mtimeSeconds), entry.name);
    }
    return ExitCode::Ok;
}

ExitCode listCpio(std::string_view argument, File file, Listing& listing) {
    auto reader = cpio::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        listing.row(
            cpioKind(entry.kind),
            entry.size,
            civilFromUnix(entry.mtimeSeconds),
            entry.name,
            entry.linkTarget
        );
    }
    return ExitCode::Ok;
}

ExitCode listRpm(std::string_view argument, File file, Listing& listing) {
    auto reader = rpm::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        listing.row(
            rpmKind(entry.kind),
            entry.size,
            civilFromUnix(entry.mtimeSeconds),
            entry.name,
            entry.linkTarget
        );
    }
    return ExitCode::Ok;
}

[[nodiscard]] char wimKind(wim::EntryKind kind) {
    switch (kind) {
    case wim::EntryKind::Regular:
        return '-';
    case wim::EntryKind::Directory:
        return 'd';
    case wim::EntryKind::Symlink:
        return 'l';
    case wim::EntryKind::HardLink:
        return 'h';
    case wim::EntryKind::AlternateStream:
        return 'a';
    case wim::EntryKind::Other:
        return '?';
    }
    return '?';
}

ExitCode listCab(std::string_view argument, File file, Listing& listing) {
    auto reader = cab::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        listing.row(
            entry.directory ? 'd' : '-',
            entry.size,
            civilFromUnix(entry.mtimeSeconds),
            entry.name
        );
    }
    return ExitCode::Ok;
}

ExitCode listIso(std::string_view argument, File file, Listing& listing) {
    auto reader = iso::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        listing.row(
            isoKind(entry.kind),
            entry.size,
            civilFromUnix(entry.mtimeSeconds),
            entry.name,
            entry.linkTarget
        );
    }
    return ExitCode::Ok;
}

[[nodiscard]] char udfKind(udf::EntryKind kind) {
    switch (kind) {
    case udf::EntryKind::Regular:
        return '-';
    case udf::EntryKind::Directory:
        return 'd';
    case udf::EntryKind::Symlink:
        return 'l';
    case udf::EntryKind::CharDevice:
        return 'c';
    case udf::EntryKind::BlockDevice:
        return 'b';
    case udf::EntryKind::Fifo:
        return 'p';
    case udf::EntryKind::Socket:
        return 's';
    case udf::EntryKind::Other:
        return '?';
    }
    return '?';
}

ExitCode listUdf(std::string_view argument, File file, Listing& listing) {
    auto reader = udf::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        listing.row(
            udfKind(entry.kind),
            entry.size,
            civilFromUnix(entry.mtimeSeconds),
            entry.name,
            entry.linkTarget
        );
    }
    return ExitCode::Ok;
}

[[nodiscard]] char baleKind(archive::EntryKind kind) {
    switch (kind) {
    case archive::EntryKind::Regular:
        return '-';
    case archive::EntryKind::Directory:
        return 'd';
    case archive::EntryKind::Symlink:
        return 'l';
    case archive::EntryKind::HardLink:
        return 'h';
    }
    return '?';
}

[[nodiscard]] std::optional<CivilTime> baleTime(const archive::ManifestEntry& entry) {
    constexpr std::int64_t perSecond = 1'000'000'000;
    if (!entry.mtimeNanoseconds) {
        return std::nullopt;
    }

    std::int64_t seconds = *entry.mtimeNanoseconds / perSecond;
    if (*entry.mtimeNanoseconds % perSecond < 0) {
        --seconds;
    }
    return civilFromUnix(seconds);
}

ExitCode
listBale(std::string_view argument, File file, const ListOptions& options, Listing& listing) {
    auto reader = archive::Reader::open(std::move(file));
    std::optional<archive::Reader> encrypted;
    if (!reader && reader.error().kind == ErrorKind::PasswordRequired) {
        auto unlock = buildUnlock(options.keyFile, true);
        if (!unlock) {
            return reportFailure(argument, unlock.error());
        }
        // NOTE: reopen the file for the encrypted path; the moved-from File is unusable.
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

    if (options.generation) {
        auto selected = active.selectGeneration(*options.generation);
        if (!selected) {
            return reportFailure(argument, selected.error());
        }
    }

    if (auto signed_ = requireSignatures(active, options.verifyKeys); !signed_) {
        return reportFailure(argument, signed_.error());
    }
    if (!options.verifyKeys.empty() && !options.json) {
        std::println("signature: ok, signed by the verification key");
    }

    for (const auto& entry : active.manifest().entries) {
        listing.row(baleKind(entry.kind), entry.length, baleTime(entry), entry.path, entry.target);
    }
    return ExitCode::Ok;
}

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
        if (isZipDirectory(entry) && entry.uncompressedSize == 0) {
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

ExitCode
listWim(std::string_view argument, File file, const ListOptions& options, Listing& listing) {
    auto reader = wim::Reader::open(std::move(file), {}, options.imageIndex);
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    for (const auto& entry : reader->entries()) {
        listing.row(
            wimKind(entry.kind),
            entry.size,
            civilFromUnix(entry.mtimeSeconds),
            entry.name,
            entry.linkTarget
        );
    }
    return ExitCode::Ok;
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

ExitCode listSingleFile(std::string_view argument, OpenedArchive archive, Listing& listing) {
    auto stream = CompressedStream::open(std::move(archive.file), archive.format.compression);
    if (!stream) {
        return reportFailure(argument, stream.error());
    }

    std::string normalized;
    auto path = singleFileName(argument, *stream, hostWindowsNames, normalized);
    if (!path) {
        return reportFailure(argument, path.error());
    }

    std::optional<CivilTime> time;
    const auto* header = stream->gzipHeader();
    if (header != nullptr && header->mtime != 0) {
        time = civilFromUnix(header->mtime);
    }
    listing.row('-', std::nullopt, time, path->path);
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

ExitCode exitCodeFor(ErrorKind kind) {
    switch (kind) {
    case ErrorKind::Truncated:
    case ErrorKind::Malformed:
        return ExitCode::InvalidArchive;
    case ErrorKind::Unsupported:
        return ExitCode::Unsupported;
    case ErrorKind::Integrity:
        return ExitCode::Integrity;
    case ErrorKind::LimitExceeded:
        return ExitCode::LimitExceeded;
    case ErrorKind::UnsafePath:
        return ExitCode::UnsafePath;
    case ErrorKind::PasswordRequired:
        return ExitCode::PasswordRequired;
    case ErrorKind::Io:
        return ExitCode::Io;
    case ErrorKind::AlreadyExists:
        return ExitCode::AlreadyExists;
    }
    return ExitCode::InvalidArchive;
}

void reportError(std::string_view context, const Error& error) {
    std::print(stderr, "bale: {}: {}: {}", context, name(error.kind), error.what);
    if (error.offset != Error::noOffset) {
        std::print(stderr, " at offset {}", error.offset);
    }
    if (error.systemCode != 0) {
        std::print(stderr, ": {}", std::system_category().message(error.systemCode));
    }
    std::println(stderr, "");
}

ExitCode reportFailure(std::string_view context, const Error& error) {
    reportError(context, error);
    return exitCodeFor(error.kind);
}

Result<OpenedArchive> openArchive(std::string_view argument) {
    auto file = openInputFile(argument);
    if (!file) {
        return tl::unexpected<Error>(file.error());
    }

    auto format = detectFormat(*file);
    if (!format) {
        return tl::unexpected<Error>(format.error());
    }
    if (format->container == Container::Unknown) {
        return fail(ErrorKind::Unsupported, "unrecognized archive format");
    }

    return OpenedArchive{
        .file = std::move(*file),
        .format = *format,
    };
}

Result<tar::Source> openTarSource(File file, Compression compression) {
    if (compression == Compression::None) {
        return tar::Source::open(std::move(file));
    }

    auto stream = CompressedStream::open(std::move(file), compression);
    if (!stream) {
        return tl::unexpected<Error>(stream.error());
    }
    return tar::Source(std::move(*stream));
}

Result<ArchivePath> singleFileName(
    std::string_view archive,
    const CompressedStream& stream,
    bool windowsNames,
    std::string& out
) {
    PathPolicy policy{.windowsSafe = windowsNames};
    Limits limits;
    const auto* header = stream.gzipHeader();
    if (header != nullptr && !header->name.empty()) {
        auto stored =
            normalizeArchivePath(std::as_bytes(std::span(header->name)), policy, limits, out);
        if (stored && stored->depth == 1 && !stored->directory) {
            return stored;
        }
    }

    const bool streamed = isStandardStream(archive);
    std::string leaf =
        streamed ? std::string("stdin") : pathToUtf8(pathFromUtf8(archive).filename());
    bool stripped = false;
    for (std::string_view suffix :
         {std::string_view(".gz"),
          std::string_view(".zst"),
          std::string_view(".xz"),
          std::string_view(".bz2")}) {
        if (leaf.size() > suffix.size() && leaf.ends_with(suffix)) {
            leaf.resize(leaf.size() - suffix.size());
            stripped = true;
            break;
        }
    }
    if (!stripped && !streamed) {
        leaf += ".out";
    }
    return normalizeArchivePath(std::as_bytes(std::span(leaf)), policy, limits, out);
}

ExitCode listArchive(std::string_view argument, const ListOptions& options) {
    auto archive = openArchive(argument);
    if (!archive) {
        return reportFailure(argument, archive.error());
    }
    if (archive->format.container != Container::Bale && !options.verifyKeys.empty()) {
        return reportFailure(
            argument,
            Error{
                .kind = ErrorKind::Malformed,
                .what = "--verify-key applies only to bale archives"
            }
        );
    }

    if (archive->format.container != Container::Wim && options.imageIndex != 0) {
        return reportFailure(
            argument,
            Error{.kind = ErrorKind::Malformed, .what = "--image applies only to wim archives"}
        );
    }
    if (options.generation && archive->format.container != Container::Bale) {
        return reportFailure(
            argument,
            Error{
                .kind = ErrorKind::Malformed,
                .what = "--generation applies only to bale archives"
            }
        );
    }

    Listing listing(options.json, options.detailed);
    switch (archive->format.container) {
    case Container::Bale:
        return listBale(argument, std::move(archive->file), options, listing);
    case Container::Zip:
        return listZip(argument, std::move(archive->file), listing);
    case Container::SevenZip:
        return listSevenZip(argument, std::move(archive->file), listing);
    case Container::SingleFile:
        return listSingleFile(argument, std::move(*archive), listing);
    case Container::Tar:
        return listTar(argument, std::move(*archive), listing);
    case Container::Ar:
        return listAr(argument, std::move(archive->file), listing);
    case Container::Cpio:
        return listCpio(argument, std::move(archive->file), listing);
    case Container::Rpm:
        return listRpm(argument, std::move(archive->file), listing);
    case Container::Cab:
        return listCab(argument, std::move(archive->file), listing);
    case Container::Iso:
        return listIso(argument, std::move(archive->file), listing);
    case Container::Udf:
        return listUdf(argument, std::move(archive->file), listing);
    case Container::Wim:
        return listWim(argument, std::move(archive->file), options, listing);
    case Container::Unknown:
    default:
        return reportFailure(
            argument,
            Error{.kind = ErrorKind::Unsupported, .what = "unrecognized archive format"}
        );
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

std::optional<sevenzip::Codec> parseSevenZipCodec(std::string_view text) {
    if (text == "copy") {
        return sevenzip::Codec::Copy;
    }
    if (text == "lzma1") {
        return sevenzip::Codec::Lzma1;
    }
    if (text == "lzma2") {
        return sevenzip::Codec::Lzma2;
    }
    if (text == "deflate") {
        return sevenzip::Codec::Deflate;
    }
    if (text == "bzip2") {
        return sevenzip::Codec::Bzip2;
    }
    return std::nullopt;
}

std::string_view name(sevenzip::Codec codec) {
    switch (codec) {
    case sevenzip::Codec::Copy:
        return "copy";
    case sevenzip::Codec::Lzma1:
        return "lzma1";
    case sevenzip::Codec::Lzma2:
        return "lzma2";
    case sevenzip::Codec::Deflate:
        return "deflate";
    case sevenzip::Codec::Bzip2:
        return "bzip2";
    case sevenzip::Codec::Bcj:
        return "bcj";
    }
    return "unknown";
}

std::optional<std::string_view> checkSevenZipLevel(sevenzip::Codec codec, int level) {
    switch (codec) {
    case sevenzip::Codec::Copy:
        return "--level does not apply to copy";
    case sevenzip::Codec::Bzip2:
        if (level < 1 || level > 9) {
            return "--level must be between 1 and 9 for bzip2";
        }
        return std::nullopt;
    case sevenzip::Codec::Lzma1:
    case sevenzip::Codec::Lzma2:
    case sevenzip::Codec::Deflate:
    case sevenzip::Codec::Bcj:
        if (level < 0 || level > 9) {
            return "--level must be between 0 and 9";
        }
        return std::nullopt;
    }
    return "unknown 7z codec";
}

bool isBaleCodecName(std::string_view text) {
    return text == "raw" || text == "zstd" || text == "lz4" || text == "lzma2" || text == "brotli";
}

bool applyBaleCodecName(CreateOptions& options, std::string_view text) {
    constexpr int defaultZstdLevel = 3;
    constexpr int defaultLz4Level = 0;
    constexpr int defaultLzma2Level = 6;
    constexpr int defaultBrotliLevel = 11;
    if (text == "raw") {
        options.compression.codec = CodecId::Raw;
        options.compression.level = 0;
    } else if (text == "zstd") {
        options.compression.codec = CodecId::Zstd;
        options.compression.level = defaultZstdLevel;
    } else if (text == "lz4") {
        options.compression.codec = CodecId::Lz4;
        options.compression.level = defaultLz4Level;
    } else if (text == "lzma2") {
        options.compression.codec = CodecId::Lzma2;
        options.compression.level = defaultLzma2Level;
    } else if (text == "brotli") {
        options.compression.codec = CodecId::Brotli;
        options.compression.level = defaultBrotliLevel;
    } else {
        return false;
    }
    options.compression.preset.reset();
    return true;
}

std::optional<std::string_view> checkBaleCodecLevel(CodecId codec, std::int32_t level) {
    switch (codec) {
    case CodecId::Raw:
        return "--level does not apply to --codec raw";
    case CodecId::Zstd:
        if (level < 1 || level > 22) {
            return "--level must be between 1 and 22 for zstd";
        }
        return std::nullopt;
    case CodecId::Lz4:
        if (level < 0 || level > 12) {
            return "--level must be between 0 and 12 for lz4";
        }
        return std::nullopt;
    case CodecId::Lzma2:
        if (level < 0 || level > 9) {
            return "--level must be between 0 and 9 for lzma2";
        }
        return std::nullopt;
    case CodecId::Brotli:
        if (level < 0 || level > 11) {
            return "--level must be between 0 and 11 for brotli";
        }
        return std::nullopt;
    }
    return "codec has no levels";
}

}
