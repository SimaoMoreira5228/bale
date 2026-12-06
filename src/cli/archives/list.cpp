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

constexpr std::int64_t earliestPrintableTime = -62135596800;
constexpr std::int64_t latestPrintableTime = 253402300799;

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

}
