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

ExitCode extractArchive(
    std::string_view argument,
    std::string_view destination,
    const ExtractPolicy& policy,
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

    std::error_code ignored;
    auto output = pathFromUtf8(destination);
    std::filesystem::create_directories(output, ignored);
    auto extractor = Extractor::open(output, policy);
    if (!extractor) {
        return reportFailure(destination, extractor.error());
    }

    PathPolicy pathPolicy{.windowsSafe = policy.windowsNames};
    if (archive->format.container == Container::Bale) {
        Session session(std::move(*extractor), destination, policy, pathPolicy);
        return extractBale(
            argument,
            std::move(archive->file),
            session,
            keyFile,
            verifyKeys,
            generation
        );
    }
    if (archive->format.container == Container::Zip) {
        pathPolicy.backslash = Backslash::Separator;
        Session session(std::move(*extractor), destination, policy, pathPolicy);
        return extractZip(argument, std::move(archive->file), session);
    }
    if (archive->format.container == Container::SevenZip) {
        pathPolicy.backslash = Backslash::Separator;
        Session session(std::move(*extractor), destination, policy, pathPolicy);
        return extractSevenZip(argument, std::move(archive->file), session);
    }
    if (archive->format.container == Container::Cab) {
        pathPolicy.backslash = Backslash::Separator;
        Session session(std::move(*extractor), destination, policy, pathPolicy);
        return extractCab(argument, std::move(archive->file), session);
    }
    if (archive->format.container == Container::Wim) {
        pathPolicy.backslash = Backslash::Separator;
        Session session(std::move(*extractor), destination, policy, pathPolicy);
        return extractWim(argument, std::move(archive->file), session, imageIndex);
    }

    Session session(std::move(*extractor), destination, policy, pathPolicy);
    if (archive->format.container == Container::SingleFile) {
        return extractSingleFile(argument, std::move(*archive), session);
    }
    if (archive->format.container == Container::Tar) {
        return extractTar(argument, std::move(*archive), session);
    }
    if (archive->format.container == Container::Ar) {
        return extractAr(argument, std::move(archive->file), session);
    }
    if (archive->format.container == Container::Cpio) {
        return extractCpio(argument, std::move(archive->file), session);
    }
    if (archive->format.container == Container::Rpm) {
        return extractRpm(argument, std::move(archive->file), session);
    }
    if (archive->format.container == Container::Iso) {
        return extractIso(argument, std::move(archive->file), session);
    }
    if (archive->format.container == Container::Udf) {
        return extractUdf(argument, std::move(archive->file), session);
    }
    return reportFailure(
        argument,
        Error{.kind = ErrorKind::Unsupported, .what = "unrecognized archive format"}
    );
}

ExitCode extractArchiveHere(
    std::string_view argument,
    const std::optional<std::string>& keyFile,
    const VerifyKeys& verifyKeys
) {
    auto archive = pathFromUtf8(argument);
    auto destination = archive.parent_path();
    if (destination.empty()) {
        std::error_code error;
        destination = std::filesystem::current_path(error);
        if (error) {
            Error failure{.kind = ErrorKind::Io, .what = "cannot get current directory"};
            failure.systemCode = error.value();
            return reportFailure(argument, failure);
        }
    }
    return extractArchive(argument, pathToUtf8(destination), {}, keyFile, verifyKeys);
}

ExitCode extractArchiveToFolder(
    std::string_view argument,
    const std::optional<std::string>& keyFile,
    const VerifyKeys& verifyKeys
) {
    auto archive = pathFromUtf8(argument);
    auto destination = archive.parent_path() / archive.stem();
    if (destination.empty()) {
        return reportFailure(
            argument,
            Error{.kind = ErrorKind::Malformed, .what = "archive has no output folder name"}
        );
    }
    return extractArchive(argument, pathToUtf8(destination), {}, keyFile, verifyKeys);
}

}
