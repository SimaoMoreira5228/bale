#pragma once

#include "archive/reader/reader.hpp"
#include "cli/archives/commands.hpp"
#include "cli/archives/filesystem_path.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/owner.hpp"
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

constexpr std::size_t extractChunkSize = std::size_t{256} * 1024;
constexpr std::uint64_t maxSymlinkTargetBytes = 4096;

struct Tally {
    std::uint64_t extracted = 0;
    std::uint64_t skipped = 0;
    std::uint64_t filtered = 0;
    std::uint64_t failed = 0;
    ExitCode firstFailure = ExitCode::Ok;
};

inline EntryResult filteredEntry() {
    return EntryResult{
        .outcome = EntryOutcome::Filtered,
        .reason = {},
    };
}

class Session {
  public:
    Session(
        Extractor extractor,
        std::string_view destination,
        const ExtractPolicy& policy,
        PathPolicy pathPolicy
    ) :
        extractor_(std::move(extractor)), destination_(destination), limits_(policy.limits),
        pathPolicy_(pathPolicy), scratch_(extractChunkSize),
        filter_(policy.includes, policy.excludes) {
    }

    [[nodiscard]] Extractor& extractor() {
        return extractor_;
    }

    [[nodiscard]] std::span<std::byte> scratch() {
        return scratch_;
    }

    [[nodiscard]] bool selected(std::string_view path) const {
        return filter_.selected(path);
    }

    [[nodiscard]] bool windowsNames() const {
        return pathPolicy_.windowsSafe;
    }

    [[nodiscard]] Result<ArchivePath> path(std::string_view raw) {
        return normalizeArchivePath(std::as_bytes(std::span(raw)), pathPolicy_, limits_, path_);
    }

    [[nodiscard]] Result<ArchivePath> linkPath(std::string_view raw) {
        return normalizeArchivePath(std::as_bytes(std::span(raw)), pathPolicy_, limits_, link_);
    }

    [[nodiscard]] std::string& linkTarget() {
        return linkTarget_;
    }

    [[nodiscard]] std::string& zipName() {
        return zipName_;
    }

    void record(std::string_view name, const Result<EntryResult>& result) {
        if (!result) {
            fail(name, result.error());
            return;
        }
        if (result->outcome == EntryOutcome::Skipped) {
            ++tally_.skipped;
            std::println(
                stderr,
                "bale: skipped {}: {}",
                escapeForTerminal(name, escaped_),
                result->reason
            );
            return;
        }
        if (result->outcome == EntryOutcome::Filtered) {
            ++tally_.filtered;
            return;
        }
        ++tally_.extracted;
    }

    void fail(std::string_view name, const Error& error) {
        if (repeatsLastFailure(error)) {
            return;
        }
        lastFailure_ = error;

        ++tally_.failed;
        if (tally_.firstFailure == ExitCode::Ok) {
            tally_.firstFailure = exitCodeFor(error.kind);
        }
        reportError(escapeForTerminal(name, escaped_), error);
    }

    [[nodiscard]] ExitCode finish() {
        auto times = extractor_.finish();
        if (!times) {
            fail(destination_, times.error());
        }

        std::println(
            "extracted {}, skipped {}, filtered {}, failed {}",
            tally_.extracted,
            tally_.skipped,
            tally_.filtered,
            tally_.failed
        );
        return tally_.firstFailure;
    }

  private:
    Extractor extractor_;
    std::string_view destination_;
    Limits limits_;
    PathPolicy pathPolicy_;
    std::vector<std::byte> scratch_;
    EntryFilter filter_;
    std::string path_;
    std::string link_;
    std::string linkTarget_;
    std::string zipName_;
    [[nodiscard]] bool repeatsLastFailure(const Error& error) const {
        if (!lastFailure_ || error.offset == Error::noOffset) {
            return false;
        }
        return lastFailure_->kind == error.kind && lastFailure_->offset == error.offset &&
            lastFailure_->what == error.what;
    }

    std::string escaped_;
    Tally tally_;
    std::optional<Error> lastFailure_;
};

template <typename Stream>
[[nodiscard]] Result<EntryResult> writeFile(
    Session& session,
    const ArchivePath& path,
    const EntryMetadata& metadata,
    Stream&& stream
) {
    auto pending = session.extractor().beginFile(path, metadata);
    if (!pending) {
        return tl::unexpected<Error>(pending.error());
    }

    auto written = stream([&pending](std::span<const std::byte> chunk) {
        return pending->write(chunk);
    });
    if (!written) {
        return tl::unexpected<Error>(written.error());
    }
    return pending->commit();
}

ExitCode extractTar(std::string_view argument, OpenedArchive archive, Session& session);
ExitCode extractSingleFile(std::string_view argument, OpenedArchive archive, Session& session);
ExitCode extractZip(std::string_view argument, File file, Session& session);
ExitCode extractSevenZip(std::string_view argument, File file, Session& session);
ExitCode extractAr(std::string_view argument, File file, Session& session);
ExitCode extractCpio(std::string_view argument, File file, Session& session);
ExitCode extractRpm(std::string_view argument, File file, Session& session);
ExitCode extractIso(std::string_view argument, File file, Session& session);
ExitCode extractUdf(std::string_view argument, File file, Session& session);
ExitCode extractCab(std::string_view argument, File file, Session& session);
ExitCode
extractWim(std::string_view argument, File file, Session& session, std::uint32_t imageIndex);
ExitCode extractBale(
    std::string_view argument,
    File file,
    Session& session,
    const std::optional<std::string>& keyFile,
    const VerifyKeys& verifyKeys,
    std::optional<std::uint64_t> generation
);

}
