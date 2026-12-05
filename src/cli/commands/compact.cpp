#include "archive/reader/reader.hpp"
#include "archive/writer/writer.hpp"
#include "cli/archives/commands.hpp"
#include "cli/archives/filesystem_path.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/unlock.hpp"
#include "cli/terminal/terminal_text.hpp"

#include <cstdio>
#include <filesystem>
#include <print>
#include <system_error>
#include <utility>

namespace bale::cli {

ExitCode compactArchive(
    std::string_view archivePath,
    std::string_view outputPath,
    bool durable,
    bool experimentalEncryption,
    const std::optional<std::string>& keyFile,
    const std::optional<std::string>& signKeyFile,
    const VerifyKeys& verifyKeys
) {
    auto input = openInputFile(archivePath);
    if (!input) {
        return reportFailure(archivePath, input.error());
    }
    auto reader = archive::Reader::open(std::move(*input));
    std::optional<archive::Reader> encrypted;
    if (!reader && reader.error().kind == ErrorKind::PasswordRequired) {
        if (!experimentalEncryption) {
            return reportFailure(
                archivePath,
                Error{.kind = ErrorKind::PasswordRequired, .what = "archive is encrypted"}
            );
        }
        auto unlock = buildUnlock(keyFile, true);
        if (!unlock) {
            return reportFailure(archivePath, unlock.error());
        }
        auto retry = openInputFile(archivePath);
        if (!retry) {
            return reportFailure(archivePath, retry.error());
        }
        auto opened = archive::Reader::openEncrypted(
            std::move(*retry),
            archive::ReaderOptions{},
            std::move(*unlock)
        );
        if (!opened) {
            return reportFailure(archivePath, opened.error());
        }
        encrypted.emplace(std::move(*opened));
    } else if (!reader) {
        return reportFailure(archivePath, reader.error());
    }
    archive::Reader& active = encrypted ? *encrypted : *reader;
    if (auto signed_ = requireSignatures(active, verifyKeys); !signed_) {
        return reportFailure(archivePath, signed_.error());
    }

    std::vector<crypto::SecretBytes> signSeeds;
    if (signKeyFile) {
        auto seeds = loadSignSeeds(*signKeyFile);
        if (!seeds) {
            return reportFailure(archivePath, seeds.error());
        }
        signSeeds = std::move(*seeds);
    }

    const bool streamed = isStandardStream(outputPath);
    auto file = openOutputFile(outputPath);
    if (!file) {
        return reportFailure(outputPath, file.error());
    }

    Result<archive::WriteSummary> summary =
        fail(ErrorKind::Malformed, "unreachable compact result");
    if (encrypted) {
        summary = archive::Writer::compactEncrypted(
            std::move(*file),
            active,
            durable,
            std::move(signSeeds)
        );
    } else {
        summary = archive::Writer::compact(std::move(*file), active, durable, std::move(signSeeds));
    }
    if (!summary) {
        if (!streamed) {
            std::error_code ignored;
            std::filesystem::remove(pathFromUtf8(outputPath), ignored);
        }
        return reportFailure(archivePath, summary.error());
    }

    std::string escapedArchive;
    std::string escapedOutput;
    std::println(
        streamed ? stderr : stdout,
        "compacted {} to {}: {} entries, {} data records, {} bytes",
        escapeForTerminal(archivePath, escapedArchive),
        escapeForTerminal(outputPath, escapedOutput),
        summary->entries,
        summary->dataRecords,
        summary->archiveSize
    );
    return ExitCode::Ok;
}

}
