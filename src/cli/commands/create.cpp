#include "archive/writer/writer.hpp"
#include "cli/archives/commands.hpp"
#include "cli/archives/filesystem_path.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/output.hpp"
#include "cli/archives/unlock.hpp"
#include "cli/terminal/prompt.hpp"
#include "cli/terminal/terminal_text.hpp"
#include "formats/detect.hpp"
#include "fswalk/tree_walker.hpp"

#include <cstdio>
#include <filesystem>
#include <print>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace bale::cli {

namespace {

Result<archive::ParityConfig> resolveParity(const CreateOptions& options) {
    archive::ParityConfig config;
    if (!options.parity) {
        return config;
    }
    config = *options.parity;
    if (options.parityShardSize) {
        config.shardBytes = *options.parityShardSize;
    }
    if (auto valid = archive::validateParityConfig(config); !valid) {
        return tl::unexpected<Error>(valid.error());
    }
    return config;
}

std::string failureContext(std::string_view root, std::string_view failed) {
    if (failed.empty()) {
        return std::string(root);
    }
    while (root.size() > 1 && root.ends_with('/')) {
        root.remove_suffix(1);
    }
    std::string context(root);
    context.push_back('/');
    context.append(failed);
    return context;
}

Result<void> addTree(ArchiveOutput& output, TreeWalker& walker, std::string& failed) {
    while (true) {
        auto next = walker.next();
        if (!next) {
            failed = walker.failedPath();
            return tl::unexpected<Error>(next.error());
        }
        if (*next == nullptr) {
            return {};
        }

        const WalkEntry& entry = **next;
        archive::EntryAttributes attributes{
            .mtimeNanoseconds = entry.mtimeNanoseconds,
            .mode = entry.mode,
            .uid = entry.uid,
            .gid = entry.gid,
        };
        Result<void> added;
        switch (entry.kind) {
        case WalkKind::Directory:
            added = output.addDirectory(entry.path, attributes);
            break;
        case WalkKind::Regular:
            added = output.addFile(entry.path, *entry.file, entry.size, attributes);
            break;
        case WalkKind::Symlink:
            added = output.addSymlink(entry.path, entry.target, attributes);
            break;
        case WalkKind::HardLink:
            added = output.addHardLink(entry.path, entry.target, attributes);
            break;
        }
        if (!added) {
            failed = entry.path;
            return added;
        }
    }
}

ExitCode writeArchive(
    File file,
    std::string_view archivePath,
    std::string_view directory,
    const CreateOptions& options
) {
    std::FILE* summaryOut = isStandardStream(archivePath) ? stderr : stdout;
    std::vector<crypto::SecretBytes> signSeeds;
    if (options.signKeyFile) {
        auto seeds = loadSignSeeds(*options.signKeyFile);
        if (!seeds) {
            return reportFailure(archivePath, seeds.error());
        }
        signSeeds = std::move(*seeds);
    }
    if (options.experimentalEncryption) {
        if (options.format != OutputFormat::Bale) {
            return reportFailure(
                archivePath,
                Error{.kind = ErrorKind::Malformed, .what = "encryption only applies to bale"}
            );
        }
        archive::WriterSecrets secrets;
        secrets.recipientPublicKeys = options.recipients;
        auto password = promptPassword("bale password: ");
        if (password) {
            secrets.hasPassword = true;
            secrets.password = std::move(*password);
        } else if (options.recipients.empty()) {
            return reportFailure(archivePath, password.error());
        } else {
            std::println(stderr, "bale: no password prompt; using recipient slots only");
        }
        archive::WriterOptions writerOptions;
        writerOptions.chunkSize = options.chunkSize;
        writerOptions.chunkPolicy = options.chunkPolicy;
        writerOptions.cdc = options.cdc;
        writerOptions.compression = options.compression;
        writerOptions.durable = options.durable;
        writerOptions.workers = options.workers;
        writerOptions.experimentalEncryption = true;
        auto parity = resolveParity(options);
        if (!parity) {
            return reportFailure(archivePath, parity.error());
        }
        writerOptions.parity = *parity;
        auto writer =
            archive::Writer::createEncrypted(std::move(file), writerOptions, std::move(secrets));
        if (!writer) {
            return reportFailure(archivePath, writer.error());
        }
        for (auto& seed : signSeeds) {
            if (auto added = writer->addSignSeed(std::move(seed)); !added) {
                return reportFailure(archivePath, added.error());
            }
        }
        auto added = writer->addTree(pathFromUtf8(directory), pathFromUtf8(archivePath));
        reportSkipped(writer->skipped());
        if (!added) {
            return reportFailure(failureContext(directory, writer->failedPath()), added.error());
        }
        auto summary = writer->finish();
        if (!summary) {
            return reportFailure(archivePath, summary.error());
        }
        std::string escaped;
        std::println(
            summaryOut,
            "created {}: {} entries, {} bytes of content in {} unique of {} chunks, {} bytes total "
            "(encrypted, experimental)",
            escapeForTerminal(archivePath, escaped),
            summary->entries,
            summary->contentBytes,
            summary->dataRecords,
            summary->chunkReferences,
            summary->archiveSize
        );
        return ExitCode::Ok;
    }
    OutputOptions outputOptions;
    outputOptions.format = options.format;
    outputOptions.level = options.level;
    outputOptions.sevenZipCodec = options.sevenZipCodec;
    outputOptions.sevenZipLevel = options.sevenZipLevel;
    outputOptions.sevenZipSolid = options.sevenZipSolid;
    outputOptions.native.chunkSize = options.chunkSize;
    outputOptions.native.chunkPolicy = options.chunkPolicy;
    outputOptions.native.cdc = options.cdc;
    outputOptions.native.compression = options.compression;
    outputOptions.native.durable = options.durable;
    outputOptions.native.workers = options.workers;
    auto outputParity = resolveParity(options);
    if (!outputParity) {
        return reportFailure(archivePath, outputParity.error());
    }
    outputOptions.native.parity = *outputParity;
    auto output = ArchiveOutput::create(std::move(file), outputOptions);
    if (!output) {
        return reportFailure(archivePath, output.error());
    }
    for (auto& seed : signSeeds) {
        if (auto added = output->addSignSeed(std::move(seed)); !added) {
            return reportFailure(archivePath, added.error());
        }
    }

    WalkOptions walkOptions;
    walkOptions.limits = outputOptions.native.limits;
    walkOptions.exclude = pathFromUtf8(archivePath);
    walkOptions.hardLinks = output->storesHardLinks();
    auto walker = TreeWalker::open(pathFromUtf8(directory), walkOptions);
    if (!walker) {
        return reportFailure(directory, walker.error());
    }

    std::string failedPath;
    auto added = addTree(*output, *walker, failedPath);
    reportSkipped(walker->skipped());
    if (!added) {
        return reportFailure(failureContext(directory, failedPath), added.error());
    }

    auto summary = output->finish();
    if (!summary) {
        return reportFailure(archivePath, summary.error());
    }

    std::string escaped;
    if (summary->native) {
        const auto native = summary->native.value_or(archive::WriteSummary{});
        std::println(
            summaryOut,
            "created {}: {} entries, {} bytes of content in {} unique of {} chunks, {} bytes total",
            escapeForTerminal(archivePath, escaped),
            native.entries,
            native.contentBytes,
            native.dataRecords,
            native.chunkReferences,
            native.archiveSize
        );
        return ExitCode::Ok;
    }
    std::println(
        summaryOut,
        "created {} ({}): {} entries, {} bytes total",
        escapeForTerminal(archivePath, escaped),
        name(options.format),
        summary->entries,
        summary->archiveSize
    );
    return ExitCode::Ok;
}

}

ExitCode createArchive(
    std::string_view archivePath,
    std::string_view directory,
    const CreateOptions& options
) {
    const bool streamed = isStandardStream(archivePath);
    auto file = openOutputFile(archivePath);
    if (!file) {
        return reportFailure(archivePath, file.error());
    }

    auto result = writeArchive(std::move(*file), archivePath, directory, options);
    if (result != ExitCode::Ok && !streamed) {
        std::error_code ignored;
        std::filesystem::remove(pathFromUtf8(archivePath), ignored);
    }
    return result;
}

ExitCode updateArchive(
    std::string_view archivePath,
    std::string_view directory,
    const CreateOptions& options
) {
    std::vector<crypto::SecretBytes> signSeeds;
    if (options.signKeyFile) {
        auto seeds = loadSignSeeds(*options.signKeyFile);
        if (!seeds) {
            return reportFailure(archivePath, seeds.error());
        }
        signSeeds = std::move(*seeds);
    }

    Container detectedKind = Container::Unknown;
    {
        // NOTE: the probe handle must die here: Windows cannot replace a
        // file with open handles, and the 7z rewrite below renames over it.
        auto probe = File::openRead(pathFromUtf8(archivePath));
        if (!probe) {
            return reportFailure(archivePath, probe.error());
        }
        auto detected = detectFormat(*probe);
        if (!detected) {
            return reportFailure(archivePath, detected.error());
        }
        detectedKind = detected->container;
    }

    if (detectedKind == Container::SevenZip) {
        return updateSevenZipArchive(archivePath, directory, options, std::move(signSeeds));
    }
    if (detectedKind != Container::Bale) {
        return reportFailure(
            archivePath,
            Error{.kind = ErrorKind::Unsupported, .what = "update supports .bale and .7z archives"}
        );
    }
    if (options.codecName && !isBaleCodecName(*options.codecName)) {
        std::string onlySevenZip = "--codec " + *options.codecName + " applies only to 7z";
        return reportFailure(
            archivePath,
            Error{.kind = ErrorKind::Unsupported, .what = onlySevenZip}
        );
    }
    if (options.sevenZipSolidExplicit) {
        return reportFailure(
            archivePath,
            Error{.kind = ErrorKind::Unsupported, .what = "--solid and --no-solid apply only to 7z"}
        );
    }

    auto file = File::openAppend(pathFromUtf8(archivePath));
    if (!file) {
        return reportFailure(archivePath, file.error());
    }

    if (options.experimentalEncryption) {
        archive::WriterSecrets secrets;
        secrets.recipientPublicKeys = options.recipients;
        auto password = promptPassword("bale password: ");
        if (password) {
            secrets.hasPassword = true;
            secrets.password = std::move(*password);
        } else if (options.recipients.empty()) {
            return reportFailure(archivePath, password.error());
        } else {
            std::println(stderr, "bale: no password prompt; using recipient slots only");
        }
        auto unlock = buildUnlock(options.keyFile, options.recipients.empty());
        if (!unlock) {
            return reportFailure(archivePath, unlock.error());
        }
        archive::WriterOptions writerOptions;
        writerOptions.chunkSize = options.chunkSize;
        writerOptions.chunkPolicy = options.chunkPolicy;
        writerOptions.cdc = options.cdc;
        writerOptions.compression = options.compression;
        writerOptions.durable = options.durable;
        writerOptions.workers = options.workers;
        writerOptions.experimentalEncryption = true;
        auto updateParity = resolveParity(options);
        if (!updateParity) {
            return reportFailure(archivePath, updateParity.error());
        }
        writerOptions.parity = *updateParity;
        auto writer = archive::Writer::appendEncrypted(
            std::move(*file),
            writerOptions,
            std::move(secrets),
            std::move(*unlock)
        );
        if (!writer) {
            return reportFailure(archivePath, writer.error());
        }
        for (auto& seed : signSeeds) {
            if (auto added = writer->addSignSeed(std::move(seed)); !added) {
                return reportFailure(archivePath, added.error());
            }
        }
        auto added = writer->addTree(pathFromUtf8(directory), pathFromUtf8(archivePath));
        reportSkipped(writer->skipped());
        if (!added) {
            return reportFailure(failureContext(directory, writer->failedPath()), added.error());
        }
        auto summary = writer->finish();
        if (!summary) {
            return reportFailure(archivePath, summary.error());
        }
        std::string escaped;
        std::println(
            "updated {}: {} entries, {} bytes of content in {} unique of {} chunks, {} bytes total "
            "(encrypted, experimental)",
            escapeForTerminal(archivePath, escaped),
            summary->entries,
            summary->contentBytes,
            summary->dataRecords,
            summary->chunkReferences,
            summary->archiveSize
        );
        return ExitCode::Ok;
    }

    archive::WriterOptions writerOptions;
    writerOptions.chunkSize = options.chunkSize;
    writerOptions.chunkPolicy = options.chunkPolicy;
    writerOptions.cdc = options.cdc;
    writerOptions.compression = options.compression;
    writerOptions.durable = options.durable;
    writerOptions.workers = options.workers;
    auto appendParity = resolveParity(options);
    if (!appendParity) {
        return reportFailure(archivePath, appendParity.error());
    }
    writerOptions.parity = *appendParity;
    auto writer = archive::Writer::append(std::move(*file), writerOptions);
    if (!writer) {
        return reportFailure(archivePath, writer.error());
    }
    for (auto& seed : signSeeds) {
        if (auto added = writer->addSignSeed(std::move(seed)); !added) {
            return reportFailure(archivePath, added.error());
        }
    }

    auto added = writer->addTree(pathFromUtf8(directory), pathFromUtf8(archivePath));
    reportSkipped(writer->skipped());
    if (!added) {
        return reportFailure(failureContext(directory, writer->failedPath()), added.error());
    }

    auto summary = writer->finish();
    if (!summary) {
        return reportFailure(archivePath, summary.error());
    }

    std::string escaped;
    if (summary->unchanged) {
        std::println(
            "unchanged {}: nothing to add, {} entries, {} bytes total",
            escapeForTerminal(archivePath, escaped),
            summary->entries,
            summary->archiveSize
        );
        return ExitCode::Ok;
    }
    std::println(
        "updated {}: {} entries, {} bytes of content in {} unique of {} chunks, {} bytes total",
        escapeForTerminal(archivePath, escaped),
        summary->entries,
        summary->contentBytes,
        summary->dataRecords,
        summary->chunkReferences,
        summary->archiveSize
    );
    return ExitCode::Ok;
}

ExitCode createArchiveFromPath(std::string_view input) {
    std::filesystem::path source = pathFromUtf8(input);
    std::error_code error;
    auto status = std::filesystem::symlink_status(source, error);
    if (error) {
        Error failure{.kind = ErrorKind::Io, .what = "cannot inspect path"};
        failure.systemCode = error.value();
        return reportFailure(input, failure);
    }
    if (status.type() == std::filesystem::file_type::symlink) {
        return reportFailure(
            input,
            Error{.kind = ErrorKind::UnsafePath, .what = "source is a symlink"}
        );
    }
    if (status.type() != std::filesystem::file_type::directory &&
        status.type() != std::filesystem::file_type::regular) {
        return reportFailure(
            input,
            Error{
                .kind = ErrorKind::Unsupported,
                .what = "source is not a regular file or directory"
            }
        );
    }

    auto output = source;
    output += pathFromUtf8(".bale");
    auto file = File::createNew(output);
    if (!file) {
        return reportFailure(pathToUtf8(output), file.error());
    }

    auto write = [&]() -> Result<archive::WriteSummary> {
        archive::WriterOptions writerOptions;
        auto writer = archive::Writer::create(std::move(*file), writerOptions);
        if (!writer) {
            return tl::unexpected<Error>(writer.error());
        }

        Result<void> added;
        if (status.type() == std::filesystem::file_type::directory) {
            added = writer->addTree(source, output);
        } else {
            auto sourceFile = File::openRegularNoFollow(source);
            if (!sourceFile) {
                return tl::unexpected<Error>(sourceFile.error());
            }
            auto name = pathToUtf8(source.filename());
            added = writer->addFile(name, *sourceFile);
        }
        if (!added) {
            return tl::unexpected<Error>(added.error());
        }
        return writer->finish();
    }();
    if (!write) {
        std::filesystem::remove(output, error);
        return reportFailure(pathToUtf8(output), write.error());
    }

    std::string escaped;
    std::println("created {}", escapeForTerminal(pathToUtf8(output), escaped));
    return ExitCode::Ok;
}

}
