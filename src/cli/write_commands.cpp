#include "cli/archives/commands.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/unlock.hpp"
#include "cli/arguments.hpp"
#include "cli/commands.hpp"
#include "cli/commands/formats.hpp"

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <limits>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace bale::cli {

int runCreate(std::span<const std::string_view> arguments, bool update) {
    bale::cli::CreateOptions options;
    std::vector<std::string_view> positional;
    std::optional<std::int32_t> explicitLevel;
    std::optional<std::string> codecName;
    std::optional<bale::cli::OutputFormat> explicitFormat;
    std::string_view nativeOption;
    bool chunkSizeSet = false;
    bool cdcSizesSet = false;
    bool solidExplicit = false;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        std::string_view argument = arguments[index];
        if (argument == "--chunk-size" || argument == "--threads" || argument == "--preset" ||
            argument == "--chunking" || argument == "--chunk-min" || argument == "--chunk-target" ||
            argument == "--chunk-max" || argument == "--parity" ||
            argument == "--parity-shard-size") {
            nativeOption = argument;
        }
        if (argument == "--format") {
            if (index + 1 == arguments.size()) {
                return usageError("--format needs a name");
            }
            ++index;
            explicitFormat = bale::cli::parseOutputFormat(arguments[index]);
            if (!explicitFormat) {
                return usageError("--format must be bale, zip, 7z, tar, tar.gz or tar.zst");
            }
            continue;
        }
        if (argument == "--solid") {
            options.sevenZipSolid = true;
            solidExplicit = true;
            continue;
        }
        if (argument == "--no-solid") {
            options.sevenZipSolid = false;
            solidExplicit = true;
            continue;
        }
        if (argument == "--chunk-size") {
            if (index + 1 == arguments.size()) {
                return usageError("--chunk-size needs a size");
            }
            ++index;
            auto size = parseSize(arguments[index]);
            if (!size) {
                return usageError("invalid --chunk-size");
            }
            options.chunkSize = *size;
            chunkSizeSet = true;
            continue;
        }
        if (argument == "--chunking") {
            if (index + 1 == arguments.size()) {
                return usageError("--chunking needs fixed or cdc");
            }
            ++index;
            if (arguments[index] == "fixed") {
                options.chunkPolicy = bale::archive::ChunkPolicy::Fixed;
            } else if (arguments[index] == "cdc") {
                options.chunkPolicy = bale::archive::ChunkPolicy::Cdc;
            } else {
                return usageError("--chunking must be fixed or cdc");
            }
            continue;
        }
        if (argument == "--chunk-min" || argument == "--chunk-target" ||
            argument == "--chunk-max") {
            if (index + 1 == arguments.size()) {
                return usageError("chunk bound needs a size");
            }
            ++index;
            auto size = parseSize(arguments[index]);
            if (!size) {
                return usageError("invalid chunk bound");
            }
            if (argument == "--chunk-min") {
                options.cdc.min = *size;
            } else if (argument == "--chunk-target") {
                options.cdc.target = *size;
            } else {
                options.cdc.max = *size;
            }
            cdcSizesSet = true;
            continue;
        }
        if (argument == "--sync") {
            options.durable = true;
            continue;
        }
        if (argument == "--threads") {
            if (index + 1 == arguments.size()) {
                return usageError("--threads needs a count");
            }
            ++index;
            auto threads = parseThreads(arguments[index]);
            if (!threads) {
                return usageError("--threads must be between 1 and 64");
            }
            options.workers = *threads;
            continue;
        }
        if (argument == "--preset") {
            if (index + 1 == arguments.size()) {
                return usageError("--preset needs a name");
            }
            ++index;
            auto preset = bale::archive::parsePreset(arguments[index]);
            if (!preset) {
                return usageError(
                    "--preset must be fast, balanced, small, restore-fast or portable"
                );
            }
            options.compression = bale::archive::profileFor(*preset);
            continue;
        }
        if (argument == "--codec") {
            if (index + 1 == arguments.size()) {
                return usageError("--codec needs a name");
            }
            ++index;
            codecName = std::string(arguments[index]);
            continue;
        }
        if (argument == "--level") {
            if (index + 1 == arguments.size()) {
                return usageError("--level needs a number");
            }
            ++index;
            explicitLevel = parseLevel(arguments[index]);
            if (!explicitLevel) {
                return usageError("--level needs a number");
            }
            continue;
        }
        if (argument == "--experimental-encryption") {
            options.experimentalEncryption = true;
            continue;
        }
        if (argument == "--parity") {
            if (index + 1 == arguments.size()) {
                return usageError("--parity needs small, capacity or <k>+<m>");
            }
            ++index;
            auto parsed = bale::archive::parseParitySpec(arguments[index]);
            if (!parsed) {
                return usageError("--parity must be small, capacity or <k>+<m>");
            }
            options.parity = *parsed;
            continue;
        }
        if (argument == "--parity-shard-size") {
            if (index + 1 == arguments.size()) {
                return usageError("--parity-shard-size needs a size");
            }
            ++index;
            auto size = parseSize(arguments[index]);
            if (!size) {
                return usageError("invalid --parity-shard-size");
            }
            options.parityShardSize = size;
            continue;
        }
        if (argument == "--recipient") {
            if (index + 1 == arguments.size()) {
                return usageError("--recipient needs a 64-hex-character key");
            }
            ++index;
            auto parsed = bale::cli::parseRecipientHex(arguments[index]);
            if (!parsed) {
                return usageError("invalid --recipient key");
            }
            options.recipients.push_back(*parsed);
            continue;
        }
        if (argument == "--key-file") {
            if (index + 1 == arguments.size()) {
                return usageError("--key-file needs a path");
            }
            ++index;
            options.keyFile = std::string(arguments[index]);
            continue;
        }
        if (argument == "--sign") {
            if (index + 1 == arguments.size()) {
                return usageError("--sign needs a path");
            }
            ++index;
            options.signKeyFile = std::string(arguments[index]);
            continue;
        }
        if (isOption(argument)) {
            return usageError(update ? "unknown option for update" : "unknown option for create");
        }
        positional.push_back(argument);
    }

    if (positional.size() != 2) {
        return usageError(
            update ? "update takes an archive and a directory"
                   : "create takes an archive and a directory"
        );
    }

    if (update && isStandardStream(positional[0])) {
        return usageError("update needs a named archive; standard input is read-only");
    }
    if (!update && isStandardStream(positional[0]) && options.durable) {
        return usageError("--sync cannot flush standard output");
    }

    if (update) {
        if (explicitFormat) {
            return usageError("update takes no --format; the archive kind is detected");
        }
        // NOTE: the archive kind is detected by updateArchive, so both codec
        // families are accepted here and the detected container decides.
        if (codecName) {
            bool mapped = false;
            if (bale::cli::applyBaleCodecName(options, *codecName)) {
                mapped = true;
            }
            if (auto codec = bale::cli::parseSevenZipCodec(*codecName)) {
                options.sevenZipCodec = *codec;
                mapped = true;
            }
            if (!mapped) {
                return usageError(
                    "--codec must be raw, zstd, lz4, lzma2, brotli, copy, lzma1, deflate or bzip2"
                );
            }
            options.codecName = std::move(codecName);
        }
        options.sevenZipSolidExplicit = solidExplicit;
        if (explicitLevel) {
            options.level = explicitLevel;
            bool sevenOnly = options.codecName &&
                bale::cli::parseSevenZipCodec(*options.codecName) &&
                !bale::cli::isBaleCodecName(*options.codecName);
            if (!sevenOnly) {
                if (auto problem = checkLevel(options.compression.codec, *explicitLevel)) {
                    return usageError(*problem);
                }
                options.compression.level = *explicitLevel;
                options.compression.preset.reset();
            }
        }
    } else {
        auto format =
            explicitFormat ? explicitFormat : bale::cli::outputFormatFromName(positional[0]);
        if (!format) {
            return usageError("cannot tell the format from the archive name; pass --format");
        }
        options.format = *format;
        if (options.format == bale::cli::OutputFormat::Bale) {
            if (solidExplicit) {
                return usageError("--solid and --no-solid apply only to 7z");
            }
            if (codecName) {
                if (!bale::cli::applyBaleCodecName(options, *codecName)) {
                    return usageError("--codec must be raw, zstd, lz4, lzma2 or brotli");
                }
            }
            if (explicitLevel) {
                if (auto problem = checkLevel(options.compression.codec, *explicitLevel)) {
                    return usageError(*problem);
                }
                options.compression.level = *explicitLevel;
                options.compression.preset.reset();
            }
        } else if (options.format == bale::cli::OutputFormat::SevenZip) {
            if (!nativeOption.empty()) {
                return usageError(
                    "--chunk-size, --chunking, --chunk-min, --chunk-target, --chunk-max, "
                    "--threads, --preset, --parity and --parity-shard-size apply only to bale"
                );
            }
            if (codecName) {
                auto codec = bale::cli::parseSevenZipCodec(*codecName);
                if (!codec) {
                    return usageError(
                        "--codec must be copy, lzma1, lzma2, deflate or bzip2 for 7z"
                    );
                }
                options.sevenZipCodec = *codec;
            }
            if (explicitLevel) {
                if (auto problem =
                        bale::cli::checkSevenZipLevel(options.sevenZipCodec, *explicitLevel)) {
                    return usageError(*problem);
                }
                options.sevenZipLevel = *explicitLevel;
            }
        } else {
            if (!nativeOption.empty()) {
                return usageError(
                    "--chunk-size, --chunking, --chunk-min, --chunk-target, --chunk-max, "
                    "--threads, --preset, --codec, --parity and --parity-shard-size apply only "
                    "to bale"
                );
            }
            if (codecName) {
                return usageError("--codec applies only to bale and 7z");
            }
            if (solidExplicit) {
                return usageError("--solid and --no-solid apply only to 7z");
            }
            if (explicitLevel) {
                if (auto problem = bale::cli::checkOutputLevel(options.format, *explicitLevel)) {
                    return usageError(*problem);
                }
                options.level = explicitLevel;
            }
        }
    }

    if (!update && isStandardStream(positional[0]) &&
        !bale::cli::supportsStreamingOutput(options.format)) {
        return usageError("this format needs a seekable output; write to a file");
    }

    if (options.chunkPolicy == bale::archive::ChunkPolicy::Cdc) {
        if (chunkSizeSet) {
            return usageError("--chunk-size applies only to fixed chunking");
        }
        auto valid = bale::archive::validateCdcParams(options.cdc);
        if (!valid) {
            return usageError(valid.error().what);
        }
    } else if (cdcSizesSet) {
        return usageError("--chunk-min, --chunk-target and --chunk-max apply only to cdc");
    }

    if (!options.experimentalEncryption && !options.recipients.empty()) {
        return usageError("--recipient requires --experimental-encryption");
    }
    if (options.parityShardSize && !options.parity) {
        return usageError("--parity-shard-size needs --parity");
    }
    if (options.parity) {
        bale::archive::ParityConfig config = *options.parity;
        if (options.parityShardSize) {
            config.shardBytes = *options.parityShardSize;
        }
        if (auto valid = bale::archive::validateParityConfig(config); !valid) {
            return usageError(valid.error().what);
        }
    }
    if (options.experimentalEncryption && options.format != bale::cli::OutputFormat::Bale) {
        return usageError("--experimental-encryption applies only to bale");
    }
    if (options.signKeyFile && options.format != bale::cli::OutputFormat::Bale) {
        return usageError("--sign applies only to bale");
    }

    if (update) {
        return exitWith(bale::cli::updateArchive(positional[0], positional[1], options));
    }
    return exitWith(bale::cli::createArchive(positional[0], positional[1], options));
}

int runConvert(std::span<const std::string_view> arguments) {
    bale::cli::ConvertOptions options;
    std::optional<bale::cli::OutputFormat> explicitFormat;
    std::optional<std::int32_t> explicitLevel;
    std::optional<std::string> codecName;
    bool solidExplicit = false;
    std::vector<std::string_view> positional;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        std::string_view argument = arguments[index];
        if (argument == "--format" || argument == "--level" || argument == "--codec") {
            if (index + 1 == arguments.size()) {
                return usageError("--format, --level and --codec need a value");
            }
            ++index;
            if (argument == "--format") {
                explicitFormat = bale::cli::parseOutputFormat(arguments[index]);
                if (!explicitFormat) {
                    return usageError("--format must be bale, zip, 7z, tar, tar.gz or tar.zst");
                }
            } else if (argument == "--level") {
                explicitLevel = parseLevel(arguments[index]);
                if (!explicitLevel) {
                    return usageError("--level needs a number");
                }
            } else {
                codecName = std::string(arguments[index]);
            }
            continue;
        }
        if (argument == "--solid") {
            options.sevenZipSolid = true;
            solidExplicit = true;
            continue;
        }
        if (argument == "--no-solid") {
            options.sevenZipSolid = false;
            solidExplicit = true;
            continue;
        }
        if (argument == "--image") {
            if (index + 1 == arguments.size()) {
                return usageError("--image needs an index");
            }
            auto parsed = parseImageIndex(arguments[++index]);
            if (!parsed) {
                return usageError("--image needs a positive index");
            }
            options.imageIndex = *parsed;
            continue;
        }
        if (argument == "--generation") {
            if (index + 1 == arguments.size()) {
                return usageError("--generation needs a number");
            }
            auto parsed = parseGeneration(arguments[++index]);
            if (!parsed) {
                return usageError("--generation needs a positive number");
            }
            options.generation = parsed;
            continue;
        }
        if (isOption(argument)) {
            return usageError("unknown option for convert");
        }
        positional.push_back(argument);
    }

    if (positional.size() != 2) {
        return usageError("convert takes an input archive and a new output path");
    }
    auto format = explicitFormat ? explicitFormat : bale::cli::outputFormatFromName(positional[1]);
    if (!format) {
        return usageError("cannot tell the format from the output name; pass --format");
    }
    options.format = *format;
    if (isStandardStream(positional[1]) && !bale::cli::supportsStreamingOutput(options.format)) {
        return usageError("this format needs a seekable output; write to a file");
    }
    if (options.format == bale::cli::OutputFormat::SevenZip) {
        if (codecName) {
            auto codec = bale::cli::parseSevenZipCodec(*codecName);
            if (!codec) {
                return usageError("--codec must be copy, lzma1, lzma2, deflate or bzip2 for 7z");
            }
            options.sevenZipCodec = *codec;
        }
        if (explicitLevel) {
            if (auto problem =
                    bale::cli::checkSevenZipLevel(options.sevenZipCodec, *explicitLevel)) {
                return usageError(*problem);
            }
            options.sevenZipLevel = *explicitLevel;
        }
        return exitWith(bale::cli::convertArchive(positional[0], positional[1], options));
    }
    if (codecName) {
        return usageError("--codec applies only to 7z");
    }
    if (solidExplicit) {
        return usageError("--solid and --no-solid apply only to 7z");
    }
    if (explicitLevel) {
        if (*format == bale::cli::OutputFormat::Bale) {
            return usageError("convert to bale uses the default profile and takes no --level");
        }
        if (auto problem = bale::cli::checkOutputLevel(*format, *explicitLevel)) {
            return usageError(*problem);
        }
        options.level = explicitLevel;
    }
    return exitWith(bale::cli::convertArchive(positional[0], positional[1], options));
}

int runCompact(std::span<const std::string_view> arguments) {
    bool durable = false;
    bool experimental = false;
    std::optional<std::string> keyFile;
    std::optional<std::string> signKeyFile;
    bale::cli::VerifyKeys verifyKeys;
    std::vector<std::string_view> positional;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        std::string_view argument = arguments[index];
        if (argument == "--sync") {
            durable = true;
            continue;
        }
        if (argument == "--experimental-encryption") {
            experimental = true;
            continue;
        }
        if (argument == "--key-file") {
            if (index + 1 == arguments.size()) {
                return usageError("--key-file needs a path");
            }
            keyFile = std::string(arguments[++index]);
            continue;
        }
        if (argument == "--sign") {
            if (index + 1 == arguments.size()) {
                return usageError("--sign needs a path");
            }
            signKeyFile = std::string(arguments[++index]);
            continue;
        }
        if (argument == "--verify-key") {
            if (index + 1 == arguments.size()) {
                return usageError("--verify-key needs a key");
            }
            ++index;
            auto parsed = bale::cli::parseVerifyKey(arguments[index]);
            if (!parsed) {
                return usageError("invalid --verify-key");
            }
            verifyKeys.push_back(*parsed);
            continue;
        }
        if (isOption(argument)) {
            return usageError("unknown option for compact");
        }
        positional.push_back(argument);
    }

    if (positional.size() != 2) {
        return usageError("compact takes a source archive and a new output path");
    }
    if (isStandardStream(positional[1]) && durable) {
        return usageError("--sync cannot flush standard output");
    }
    return exitWith(
        bale::cli::compactArchive(
            positional[0],
            positional[1],
            durable,
            experimental,
            keyFile,
            signKeyFile,
            verifyKeys
        )
    );
}

}
