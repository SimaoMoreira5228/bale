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
