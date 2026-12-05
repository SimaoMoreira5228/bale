#include "archive/reader/reader.hpp"
#include "archive/writer/profile.hpp"
#include "cli/archives/commands.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/unlock.hpp"
#include "cli/terminal/json.hpp"
#include "cli/terminal/terminal_text.hpp"
#include "formats/rpm/reader.hpp"
#include "formats/wim/reader.hpp"

#include <cstdint>
#include <cstdio>
#include <limits>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <utility>

namespace bale::cli {

namespace {

void printPreset(std::uint64_t value) {
    for (archive::Preset preset : archive::allPresets) {
        if (static_cast<std::uint64_t>(preset) == value) {
            std::println("preset: {}", archive::presetName(preset));
            return;
        }
    }
    std::println("preset: unknown ({})", value);
}

void printCodec(std::uint64_t value, std::optional<std::int64_t> level) {
    if (value > std::numeric_limits<std::uint32_t>::max()) {
        std::println("codec: unknown ({})", value);
        return;
    }

    auto codec = static_cast<CodecId>(value);
    std::string_view name = codecName(codec);
    if (!level || codec == CodecId::Raw) {
        std::println("codec: {}", name);
        return;
    }
    std::println("codec: {} level {}", name, *level);
}

void printChunking(const archive::WriterMetadata& writer) {
    std::string_view policy = "unknown";
    if (writer.chunkPolicy == static_cast<std::uint64_t>(archive::ChunkPolicy::Fixed)) {
        policy = "fixed";
    }
    if (writer.chunkPolicy == static_cast<std::uint64_t>(archive::ChunkPolicy::Cdc)) {
        policy = "cdc";
    }

    if (policy == "cdc" && writer.chunkMin && writer.chunkTarget && writer.chunkMax) {
        std::println(
            "chunking: {}, min {} target {} max {} bytes",
            policy,
            *writer.chunkMin,
            *writer.chunkTarget,
            *writer.chunkMax
        );
        return;
    }
    if (writer.chunkSize) {
        std::println("chunking: {}, {} bytes", policy, *writer.chunkSize);
        return;
    }
    std::println("chunking: {}", policy);
}

void printWriter(const archive::WriterMetadata& writer) {
    if (writer.empty()) {
        std::println("writer: not recorded");
        return;
    }

    std::string escaped;
    if (!writer.name.empty()) {
        std::println("writer: {}", escapeForTerminal(writer.name, escaped));
    }
    if (writer.preset) {
        printPreset(*writer.preset);
    }
    if (writer.codec) {
        printCodec(*writer.codec, writer.level);
    }
    if (writer.chunkPolicy || writer.chunkSize) {
        printChunking(writer);
    }
    if (writer.workers) {
        std::println("workers: {}", *writer.workers);
    }
}

std::string hexBytes(std::span<const std::byte> bytes) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string hex;
    hex.reserve(bytes.size() * 2);
    for (std::byte value : bytes) {
        const auto byte = static_cast<unsigned>(value);
        hex.push_back(digits[byte >> 4]);
        hex.push_back(digits[byte & 0xF]);
    }
    return hex;
}

std::optional<std::string_view> presetNameOf(std::uint64_t value) {
    for (archive::Preset preset : archive::allPresets) {
        if (static_cast<std::uint64_t>(preset) == value) {
            return archive::presetName(preset);
        }
    }
    return std::nullopt;
}

std::optional<CodecId> knownCodec(std::uint64_t value) {
    if (value > std::numeric_limits<std::uint32_t>::max()) {
        return std::nullopt;
    }
    auto codec = static_cast<CodecId>(value);
    if (codecName(codec) == "unknown") {
        return std::nullopt;
    }
    return codec;
}

std::string_view chunkPolicyName(std::uint64_t value) {
    if (value == static_cast<std::uint64_t>(archive::ChunkPolicy::Fixed)) {
        return "fixed";
    }
    if (value == static_cast<std::uint64_t>(archive::ChunkPolicy::Cdc)) {
        return "cdc";
    }
    return "unknown";
}

void writeWriterJson(JsonWriter& json, const archive::WriterMetadata& writer) {
    if (writer.empty()) {
        json.null();
        return;
    }

    json.beginObject();
    if (!writer.name.empty()) {
        json.key("name");
        json.string(writer.name);
    }
    if (writer.preset) {
        if (auto preset = presetNameOf(*writer.preset)) {
            json.key("preset");
            json.string(*preset);
        } else {
            json.key("presetValue");
            json.number(*writer.preset);
        }
    }
    if (writer.codec) {
        if (auto codec = knownCodec(*writer.codec)) {
            json.key("codec");
            json.string(codecName(*codec));
        } else {
            json.key("codecId");
            json.number(*writer.codec);
        }
    }
    if (writer.level) {
        json.key("level");
        json.number(*writer.level);
    }
    if (writer.chunkPolicy) {
        json.key("chunkPolicy");
        json.string(chunkPolicyName(*writer.chunkPolicy));
    }
    if (writer.chunkSize) {
        json.key("chunkSize");
        json.number(*writer.chunkSize);
    }
    if (writer.chunkMin) {
        json.key("chunkMin");
        json.number(*writer.chunkMin);
    }
    if (writer.chunkTarget) {
        json.key("chunkTarget");
        json.number(*writer.chunkTarget);
    }
    if (writer.chunkMax) {
        json.key("chunkMax");
        json.number(*writer.chunkMax);
    }
    if (writer.workers) {
        json.key("workers");
        json.number(*writer.workers);
    }
    json.endObject();
}

ExitCode describeNative(
    std::string_view argument,
    File file,
    const std::optional<std::string>& keyFile,
    const VerifyKeys& verifyKeys,
    bool json,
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
            return reportFailure(argument, selected.error());
        }
    }

    if (auto signed_ = requireSignatures(active, verifyKeys); !signed_) {
        return reportFailure(argument, signed_.error());
    }

    std::uint64_t storedBytes = 0;
    for (const archive::IndexEntry& entry : active.index()) {
        storedBytes += entry.recordLength;
    }

    if (json) {
        JsonWriter writer(stdout);
        writer.beginObject();
        writer.key("format");
        writer.string("bale");
        writer.key("generation");
        writer.number(static_cast<std::uint64_t>(active.commit().generation));
        writer.key("entries");
        writer.number(static_cast<std::uint64_t>(active.manifest().entries.size()));
        writer.key("chunks");
        writer.number(static_cast<std::uint64_t>(active.index().size()));
        writer.key("storedBytes");
        writer.number(storedBytes);
        writer.key("encrypted");
        writer.boolean(active.encrypted());
        if (active.encrypted()) {
            writer.key("epoch");
            writer.number(active.epoch());
        }
        writer.key("parity");
        if (active.parity().present) {
            writer.beginObject();
            writer.key("experimental");
            writer.boolean(true);
            writer.key("dataShards");
            writer.number(static_cast<std::uint64_t>(active.parity().dataShards));
            writer.key("parityShards");
            writer.number(static_cast<std::uint64_t>(active.parity().parityShards));
            writer.key("shardBytes");
            writer.number(static_cast<std::uint64_t>(active.parity().shardBytes));
            writer.key("stripes");
            writer.number(active.parity().stripeCount);
            writer.endObject();
        } else {
            writer.null();
        }
        writer.key("signatures");
        writer.beginArray();
        for (const auto& signature : active.signatures()) {
            writer.beginObject();
            writer.key("signer");
            writer.string(hexBytes(signature.signer));
            writer.key("epoch");
            writer.number(signature.epoch);
            writer.endObject();
        }
        writer.endArray();
        if (!verifyKeys.empty()) {
            writer.key("signatureVerified");
            writer.boolean(true);
        }
        writer.key("writer");
        writeWriterJson(writer, active.manifest().writer);
        writer.endObject();
        std::fputc('\n', stdout);
        return ExitCode::Ok;
    }

    std::println("format: bale");
    std::println("generation: {}", active.commit().generation);
    std::println("entries: {}", active.manifest().entries.size());
    std::println("chunks: {} in {} stored bytes", active.index().size(), storedBytes);
    if (active.encrypted()) {
        std::println("encryption: experimental XChaCha20-Poly1305, epoch {}", active.epoch());
    }
    if (active.parity().present) {
        std::println(
            "parity: experimental {}+{}, shard {} bytes, {} stripes",
            active.parity().dataShards,
            active.parity().parityShards,
            active.parity().shardBytes,
            active.parity().stripeCount
        );
    } else {
        std::println("parity: none");
    }
    if (active.hasSignatures()) {
        std::println(
            "signatures: {} covering generation {}",
            active.signatures().size(),
            active.commit().generation
        );
        for (const auto& signature : active.signatures()) {
            std::string hex;
            hex.reserve(signature.signer.size() * 2);
            constexpr std::string_view digits = "0123456789abcdef";
            for (std::byte value : signature.signer) {
                auto byte = static_cast<unsigned>(value);
                hex.push_back(digits[byte >> 4]);
                hex.push_back(digits[byte & 0xF]);
            }
            std::println("signer: {} epoch {}", hex, signature.epoch);
        }
    } else {
        std::println("signatures: none");
    }
    if (!verifyKeys.empty()) {
        std::println("signature: ok, signed by the verification key");
    }
    printWriter(active.manifest().writer);
    return ExitCode::Ok;
}

}

ExitCode describeRpm(std::string_view argument, File file, bool json) {
    auto reader = rpm::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    const auto& package = reader->package();
    if (json) {
        JsonWriter writer(stdout);
        writer.beginObject();
        writer.key("format");
        writer.string("rpm");
        writer.key("package");
        writer.beginObject();
        writer.key("name");
        writer.string(package.name);
        writer.key("version");
        writer.string(package.version);
        writer.key("release");
        writer.string(package.release);
        writer.key("arch");
        writer.string(package.arch);
        writer.endObject();
        writer.key("os");
        writer.string(package.os);
        writer.key("payload");
        writer.beginObject();
        writer.key("format");
        writer.string(package.payloadFormat);
        writer.key("compressor");
        writer.string(package.payloadCompressor);
        writer.key("uncompressed");
        writer.boolean(package.uncompressed);
        writer.key("bytes");
        writer.number(package.payloadBytes);
        writer.key("offset");
        writer.number(package.payloadOffset);
        writer.key("flags");
        writer.string(package.payloadFlags);
        writer.endObject();
        writer.key("entries");
        writer.number(reader->entryCount());
        writer.key("signatures");
        writer.beginObject();
        writer.key("tags");
        writer.beginArray();
        for (const std::uint32_t tag : package.signatureTags) {
            writer.number(static_cast<std::uint64_t>(tag));
        }
        writer.endArray();
        writer.key("verified");
        writer.boolean(false);
        writer.endObject();
        writer.endObject();
        std::fputc('\n', stdout);
        return ExitCode::Ok;
    }

    std::println("format: rpm");
    std::println(
        "package: {}-{}-{}.{}",
        package.name,
        package.version,
        package.release,
        package.arch
    );
    if (!package.os.empty()) {
        std::println("os: {}", package.os);
    }
    if (package.uncompressed) {
        std::println(
            "payload: {} (uncompressed), {} bytes at offset {}",
            package.payloadFormat,
            package.payloadBytes,
            package.payloadOffset
        );
    } else {
        std::println(
            "payload: {} ({}), {} bytes at offset {}",
            package.payloadFormat,
            package.payloadCompressor,
            package.payloadBytes,
            package.payloadOffset
        );
    }
    if (!package.payloadFlags.empty()) {
        std::println("payload flags: {}", package.payloadFlags);
    }
    std::println("entries: {}", reader->entryCount());
    if (package.signatureTags.empty()) {
        std::println("signatures: none");
    } else {
        std::string tags;
        for (auto tag : package.signatureTags) {
            if (!tags.empty()) {
                tags += ", ";
            }
            tags += std::to_string(tag);
        }
        std::println("signatures: {} header tags ({})", package.signatureTags.size(), tags);
    }
    // NOTE: package header signatures are read as data only and never
    // verified: there is no keyring, so presence is informational.
    std::println("signatures verified: no (no keyring; presence only)");
    return ExitCode::Ok;
}

ExitCode describeWim(std::string_view argument, File file, bool json) {
    auto reader = wim::Reader::open(std::move(file));
    if (!reader) {
        return reportFailure(argument, reader.error());
    }

    if (json) {
        JsonWriter writer(stdout);
        writer.beginObject();
        writer.key("format");
        writer.string("wim");
        writer.key("compression");
        writer.string(wim::compressionName(reader->compression()));
        writer.key("images");
        writer.beginArray();
        std::uint32_t index = 0;
        for (const auto& image : reader->images()) {
            ++index;
            writer.beginObject();
            writer.key("index");
            writer.number(static_cast<std::uint64_t>(index));
            writer.key("name");
            writer.string(image.name);
            writer.endObject();
        }
        writer.endArray();
        writer.key("boot");
        if (reader->bootImage() == 0) {
            writer.null();
        } else {
            writer.number(static_cast<std::uint64_t>(reader->bootImage()));
        }
        writer.endObject();
        std::fputc('\n', stdout);
        return ExitCode::Ok;
    }

    std::println("format: wim");
    std::println("compression: {}", wim::compressionName(reader->compression()));
    std::println("images: {}", reader->images().size());
    if (reader->bootImage() == 0) {
        std::println("boot: none");
    } else {
        std::println("boot: {}", reader->bootImage());
    }
    std::string escaped;
    std::uint32_t index = 0;
    for (const auto& image : reader->images()) {
        ++index;
        std::println("image {}: {}", index, escapeForTerminal(image.name, escaped));
    }
    return ExitCode::Ok;
}

ExitCode describeArchive(
    std::string_view argument,
    const std::optional<std::string>& keyFile,
    const VerifyKeys& verifyKeys,
    bool json,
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
    if (generation && archive->format.container != Container::Bale) {
        return reportFailure(
            argument,
            Error{
                .kind = ErrorKind::Malformed,
                .what = "--generation applies only to bale archives"
            }
        );
    }

    if (archive->format.container == Container::Bale) {
        return describeNative(
            argument,
            std::move(archive->file),
            keyFile,
            verifyKeys,
            json,
            generation
        );
    }
    if (archive->format.container == Container::Wim) {
        return describeWim(argument, std::move(archive->file), json);
    }
    if (archive->format.container == Container::Rpm) {
        return describeRpm(argument, std::move(archive->file), json);
    }
    if (json) {
        JsonWriter writer(stdout);
        writer.beginObject();
        writer.key("format");
        writer.string(name(archive->format));
        writer.endObject();
        std::fputc('\n', stdout);
        return ExitCode::Ok;
    }
    std::println("format: {}", name(archive->format));
    return ExitCode::Ok;
}

}
