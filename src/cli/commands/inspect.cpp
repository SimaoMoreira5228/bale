#include "base/checked.hpp"
#include "cli/archives/commands.hpp"
#include "cli/archives/input.hpp"
#include "format/envelope.hpp"
#include "format/record.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace bale::cli {

namespace {

constexpr std::uint64_t maxInspectPayload = std::uint64_t{256} << 20;

std::string hexBytes(std::span<const std::byte> bytes) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (std::byte value : bytes) {
        const auto byte = static_cast<unsigned>(value);
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 0xF]);
    }
    return out;
}

std::string_view recordTypeName(RecordType type) {
    switch (type) {
    case RecordType::Data:
        return "data";
    case RecordType::Manifest:
        return "manifest";
    case RecordType::Index:
        return "index";
    case RecordType::Commit:
        return "commit";
    case RecordType::Extension:
        return "extension";
    case RecordType::Parity:
        return "parity";
    }
    return "unknown";
}

}

ExitCode inspectArchive(std::string_view argument, const InspectOptions& options) {
    auto file = openInputFile(argument);
    if (!file) {
        return reportFailure(argument, file.error());
    }
    auto size = file->size();
    if (!size) {
        return reportFailure(argument, size.error());
    }

    std::array<std::byte, superblockSize> superblockBytes{};
    auto read = file->readExactAt(0, superblockBytes);
    if (!read) {
        return reportFailure(argument, read.error());
    }
    if (!std::ranges::equal(
            superblockMagic,
            std::span<const std::byte>(superblockBytes).first(superblockMagic.size())
        )) {
        return reportFailure(
            argument,
            Error{.kind = ErrorKind::Unsupported, .what = "not a native bale archive"}
        );
    }

    auto superblock = decodeSuperblock(superblockBytes);
    if (!superblock) {
        return reportFailure(argument, superblock.error());
    }
    std::println(
        "superblock: version {}.{}  required 0x{:08x}  optional 0x{:08x}  archive {}",
        formatMajor,
        superblock->minor,
        superblock->requiredFeatures,
        superblock->optionalFeatures,
        hexBytes(superblock->archiveId)
    );

    RecordLimits limits{
        .maxPayloadLength = maxInspectPayload,
        .maxDecodedLength = maxInspectPayload,
    };

    std::vector<std::byte> buffer;
    std::uint64_t position = superblockSize;
    std::uint64_t records = 0;
    std::uint64_t footers = 0;
    std::uint64_t trailing = 0;
    while (position < *size) {
        auto remaining = *size - position;
        auto probeSize = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, footerSize));
        buffer.resize(probeSize);
        auto probe = file->readExactAt(position, buffer);
        if (!probe) {
            return reportFailure(argument, probe.error());
        }
        auto bytes = std::span<const std::byte>(buffer).first(probeSize);

        if (bytes.size() >= footerMagic.size() &&
            std::ranges::equal(footerMagic, bytes.first(footerMagic.size()))) {
            if (bytes.size() < footerSize) {
                return reportFailure(
                    argument,
                    Error{.kind = ErrorKind::Truncated, .what = "footer is cut short"}
                );
            }
            auto footer = decodeFooter(bytes.first(footerSize), position);
            if (!footer) {
                return reportFailure(argument, footer.error());
            }
            ++footers;
            std::println(
                "  footer    offset {:<12} generation {:<6} commit {}+{} digest {}",
                position,
                footer->generation,
                footer->commitOffset,
                footer->commitLength,
                hexBytes(footer->commitDigest)
            );
            position += footerSize;
            continue;
        }

        if (bytes.size() < recordMagic.size() ||
            !std::ranges::equal(recordMagic, bytes.first(recordMagic.size()))) {
            trailing = remaining;
            break;
        }
        if (bytes.size() < recordPrefixSize) {
            return reportFailure(
                argument,
                Error{.kind = ErrorKind::Truncated, .what = "record prefix is cut short"}
            );
        }

        auto prefix = decodeRecordPrefix(bytes, limits, position);
        if (!prefix) {
            return reportFailure(argument, prefix.error());
        }
        if (prefix->payloadLength > maxInspectPayload) {
            return reportFailure(
                argument,
                Error{
                    .kind = ErrorKind::LimitExceeded,
                    .what = "record payload exceeds inspect limit"
                }
            );
        }

        auto total = checkedAdd(recordFramingSize, prefix->payloadLength);
        if (!total || !fitsWithin(position, *total, *size)) {
            return reportFailure(
                argument,
                Error{
                    .kind = ErrorKind::Truncated,
                    .what = "record ends past the end of the archive"
                }
            );
        }

        if (options.records) {
            buffer.resize(static_cast<std::size_t>(*total));
            auto recordRead = file->readExactAt(position, buffer);
            if (!recordRead) {
                return reportFailure(argument, recordRead.error());
            }
            auto record = decodeRecord(buffer, limits, position);
            if (!record) {
                return reportFailure(argument, record.error());
            }
            std::println(
                "  {:<9} seq {:<6} offset {:<12} framing {:<8} stored {:<10} decoded {:<10} codec "
                "{:<7} flags 0x{:04x}",
                recordTypeName(record->header.type),
                record->header.sequence,
                position,
                record->size,
                record->header.payloadLength,
                record->header.decodedLength,
                codecName(record->header.codec),
                record->header.flags
            );
        }

        ++records;
        position += *total;
    }

    std::println(
        "records: {}  footers: {}  ignored trailing bytes: {}",
        records,
        footers,
        trailing
    );
    return ExitCode::Ok;
}

}
