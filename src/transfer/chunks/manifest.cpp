#include "transfer/chunks/manifest.hpp"

#include "format/tlv.hpp"
#include "transfer/receive/entry_codec.hpp"

#include <algorithm>
#include <utility>

namespace bale::transfer {

namespace {

constexpr std::uint32_t versionField = 1;
constexpr std::uint32_t chunkingField = 2;
constexpr std::uint32_t entriesField = 3;

constexpr std::size_t minEncodedEntrySize = 8;

}

Result<std::vector<std::byte>> encodeManifest(
    const ChunkingParams& chunking,
    std::span<const ManifestEntry> entries,
    std::span<const ChunkKey> chunks
) {
    std::vector<std::byte> table;
    std::vector<std::byte> element;
    appendLeb128(table, entries.size());
    for (const auto& entry : entries) {
        auto encoded = encodeEntry(
            entry,
            EntryForm::Listed,
            chunks.subspan(entry.firstChunk, entry.chunkCount),
            element
        );
        if (!encoded) {
            return tl::unexpected<Error>(encoded.error());
        }
        appendTlvListElement(table, element);
    }

    auto params = encodeChunking(chunking, element);
    if (!params) {
        return tl::unexpected<Error>(params.error());
    }

    std::vector<std::byte> out;
    out.reserve(table.size() + element.size() + 16);
    TlvWriter writer(out);
    auto written = writer.unsignedValue(versionField, Criticality::Critical, wireVersion);
    if (written) {
        written = writer.bytes(chunkingField, Criticality::Critical, element);
    }
    if (written) {
        written = writer.bytes(entriesField, Criticality::Critical, table);
    }
    if (!written) {
        return tl::unexpected<Error>(written.error());
    }
    return out;
}

Result<Manifest> Manifest::decode(std::vector<std::byte> encoded, const Limits& limits) {
    Manifest manifest;
    manifest.encoded_ = std::move(encoded);

    TlvReader reader(manifest.encoded_);
    TlvField field;
    EntryRules rules(limits);
    std::string scratch;
    std::uint32_t seen = 0;
    while (true) {
        auto more = reader.next(field);
        if (!more) {
            return tl::unexpected<Error>(more.error());
        }
        if (!*more) {
            break;
        }
        if (field.number > entriesField) {
            auto skipped = skipUnknownField(field);
            if (!skipped) {
                return tl::unexpected<Error>(skipped.error());
            }
            continue;
        }

        auto critical = requireCriticality(field, Criticality::Critical);
        if (!critical) {
            return tl::unexpected<Error>(critical.error());
        }
        if (field.number != seen + 1) {
            return fail(ErrorKind::Malformed, "manifest missing a required field", field.offset);
        }
        seen = field.number;

        if (field.number == versionField) {
            auto version = decodeTlvUnsigned(field);
            if (!version) {
                return tl::unexpected<Error>(version.error());
            }
            if (*version != wireVersion) {
                return fail(ErrorKind::Unsupported, "unsupported manifest version", field.offset);
            }
            continue;
        }
        if (field.number == chunkingField) {
            auto chunking = decodeChunking(field);
            if (!chunking) {
                return tl::unexpected<Error>(chunking.error());
            }
            manifest.chunking_ = *chunking;
            continue;
        }

        auto list = TlvListReader::open(field, limits.maxEntries);
        if (!list) {
            return tl::unexpected<Error>(list.error());
        }
        manifest.entries_.reserve(
            std::min<std::size_t>(
                static_cast<std::size_t>(list->count()),
                field.value.size() / minEncodedEntrySize
            )
        );

        std::span<const std::byte> element;
        std::uint64_t offset = 0;
        while (true) {
            auto next = list->next(element, offset);
            if (!next) {
                return tl::unexpected<Error>(next.error());
            }
            if (!*next) {
                break;
            }

            auto entry = decodeEntry(
                element,
                offset,
                EntryForm::Listed,
                manifest.chunking_,
                limits,
                scratch,
                manifest.chunks_
            );
            if (!entry) {
                return tl::unexpected<Error>(entry.error());
            }
            auto accepted = rules.accept(*entry, offset);
            if (accepted) {
                accepted = rules.chargeBytes(entry->size);
            }
            if (!accepted) {
                return tl::unexpected<Error>(accepted.error());
            }
            manifest.entries_.push_back(*entry);
        }
    }

    if (seen != entriesField) {
        return fail(ErrorKind::Malformed, "manifest missing a required field");
    }
    manifest.totals_ = rules.totals();
    manifest.digest_ = Blake3::of(HashDomain::TransferManifest, manifest.encoded_);
    return manifest;
}

}
