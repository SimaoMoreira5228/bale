#include "transfer/receive/entry_codec.hpp"

#include "archive/snapshot/manifest.hpp"
#include "base/checked.hpp"

#include <algorithm>
#include <limits>

namespace bale::transfer {

namespace {

constexpr std::uint32_t policyField = 1;
constexpr std::uint32_t chunkSizeField = 2;
constexpr std::uint32_t algorithmField = 3;
constexpr std::uint32_t minField = 4;
constexpr std::uint32_t targetField = 5;
constexpr std::uint32_t maxField = 6;

constexpr std::uint32_t pathField = 1;
constexpr std::uint32_t kindField = 2;
constexpr std::uint32_t sizeField = 3;
constexpr std::uint32_t chunksField = 4;
constexpr std::uint32_t mtimeField = 5;
constexpr std::uint32_t modeField = 6;
constexpr std::uint32_t targetPathField = 7;

constexpr std::uint32_t maxReferences = std::numeric_limits<std::uint32_t>::max();

std::span<const std::byte> bytesOf(std::string_view text) {
    return std::as_bytes(std::span(text.data(), text.size()));
}

std::string_view textOf(std::span<const std::byte> bytes) {
    return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

struct RawEntry {
    std::optional<std::span<const std::byte>> path;
    std::optional<std::span<const std::byte>> target;
    std::optional<std::uint64_t> kind;
    std::optional<std::uint64_t> size;
    std::optional<std::int64_t> mtime;
    std::optional<std::uint64_t> mode;
    std::optional<TlvField> chunks;
};

Result<void> readEntryField(const TlvField& field, RawEntry& raw) {
    if (field.number > targetPathField) {
        return skipUnknownField(field);
    }

    bool optional = field.number == mtimeField || field.number == modeField;
    auto criticality =
        requireCriticality(field, optional ? Criticality::Noncritical : Criticality::Critical);
    if (!criticality) {
        return criticality;
    }

    if (field.number == pathField) {
        raw.path = field.value;
        return {};
    }
    if (field.number == chunksField) {
        raw.chunks = field;
        return {};
    }
    if (field.number == targetPathField) {
        raw.target = field.value;
        return {};
    }
    if (field.number == mtimeField) {
        auto mtime = decodeTlvSigned64(field);
        if (!mtime) {
            return tl::unexpected<Error>(mtime.error());
        }
        raw.mtime = *mtime;
        return {};
    }

    auto value = decodeTlvUnsigned(field);
    if (!value) {
        return tl::unexpected<Error>(value.error());
    }
    if (field.number == kindField) {
        raw.kind = *value;
    } else if (field.number == sizeField) {
        raw.size = *value;
    } else {
        raw.mode = *value;
    }
    return {};
}

Result<void> readChunkList(
    const TlvField& field,
    std::uint64_t declaredSize,
    const ChunkingParams& chunking,
    std::vector<ChunkKey>& chunks
) {
    auto list = TlvListReader::open(field, maxReferences - chunks.size());
    if (!list) {
        return tl::unexpected<Error>(list.error());
    }
    if (list->count() == 0) {
        return fail(ErrorKind::Malformed, "explicit empty chunk list", field.offset);
    }

    std::uint64_t sum = 0;
    std::uint64_t index = 0;
    std::span<const std::byte> element;
    std::uint64_t elementOffset = 0;
    while (true) {
        auto more = list->next(element, elementOffset);
        if (!more) {
            return tl::unexpected<Error>(more.error());
        }
        if (!*more) {
            break;
        }

        auto key = archive::decodeChunkKey(element, elementOffset);
        if (!key) {
            return tl::unexpected<Error>(key.error());
        }
        auto valid = checkChunkKey(*key, elementOffset);
        if (!valid) {
            return valid;
        }

        ++index;
        auto length =
            checkChunkLength(chunking, key->length, index == list->count(), elementOffset);
        if (!length) {
            return length;
        }

        auto next = checkedAdd(sum, key->length);
        if (!next || *next > declaredSize) {
            return fail(ErrorKind::Malformed, "chunk lengths exceed the file size", elementOffset);
        }
        sum = *next;
        chunks.push_back(*key);
    }

    if (sum != declaredSize) {
        return fail(
            ErrorKind::Malformed,
            "chunk lengths do not add up to the file size",
            field.offset
        );
    }
    return {};
}

Result<void> checkKindFields(const RawEntry& raw, EntryForm form, std::uint64_t offset) {
    bool regular = raw.kind == static_cast<std::uint64_t>(EntryKind::Regular);
    bool symlink = raw.kind == static_cast<std::uint64_t>(EntryKind::Symlink);
    bool listedFile = regular && form == EntryForm::Listed;

    if (raw.size.has_value() != listedFile) {
        return fail(ErrorKind::Malformed, "file size missing or not allowed here", offset);
    }
    if (raw.chunks && !listedFile) {
        return fail(ErrorKind::Malformed, "chunk list not allowed here", offset);
    }
    if (listedFile && *raw.size != 0 && !raw.chunks) {
        return fail(ErrorKind::Malformed, "non-empty file without chunks", offset);
    }
    if (raw.target.has_value() != symlink) {
        return fail(ErrorKind::Malformed, "symlink target on the wrong entry kind", offset);
    }
    if (raw.mode && symlink) {
        return fail(ErrorKind::Malformed, "mode present on a symlink", offset);
    }
    if (raw.mode && *raw.mode > archive::maxPermissionBits) {
        return fail(ErrorKind::Malformed, "mode has bits outside the permission bits", offset);
    }
    return {};
}

}

Result<void> encodeChunking(const ChunkingParams& chunking, std::vector<std::byte>& out) {
    out.clear();
    TlvWriter writer(out);
    auto number = [&writer](std::uint32_t field, std::uint64_t value) {
        return writer.unsignedValue(field, Criticality::Critical, value);
    };

    auto policy = number(policyField, static_cast<std::uint64_t>(chunking.policy));
    if (!policy) {
        return policy;
    }
    if (chunking.policy == archive::ChunkPolicy::Fixed) {
        return number(chunkSizeField, chunking.chunkSize);
    }

    auto algorithm =
        number(algorithmField, static_cast<std::uint64_t>(archive::CdcAlgorithm::Gear));
    if (!algorithm) {
        return algorithm;
    }
    auto min = number(minField, chunking.cdc.min);
    if (!min) {
        return min;
    }
    auto target = number(targetField, chunking.cdc.target);
    if (!target) {
        return target;
    }
    return number(maxField, chunking.cdc.max);
}

Result<ChunkingParams> decodeChunking(const TlvField& field) {
    std::array<std::optional<std::uint32_t>, maxField> values;
    TlvReader reader(field.value, field.offset);
    TlvField item;
    while (true) {
        auto more = reader.next(item);
        if (!more) {
            return tl::unexpected<Error>(more.error());
        }
        if (!*more) {
            break;
        }
        if (item.number > maxField) {
            auto skipped = skipUnknownField(item);
            if (!skipped) {
                return tl::unexpected<Error>(skipped.error());
            }
            continue;
        }

        auto critical = requireCriticality(item, Criticality::Critical);
        if (!critical) {
            return tl::unexpected<Error>(critical.error());
        }
        auto value = decodeTlvUnsigned(item);
        if (!value) {
            return tl::unexpected<Error>(value.error());
        }
        if (*value > std::numeric_limits<std::uint32_t>::max()) {
            return fail(ErrorKind::LimitExceeded, "chunking parameter too large", item.offset);
        }
        values[item.number - 1] = static_cast<std::uint32_t>(*value);
    }

    auto policy = values[policyField - 1];
    bool fixed = policy == static_cast<std::uint32_t>(archive::ChunkPolicy::Fixed);
    bool cdc = policy == static_cast<std::uint32_t>(archive::ChunkPolicy::Cdc);
    if (!fixed && !cdc) {
        return fail(ErrorKind::Unsupported, "unknown or missing chunk policy", field.offset);
    }
    for (std::uint32_t number = chunkSizeField; number <= maxField; ++number) {
        bool expected = (number == chunkSizeField) == fixed;
        if (values[number - 1].has_value() != expected) {
            return fail(ErrorKind::Malformed, "chunking fields do not match policy", field.offset);
        }
    }

    ChunkingParams chunking;
    if (fixed) {
        chunking.chunkSize = values[chunkSizeField - 1].value_or(0);
    } else {
        auto gear = static_cast<std::uint32_t>(archive::CdcAlgorithm::Gear);
        if (values[algorithmField - 1].value_or(0) != gear) {
            return fail(ErrorKind::Unsupported, "unknown cdc algorithm", field.offset);
        }
        chunking.policy = archive::ChunkPolicy::Cdc;
        chunking.cdc = archive::CdcParams{
            .min = values[minField - 1].value_or(0),
            .target = values[targetField - 1].value_or(0),
            .max = values[maxField - 1].value_or(0),
        };
    }

    auto valid = archive::validateChunking(chunking);
    if (!valid) {
        return tl::unexpected<Error>(valid.error());
    }
    return chunking;
}

Result<void> encodeEntry(
    const ManifestEntry& entry,
    EntryForm form,
    std::span<const ChunkKey> chunks,
    std::vector<std::byte>& out
) {
    out.clear();
    TlvWriter writer(out);
    auto path = writer.bytes(pathField, Criticality::Critical, bytesOf(entry.path));
    if (!path) {
        return path;
    }
    auto kind = writer.unsignedValue(
        kindField,
        Criticality::Critical,
        static_cast<std::uint64_t>(entry.kind)
    );
    if (!kind) {
        return kind;
    }

    if (entry.kind == EntryKind::Regular && form == EntryForm::Listed) {
        auto size = writer.unsignedValue(sizeField, Criticality::Critical, entry.size);
        if (!size) {
            return size;
        }
        if (!chunks.empty()) {
            std::vector<std::byte> list;
            std::vector<std::byte> element;
            appendLeb128(list, chunks.size());
            for (const auto& key : chunks) {
                element.clear();
                TlvWriter keyWriter(element);
                auto written = archive::writeChunkKey(keyWriter, key);
                if (!written) {
                    return written;
                }
                appendTlvListElement(list, element);
            }
            auto written = writer.bytes(chunksField, Criticality::Critical, list);
            if (!written) {
                return written;
            }
        }
    }

    if (entry.mtimeNanoseconds) {
        auto mtime = writer.signed64(mtimeField, Criticality::Noncritical, *entry.mtimeNanoseconds);
        if (!mtime) {
            return mtime;
        }
    }
    if (entry.mode) {
        auto mode = writer.unsignedValue(modeField, Criticality::Noncritical, *entry.mode);
        if (!mode) {
            return mode;
        }
    }
    if (entry.kind == EntryKind::Symlink) {
        return writer.bytes(targetPathField, Criticality::Critical, bytesOf(entry.target));
    }
    return {};
}

Result<ManifestEntry> decodeEntry(
    std::span<const std::byte> data,
    std::uint64_t offset,
    EntryForm form,
    const ChunkingParams& chunking,
    const Limits& limits,
    std::string& scratch,
    std::vector<ChunkKey>& chunks
) {
    RawEntry raw;
    TlvReader reader(data, offset);
    TlvField field;
    while (true) {
        auto more = reader.next(field);
        if (!more) {
            return tl::unexpected<Error>(more.error());
        }
        if (!*more) {
            break;
        }
        auto read = readEntryField(field, raw);
        if (!read) {
            return tl::unexpected<Error>(read.error());
        }
    }

    if (!raw.path || !raw.kind) {
        return fail(ErrorKind::Malformed, "entry without path or kind", offset);
    }
    if (*raw.kind < static_cast<std::uint64_t>(EntryKind::Regular) ||
        *raw.kind > static_cast<std::uint64_t>(EntryKind::Symlink)) {
        return fail(ErrorKind::Unsupported, "unknown entry kind", offset);
    }
    auto kinds = checkKindFields(raw, form, offset);
    if (!kinds) {
        return tl::unexpected<Error>(kinds.error());
    }

    auto path = textOf(*raw.path);
    auto valid = archive::validateEntryPath(path, limits, scratch);
    if (!valid) {
        return fail(valid.error().kind, valid.error().what, offset);
    }

    ManifestEntry entry;
    entry.path = path;
    entry.kind = static_cast<EntryKind>(*raw.kind);
    entry.size = raw.size.value_or(0);
    entry.mtimeNanoseconds = raw.mtime;
    if (raw.mode) {
        entry.mode = static_cast<std::uint32_t>(*raw.mode);
    }
    if (raw.target) {
        auto target = textOf(*raw.target);
        if (target.empty() || target.size() > limits.maxPathBytes ||
            target.find('\0') != std::string_view::npos) {
            return fail(
                ErrorKind::UnsafePath,
                "symlink target empty, too long or containing NUL",
                offset
            );
        }
        entry.target = target;
    }

    entry.firstChunk = static_cast<std::uint32_t>(chunks.size());
    if (raw.chunks) {
        if (entry.size > limits.maxEntryBytes) {
            return fail(ErrorKind::LimitExceeded, "entry size limit exceeded", offset);
        }
        auto read = readChunkList(*raw.chunks, entry.size, chunking, chunks);
        if (!read) {
            return tl::unexpected<Error>(read.error());
        }
        entry.chunkCount = static_cast<std::uint32_t>(chunks.size()) - entry.firstChunk;
    }
    return entry;
}

Result<void> checkChunkKey(const ChunkKey& key, std::uint64_t offset) {
    if (key.algorithm != archive::HashAlgorithm::Blake3) {
        return fail(ErrorKind::Unsupported, "unknown chunk hash algorithm", offset);
    }
    return {};
}

Result<void> checkChunkLength(
    const ChunkingParams& chunking,
    std::uint64_t length,
    bool last,
    std::uint64_t offset
) {
    if (length > chunking.maxLength() || (!last && length < chunking.minLength())) {
        return fail(ErrorKind::Malformed, "chunk length contradicts the chunking policy", offset);
    }
    return {};
}

Result<void> EntryRules::accept(const ManifestEntry& entry, std::uint64_t offset) {
    if (!previous_.empty() && entry.path <= previous_) {
        return fail(ErrorKind::Malformed, "paths not in strictly increasing byte order", offset);
    }

    std::size_t slash = entry.path.find('/');
    while (slash != std::string_view::npos) {
        if (!std::ranges::binary_search(directories_, entry.path.substr(0, slash))) {
            return fail(ErrorKind::Malformed, "entry without a parent directory entry", offset);
        }
        slash = entry.path.find('/', slash + 1);
    }

    auto charged = budget_.chargeEntry();
    if (!charged) {
        return charged;
    }

    previous_ = entry.path;
    if (entry.kind == EntryKind::Directory) {
        directories_.emplace_back(entry.path);
    }
    return {};
}

}
