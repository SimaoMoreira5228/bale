#include "transfer/pack/stream.hpp"

#include "format/tlv.hpp"

#include <algorithm>
#include <array>

namespace bale::transfer {

namespace {

constexpr std::uint32_t typeField = 1;
constexpr std::uint32_t versionField = 2;
constexpr std::uint32_t chunkingField = 3;
constexpr std::uint32_t entryField = 4;
constexpr std::uint32_t chunkField = 5;
constexpr std::uint32_t fileSizeField = 6;
constexpr std::uint32_t entryCountField = 7;
constexpr std::uint32_t totalBytesField = 8;

using Fields = std::array<std::optional<TlvField>, totalBytesField>;

constexpr std::uint32_t bit(std::uint32_t number) {
    return std::uint32_t{1} << number;
}

constexpr std::uint32_t fieldsOf(RecordKind kind) {
    switch (kind) {
    case RecordKind::Start:
        return bit(typeField) | bit(versionField) | bit(chunkingField);
    case RecordKind::Entry:
        return bit(typeField) | bit(entryField);
    case RecordKind::Chunk:
        return bit(typeField) | bit(chunkField);
    case RecordKind::FileEnd:
        return bit(typeField) | bit(fileSizeField);
    case RecordKind::End:
        return bit(typeField) | bit(entryCountField) | bit(totalBytesField);
    }
    return 0;
}

Result<RecordKind> readFields(std::span<const std::byte> record, Fields& fields) {
    TlvReader reader(record);
    TlvField field;
    std::uint32_t present = 0;
    while (true) {
        auto more = reader.next(field);
        if (!more) {
            return tl::unexpected<Error>(more.error());
        }
        if (!*more) {
            break;
        }
        if (field.number > totalBytesField) {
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
        fields[field.number - 1] = field;
        present |= bit(field.number);
    }

    std::optional<TlvField> typeFieldValue = fields[typeField - 1];
    if (!typeFieldValue) {
        return fail(ErrorKind::Malformed, "stream record without a type");
    }
    auto type = decodeTlvUnsigned(*typeFieldValue);
    if (!type) {
        return tl::unexpected<Error>(type.error());
    }
    if (*type < static_cast<std::uint64_t>(RecordKind::Start) ||
        *type > static_cast<std::uint64_t>(RecordKind::End)) {
        return fail(ErrorKind::Unsupported, "unknown stream record type");
    }
    auto kind = static_cast<RecordKind>(*type);
    if (present != fieldsOf(kind)) {
        return fail(ErrorKind::Malformed, "stream record fields do not match its type");
    }
    return kind;
}

Result<void> expectValue(const TlvField& field, std::uint64_t expected, std::string_view what) {
    auto value = decodeTlvUnsigned(field);
    if (!value) {
        return tl::unexpected<Error>(value.error());
    }
    if (*value != expected) {
        return fail(ErrorKind::Integrity, what);
    }
    return {};
}

}

Result<StreamRecord> StreamReader::accept(std::span<const std::byte> record) {
    Fields fields;
    auto kind = readFields(record, fields);
    if (!kind) {
        return tl::unexpected<Error>(kind.error());
    }

    bool ordered = false;
    switch (*kind) {
    case RecordKind::Start:
        ordered = state_ == State::Expecting;
        break;
    case RecordKind::Entry:
    case RecordKind::End:
        ordered = state_ == State::Between;
        break;
    case RecordKind::Chunk:
    case RecordKind::FileEnd:
        ordered = state_ == State::InFile;
        break;
    }
    if (!ordered) {
        return fail(ErrorKind::Malformed, "stream record out of order");
    }

    auto at = [&fields](std::uint32_t number) -> const TlvField& {
        return *fields[number - 1];
    };
    StreamRecord result;
    result.kind = *kind;
    if (*kind == RecordKind::Start) {
        auto version = decodeTlvUnsigned(at(versionField));
        if (!version) {
            return tl::unexpected<Error>(version.error());
        }
        if (*version != wireVersion) {
            return fail(ErrorKind::Unsupported, "unsupported stream version");
        }
        auto chunking = decodeChunking(at(chunkingField));
        if (!chunking) {
            return tl::unexpected<Error>(chunking.error());
        }
        chunking_ = *chunking;
        state_ = State::Between;
        return result;
    }

    if (*kind == RecordKind::Entry) {
        const TlvField& field = at(entryField);
        std::vector<ChunkKey> noChunks;
        auto entry = decodeEntry(
            field.value,
            field.offset,
            EntryForm::Streamed,
            chunking_,
            rules_.limits(),
            scratch_,
            noChunks
        );
        if (!entry) {
            return tl::unexpected<Error>(entry.error());
        }
        auto accepted = rules_.accept(*entry, field.offset);
        if (!accepted) {
            return tl::unexpected<Error>(accepted.error());
        }
        result.entry = *entry;
        if (entry->kind == EntryKind::Regular) {
            state_ = State::InFile;
            fileSize_ = 0;
            lastChunk_ = 0;
        }
        return result;
    }

    if (*kind == RecordKind::Chunk) {
        const TlvField& field = at(chunkField);
        auto key = archive::decodeChunkKey(field.value, field.offset);
        if (!key) {
            return tl::unexpected<Error>(key.error());
        }
        auto valid = checkChunkKey(*key, field.offset);
        if (valid && lastChunk_ != 0) {
            valid = checkChunkLength(chunking_, lastChunk_, false, field.offset);
        }
        if (valid) {
            valid = checkChunkLength(chunking_, key->length, true, field.offset);
        }
        if (valid) {
            valid = rules_.chargeBytes(key->length);
        }
        if (!valid) {
            return tl::unexpected<Error>(valid.error());
        }
        lastChunk_ = key->length;
        fileSize_ += key->length;
        result.chunk = *key;
        return result;
    }

    if (*kind == RecordKind::FileEnd) {
        auto size = expectValue(at(fileSizeField), fileSize_, "streamed file size does not match");
        if (!size) {
            return tl::unexpected<Error>(size.error());
        }
        result.fileSize = fileSize_;
        state_ = State::Between;
        return result;
    }

    auto entries =
        expectValue(at(entryCountField), totals().entries, "stream entry count does not match");
    if (entries) {
        entries =
            expectValue(at(totalBytesField), totals().bytes, "stream byte count does not match");
    }
    if (!entries) {
        return tl::unexpected<Error>(entries.error());
    }
    state_ = State::Finished;
    return result;
}

StreamWriter::StreamWriter(const StreamOptions& options, ChunkPacker packer) :
    chunking_(options.chunking), packer_(std::move(packer)), check_(options.limits),
    cutter_(options.chunking), buffer_(options.chunking.maxLength()) {
}

Result<StreamWriter> StreamWriter::create(const StreamOptions& options) {
    auto valid = archive::validateChunking(options.chunking);
    if (!valid) {
        return tl::unexpected<Error>(valid.error());
    }
    auto packer = ChunkPacker::create(options.compression, options.chunking.maxLength());
    if (!packer) {
        return tl::unexpected<Error>(packer.error());
    }
    return StreamWriter(options, std::move(*packer));
}

Result<std::span<const std::byte>> StreamWriter::emit(RecordKind kind) {
    record_.clear();
    TlvWriter writer(record_);
    auto written =
        writer.unsignedValue(typeField, Criticality::Critical, static_cast<std::uint64_t>(kind));

    if (written && kind == RecordKind::Start) {
        written = writer.unsignedValue(versionField, Criticality::Critical, wireVersion);
        if (written) {
            written = writer.bytes(chunkingField, Criticality::Critical, field_);
        }
    } else if (written && kind == RecordKind::Entry) {
        written = writer.bytes(entryField, Criticality::Critical, field_);
    } else if (written && kind == RecordKind::Chunk) {
        written = writer.bytes(chunkField, Criticality::Critical, field_);
    } else if (written && kind == RecordKind::FileEnd) {
        written = writer.unsignedValue(fileSizeField, Criticality::Critical, fileSize_);
    } else if (written) {
        auto totals = check_.totals();
        written = writer.unsignedValue(entryCountField, Criticality::Critical, totals.entries);
        if (written) {
            written = writer.unsignedValue(totalBytesField, Criticality::Critical, totals.bytes);
        }
    }
    if (!written) {
        return tl::unexpected<Error>(written.error());
    }

    auto accepted = check_.accept(record_);
    if (!accepted) {
        return tl::unexpected<Error>(accepted.error());
    }
    return std::span<const std::byte>(record_);
}

Result<std::span<const std::byte>> StreamWriter::start() {
    auto encoded = encodeChunking(chunking_, field_);
    if (!encoded) {
        return tl::unexpected<Error>(encoded.error());
    }
    return emit(RecordKind::Start);
}

Result<std::span<const std::byte>> StreamWriter::addEntry(const ManifestEntry& entry) {
    auto encoded = encodeEntry(entry, EntryForm::Streamed, {}, field_);
    if (!encoded) {
        return tl::unexpected<Error>(encoded.error());
    }
    auto record = emit(RecordKind::Entry);
    if (record && entry.kind == EntryKind::Regular) {
        inFile_ = true;
        fileSize_ = 0;
        cutter_.reset();
    }
    return record;
}

Result<std::optional<StreamedChunk>> StreamWriter::emitChunk(std::span<const std::byte> data) {
    auto key = archive::chunkKeyOf(data);
    field_.clear();
    TlvWriter writer(field_);
    auto written = archive::writeChunkKey(writer, key);
    if (!written) {
        return tl::unexpected<Error>(written.error());
    }
    auto record = emit(RecordKind::Chunk);
    if (!record) {
        return tl::unexpected<Error>(record.error());
    }
    auto packed = packer_.pack(key, data);
    if (!packed) {
        return tl::unexpected<Error>(packed.error());
    }
    fileSize_ += data.size();
    return StreamedChunk{.record = *record, .chunk = *packed};
}

Result<std::optional<StreamedChunk>> StreamWriter::write(std::span<const std::byte>& data) {
    if (!inFile_) {
        return fail(ErrorKind::Malformed, "no streamed file is open");
    }

    while (!data.empty()) {
        std::size_t filled = cutter_.length();
        auto cut = cutter_.next(data);
        auto taken = data.first(cut.size);
        data = data.subspan(cut.size);
        if (cut.complete && filled == 0) {
            return emitChunk(taken);
        }

        std::ranges::copy(taken, buffer_.begin() + static_cast<std::ptrdiff_t>(filled));
        if (cut.complete) {
            return emitChunk(std::span(buffer_).first(filled + cut.size));
        }
    }
    return std::nullopt;
}

Result<std::optional<StreamedChunk>> StreamWriter::flush() {
    std::size_t filled = cutter_.length();
    if (!inFile_ || filled == 0) {
        return std::nullopt;
    }
    cutter_.reset();
    return emitChunk(std::span(buffer_).first(filled));
}

Result<std::span<const std::byte>> StreamWriter::endFile() {
    if (cutter_.length() != 0) {
        return fail(ErrorKind::Malformed, "streamed file has unflushed data");
    }
    auto record = emit(RecordKind::FileEnd);
    if (record) {
        inFile_ = false;
    }
    return record;
}

Result<std::span<const std::byte>> StreamWriter::finish() {
    return emit(RecordKind::End);
}

}
