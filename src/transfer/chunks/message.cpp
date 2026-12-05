#include "transfer/chunks/message.hpp"

#include "format/tlv.hpp"
#include "transfer/receive/entry_codec.hpp"

namespace bale::transfer {

namespace {

// NOTE: fields 1 to 3 of the chunk header are the chunk key encoding.
constexpr std::uint32_t codecField = 4;

constexpr std::size_t maxHeaderSize = 128;

bool wireCodec(std::uint64_t codec) {
    return codec == static_cast<std::uint64_t>(CodecId::Raw) ||
        codec == static_cast<std::uint64_t>(CodecId::Zstd) ||
        codec == static_cast<std::uint64_t>(CodecId::Lz4);
}

}

Result<ChunkPacker>
ChunkPacker::create(const archive::CompressionProfile& profile, std::uint32_t maxLength) {
    if (!wireCodec(static_cast<std::uint64_t>(profile.codec))) {
        return fail(ErrorKind::Unsupported, "transfer codec must be raw, lz4 or zstd");
    }

    auto encoder = archive::ChunkEncoder::create(profile, maxLength);
    if (!encoder) {
        return tl::unexpected<Error>(encoder.error());
    }
    return ChunkPacker(std::move(*encoder), maxLength);
}

Result<PackedChunk>
ChunkPacker::pack(const archive::ChunkKey& key, std::span<const std::byte> chunk) {
    if (chunk.size() > maxLength_ || chunk.size() != key.length) {
        return fail(ErrorKind::LimitExceeded, "chunk does not fit its declared length");
    }

    auto encoded = encoder_.encode(chunk);
    if (!encoded) {
        return tl::unexpected<Error>(encoded.error());
    }
    return PackedChunk{.key = key, .codec = encoded->codec, .bytes = encoded->bytes};
}

Result<std::span<const std::byte>> ChunkUnpacker::unpack(const PackedChunk& chunk) {
    if (chunk.key.length > archive::maxChunkSize) {
        return fail(ErrorKind::LimitExceeded, "chunk length exceeds the format maximum");
    }

    std::span<const std::byte> plain = chunk.bytes;
    if (chunk.codec != CodecId::Raw) {
        buffer_.resize(static_cast<std::size_t>(chunk.key.length));
        auto decoded = decoder_.decode(chunk.codec, chunk.bytes, buffer_);
        if (!decoded) {
            return tl::unexpected<Error>(decoded.error());
        }
        plain = buffer_;
    }

    if (archive::chunkKeyOf(plain) != chunk.key) {
        return fail(ErrorKind::Integrity, "chunk data does not match its key");
    }
    return plain;
}

Result<void> encodeChunkHeader(const PackedChunk& chunk, std::vector<std::byte>& out) {
    out.clear();
    out.push_back(std::byte{0});
    TlvWriter writer(out);
    auto written = archive::writeChunkKey(writer, chunk.key);
    if (written) {
        written = writer.unsignedValue(
            codecField,
            Criticality::Critical,
            static_cast<std::uint64_t>(chunk.codec)
        );
    }
    if (!written) {
        return written;
    }

    // NOTE: the header stays below 128 bytes, so its length is a one-byte ULEB128.
    out[0] = static_cast<std::byte>(out.size() - 1);
    return {};
}

Result<PackedChunk> decodeChunkPayload(std::span<const std::byte> payload) {
    auto size = decodeLeb128(payload);
    if (!size) {
        return tl::unexpected<Error>(size.error());
    }
    if (size->value >= maxHeaderSize || size->value > payload.size() - size->size) {
        return fail(ErrorKind::Malformed, "bad chunk header length");
    }
    auto headerSize = static_cast<std::size_t>(size->value);

    PackedChunk chunk;
    archive::ChunkKeyFields keyFields;
    bool hasCodec = false;
    TlvReader reader(payload.subspan(size->size, headerSize), size->size);
    TlvField field;
    while (true) {
        auto more = reader.next(field);
        if (!more) {
            return tl::unexpected<Error>(more.error());
        }
        if (!*more) {
            break;
        }

        auto isKey = keyFields.accept(field);
        if (!isKey) {
            return tl::unexpected<Error>(isKey.error());
        }
        if (*isKey) {
            continue;
        }
        if (field.number != codecField) {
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
        auto codec = decodeTlvUnsigned(field);
        if (!codec) {
            return tl::unexpected<Error>(codec.error());
        }
        if (!wireCodec(*codec)) {
            return fail(ErrorKind::Unsupported, "unknown transfer codec", field.offset);
        }
        chunk.codec = static_cast<CodecId>(*codec);
        hasCodec = true;
    }

    auto key = keyFields.finish(size->size);
    if (!key) {
        return tl::unexpected<Error>(key.error());
    }
    auto valid = checkChunkKey(*key, size->size);
    if (!valid) {
        return tl::unexpected<Error>(valid.error());
    }
    if (!hasCodec) {
        return fail(ErrorKind::Malformed, "chunk header without a codec");
    }
    chunk.key = *key;

    chunk.bytes = payload.subspan(size->size + headerSize);
    bool raw = chunk.codec == CodecId::Raw;
    if (raw ? chunk.bytes.size() != chunk.key.length
            : chunk.bytes.empty() || chunk.bytes.size() >= chunk.key.length) {
        return fail(ErrorKind::Malformed, "chunk data size contradicts its codec");
    }
    return chunk;
}

}
