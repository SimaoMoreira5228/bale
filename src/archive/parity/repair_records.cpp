#include "archive/parity/generation_repairer.hpp"

#include "archive/chunking/chunk.hpp"
#include "archive/encryption/encrypted.hpp"
#include "base/endian.hpp"
#include "checksum/blake3.hpp"
#include "checksum/crc.hpp"
#include "crypto/crypto.hpp"

#include <algorithm>
#include <limits>

namespace bale::archive {

Result<void> GenerationRepairer::fixTouchedRecords() {
    std::vector<std::byte> bytes;
    for (std::uint64_t recordOffset : touchedRecords_) {
        std::uint64_t recordLength = 0;
        for (const auto& segment : segments_) {
            if (segment.recordOffset == recordOffset) {
                recordLength = segment.recordLength;
                break;
            }
        }
        if (recordLength == 0) {
            for (const auto& ref : parityRefs_) {
                if (ref.recordOffset == recordOffset) {
                    recordLength = ref.recordLength;
                    break;
                }
            }
        }
        if (recordLength == 0) {
            for (const auto& scanned : scan_.records) {
                if (scanned.offset == recordOffset) {
                    recordLength = scanned.length;
                    break;
                }
            }
        }
        if (recordLength == 0) {
            continue;
        }
        bytes.resize(static_cast<std::size_t>(recordLength));
        auto recordRead = readThrough(recordOffset, bytes);
        if (!recordRead) {
            return tl::unexpected<Error>(recordRead.error());
        }
        if (!*recordRead) {
            return fail(ErrorKind::Integrity, "touched record unreadable for reseal");
        }
        std::uint64_t payloadLength = recordLength - recordFramingSize;
        std::span<const std::byte> payload =
            std::span(bytes).subspan(recordPrefixSize, static_cast<std::size_t>(payloadLength));
        std::array<std::byte, recordTrailerSize> trailer{};
        storeLe(trailer.data(), Crc32c::of(payload));
        std::ranges::copy(recordEndMarker, trailer.begin() + 4);
        if (auto staged = journalWrite(recordOffset + recordPrefixSize + payloadLength, trailer);
            !staged) {
            return tl::unexpected<Error>(staged.error());
        }
        if (auto prefixFixed = fixPrefixCrc(recordOffset, recordLength, bytes); !prefixFixed) {
            return tl::unexpected<Error>(prefixFixed.error());
        }
    }
    touchedRecords_.clear();
    return {};
}

Result<void> GenerationRepairer::fixPrefixCrc(
    std::uint64_t recordOffset,
    std::uint64_t recordLength,
    std::span<const std::byte> record
) {
    if (record.size() < recordPrefixSize) {
        return {};
    }
    if (!std::ranges::equal(record.first(recordMagic.size()), recordMagic)) {
        return {};
    }
    auto type = loadLe<std::uint16_t>(record.data() + 4);
    if (type != static_cast<std::uint16_t>(RecordType::Data) &&
        type != static_cast<std::uint16_t>(RecordType::Manifest) &&
        type != static_cast<std::uint16_t>(RecordType::Index) &&
        type != static_cast<std::uint16_t>(RecordType::Commit) &&
        type != static_cast<std::uint16_t>(RecordType::Parity)) {
        return {};
    }
    if (loadLe<std::uint64_t>(record.data() + 8) != recordLength - recordFramingSize) {
        return {};
    }
    std::array<std::byte, recordPrefixSize> zeroed{};
    std::ranges::copy(record.first<recordPrefixSize>(), zeroed.begin());
    std::fill_n(zeroed.begin() + 36, 4, std::byte{0});
    std::uint32_t correct = Crc32c::of(zeroed);
    if (loadLe<std::uint32_t>(record.data() + 36) != correct) {
        std::array<std::byte, 4> encoded{};
        storeLe(encoded.data(), correct);
        if (auto staged = journalWrite(recordOffset + 36, encoded); !staged) {
            return tl::unexpected<Error>(staged.error());
        }
    }
    return {};
}

Result<void> GenerationRepairer::validateCompletedPayloads(
    std::uint64_t stripeEnd,
    ChunkDecoder& decoder,
    std::vector<std::byte>& recordBuffer
) {
    for (std::size_t index = 0; index < segments_.size(); ++index) {
        if (validated_.contains(index)) {
            continue;
        }
        std::uint64_t start = 0;
        for (std::size_t before = 0; before < index; ++before) {
            start += segments_[before].length;
        }
        std::uint64_t end = start + segments_[index].length;
        if (end > stripeEnd || !touchedSegments_.contains(index)) {
            continue;
        }
        if (auto checked = validateSegmentPayload(segments_[index], decoder, recordBuffer);
            !checked) {
            return tl::unexpected<Error>(checked.error());
        }
        validated_.insert(index);
    }
    return {};
}

Result<void> GenerationRepairer::validateSegmentPayload(
    const Segment& segment,
    ChunkDecoder& decoder,
    std::vector<std::byte>& recordBuffer
) {
    if (segment.recordLength < recordFramingSize ||
        segment.recordLength - recordFramingSize > repairMetaCap) {
        return fail(ErrorKind::LimitExceeded, "owning record exceeds the repair budget");
    }
    recordBuffer.resize(static_cast<std::size_t>(segment.recordLength));
    auto recordRead = readThrough(segment.recordOffset, recordBuffer);
    if (!recordRead) {
        return tl::unexpected<Error>(recordRead.error());
    }
    if (!*recordRead) {
        return fail(ErrorKind::Integrity, "owning record unreadable for validation");
    }
    std::uint64_t payloadLength = segment.recordLength - recordFramingSize;
    std::span<const std::byte> payload =
        std::span(recordBuffer).subspan(recordPrefixSize, static_cast<std::size_t>(payloadLength));
    std::uint64_t payloadOffset = segment.recordOffset + recordPrefixSize;
    switch (segment.kind) {
    case RecordType::Data:
        return verifyDataPayload(payload, payloadOffset, segment.codec, decoder);
    case RecordType::Index:
        return verifyOpaquePayload(payload, payloadOffset, HashDomain::Index, index_);
    case RecordType::Manifest:
        return verifyOpaquePayload(payload, payloadOffset, HashDomain::Manifest, manifestSpan_);
    case RecordType::Commit:
        return verifyCommitPayload(payload, payloadOffset);
    case RecordType::Extension:
        return verifyKeyslotPayload(payload, payloadOffset);
    case RecordType::Parity:
        return fail(ErrorKind::Malformed, "stripe data mapped to a parity record");
    }
    return fail(ErrorKind::Malformed, "stripe data has an unknown owner");
}

Result<void> GenerationRepairer::verifyDataPayload(
    std::span<const std::byte> payload,
    std::uint64_t payloadOffset,
    CodecId codec,
    ChunkDecoder& decoder
) {
    if (!encrypted_) {
        auto data = decodeDataPayload(payload, payloadOffset);
        if (!data) {
            return tl::unexpected<Error>(data.error());
        }
        if (data->key.length > maxChunkSize) {
            return fail(ErrorKind::LimitExceeded, "chunk exceeds the supported size");
        }
        std::vector<std::byte> decoded(static_cast<std::size_t>(data->key.length));
        if (codec == CodecId::Raw) {
            if (data->encoded.size() != data->key.length) {
                return fail(ErrorKind::Integrity, "raw chunk length mismatch");
            }
            std::ranges::copy(data->encoded, decoded.begin());
        } else {
            if (auto out = decoder.decode(codec, data->encoded, decoded); !out) {
                return tl::unexpected<Error>(out.error());
            }
        }
        bool matches = chunkKeyOf(decoded).digest == data->key.digest;
        wipeBuffer(decoded);
        if (!matches) {
            return fail(ErrorKind::Integrity, "repaired chunk fails its content hash");
        }
        return {};
    }
    if (keys_ == nullptr) {
        return fail(ErrorKind::PasswordRequired, "encrypted repair needs keys");
    }
    if (payload.size() < encryptedDataHeaderSize + crypto::tagSize) {
        return fail(ErrorKind::Integrity, "encrypted record too short");
    }
    ObjectId object{};
    std::ranges::copy(payload.first(object.size()), object.begin());
    std::uint64_t recordEpoch = loadLe<std::uint64_t>(payload.data() + 32);
    if (commitTrusted_ && recordEpoch != commit_.epoch) {
        return fail(ErrorKind::Integrity, "repaired record epoch disagrees with the commit");
    }
    const ChunkKey* plain = nullptr;
    if (commitTrusted_) {
        auto known = plainKeys_.find(object);
        if (known == plainKeys_.end()) {
            return fail(ErrorKind::Integrity, "repaired record is not in the manifest");
        }
        plain = &known->second;
        if (plain->length > maxChunkSize) {
            return fail(ErrorKind::LimitExceeded, "chunk exceeds the supported size");
        }
    }
    for (const auto& [epoch, key] : keys_->byEpoch) {
        std::span<const std::byte, 16> id(keys_->archiveId.data(), 16);
        auto aad = dataAad(id, object, codec, epoch);
        std::span<const std::byte> nonce = payload.subspan(40, crypto::nonceSize);
        std::span<const std::byte> boxed = payload.subspan(encryptedDataHeaderSize);
        auto opened = crypto::open(key.bytes(), nonce, boxed, aad);
        if (!opened) {
            if (opened.error().kind != ErrorKind::Integrity) {
                return tl::unexpected<Error>(opened.error());
            }
            continue;
        }
        if (plain == nullptr) {
            wipeBuffer(*opened);
            return {};
        }
        std::vector<std::byte> decoded(static_cast<std::size_t>(plain->length));
        Result<void> decodedOk;
        if (codec == CodecId::Raw) {
            if (opened->size() != decoded.size()) {
                decodedOk = fail(ErrorKind::Integrity, "raw chunk length mismatch");
            } else {
                std::ranges::copy(*opened, decoded.begin());
                decodedOk = {};
            }
        } else {
            decodedOk = decoder.decode(codec, *opened, decoded);
        }
        wipeBuffer(*opened);
        if (!decodedOk) {
            wipeBuffer(decoded);
            return tl::unexpected<Error>(decodedOk.error());
        }
        bool matches = chunkKeyOf(decoded).digest == plain->digest;
        wipeBuffer(decoded);
        if (!matches) {
            return fail(ErrorKind::Integrity, "repaired chunk fails its content hash");
        }
        return {};
    }
    return fail(ErrorKind::Integrity, "no key authenticates the repaired record");
}

Result<void> GenerationRepairer::verifyOpaquePayload(
    std::span<const std::byte> payload,
    std::uint64_t payloadOffset,
    HashDomain domain,
    const std::optional<MetaSpan>& trusted
) {
    std::span<const std::byte> plain = payload;
    std::vector<std::byte> opened;
    if (encrypted_) {
        if (keys_ == nullptr) {
            return fail(ErrorKind::PasswordRequired, "encrypted repair needs keys");
        }
        bool decrypted = false;
        for (const auto& [epoch, key] : keys_->byEpoch) {
            if (commitTrusted_ && epoch != commit_.epoch) {
                continue;
            }
            if (payload.size() < crypto::nonceSize + crypto::tagSize) {
                return fail(ErrorKind::Integrity, "encrypted metadata too short");
            }
            std::span<const std::byte, 16> id(keys_->archiveId.data(), 16);
            std::vector<std::byte> aad =
                domain == HashDomain::Index ? indexAad(id, epoch) : manifestAad(id, epoch);
            auto attempt = crypto::open(
                key.bytes(),
                payload.first(crypto::nonceSize),
                payload.subspan(crypto::nonceSize),
                aad
            );
            if (!attempt) {
                if (attempt.error().kind != ErrorKind::Integrity) {
                    return tl::unexpected<Error>(attempt.error());
                }
                continue;
            }
            opened.assign(attempt->begin(), attempt->end());
            wipeBuffer(*attempt);
            decrypted = true;
            break;
        }
        if (!decrypted) {
            return fail(ErrorKind::Integrity, "no key authenticates the repaired metadata");
        }
        plain = opened;
    }
    Result<void> parsed;
    if (domain == HashDomain::Index) {
        std::vector<IndexEntry> entries;
        parsed =
            decodeIndex(plain, payloadOffset, std::numeric_limits<std::uint32_t>::max(), entries);
    } else {
        Manifest manifest;
        parsed = decodeManifest(plain, payloadOffset, limits_, manifest);
    }
    wipeBuffer(opened);
    if (!parsed) {
        return fail(ErrorKind::Integrity, "repaired metadata does not parse");
    }
    if (trusted && Blake3::of(domain, payload) != trusted->digest) {
        return fail(ErrorKind::Integrity, "repaired metadata fails its commit digest");
    }
    return {};
}

Result<void> GenerationRepairer::verifyCommitPayload(
    std::span<const std::byte> payload,
    std::uint64_t payloadOffset
) {
    if (!encrypted_) {
        auto commit = decodeCommit(payload, payloadOffset);
        if (!commit || commit->generation != footer_.generation) {
            return fail(ErrorKind::Integrity, "repaired commit does not parse");
        }
        if (Blake3::of(HashDomain::Commit, payload) != footer_.commitDigest) {
            return fail(ErrorKind::Integrity, "repaired commit fails its digest");
        }
        return {};
    }
    if (keys_ == nullptr) {
        return fail(ErrorKind::PasswordRequired, "encrypted repair needs keys");
    }
    for (const auto& [epoch, key] : keys_->byEpoch) {
        if (payload.size() < crypto::nonceSize + crypto::tagSize) {
            return fail(ErrorKind::Integrity, "encrypted commit too short");
        }
        std::span<const std::byte, 16> id(keys_->archiveId.data(), 16);
        auto aad = commitAad(id, epoch);
        auto opened = crypto::open(
            key.bytes(),
            payload.first(crypto::nonceSize),
            payload.subspan(crypto::nonceSize),
            aad
        );
        if (!opened) {
            if (opened.error().kind != ErrorKind::Integrity) {
                return tl::unexpected<Error>(opened.error());
            }
            continue;
        }
        auto commit = decodeCommit(*opened, payloadOffset);
        bool usable = commit && commit->generation == footer_.generation && commit->epoch == epoch;
        wipeBuffer(*opened);
        if (!usable) {
            continue;
        }
        if (Blake3::of(HashDomain::Commit, payload) != footer_.commitDigest) {
            return fail(ErrorKind::Integrity, "repaired commit fails its digest");
        }
        return {};
    }
    return fail(ErrorKind::Integrity, "no key authenticates the repaired commit");
}

Result<void> GenerationRepairer::verifyKeyslotPayload(
    std::span<const std::byte> payload,
    std::uint64_t payloadOffset
) {
    if (!decodeKeyslot(payload, payloadOffset)) {
        return fail(ErrorKind::Integrity, "repaired keyslot does not parse");
    }
    return {};
}

}
