#include "archive/reader/reader.hpp"

#include "archive/parity/parity.hpp"
#include "archive/signatures/signatures.hpp"
#include "base/endian.hpp"

#include <array>

namespace bale::archive {

Result<std::uint64_t> Reader::checkParityTrailerRecord(
    std::uint64_t position,
    std::uint64_t footerOffset,
    std::uint64_t generation,
    std::uint16_t wantFlags,
    const ParityDescriptor& expectedParity,
    const RecordLimits& limits,
    std::vector<std::byte>& scratch
) {
    std::array<std::byte, recordPrefixSize> prefix{};
    if (auto read = file_.readExactAt(position, prefix); !read) {
        return tl::unexpected<Error>(read.error());
    }
    auto header = decodeRecordPrefix(prefix, limits, position);
    if (!header) {
        return tl::unexpected<Error>(header.error());
    }
    if (header->type != RecordType::Parity) {
        return fail(ErrorKind::Malformed, "trailer record is not a parity record", position);
    }
    auto want = static_cast<std::uint16_t>(parityRecordFlag | wantFlags);
    if (header->flags != want) {
        return fail(ErrorKind::Malformed, "parity record has unexpected flags", position);
    }
    auto size = recordSize(header->payloadLength);
    if (!size) {
        return tl::unexpected<Error>(size.error());
    }
    if (!fitsWithin(position, *size, footerOffset)) {
        return fail(ErrorKind::Malformed, "parity record extends past the footer", position);
    }
    scratch.resize(static_cast<std::size_t>(*size));
    if (auto read = file_.readExactAt(position, scratch); !read) {
        return tl::unexpected<Error>(read.error());
    }
    auto record = decodeRecord(scratch, limits, position);
    if (!record) {
        return tl::unexpected<Error>(record.error());
    }
    auto parsed = decodeParityRecord(record->payload, position + recordPrefixSize);
    if (!parsed) {
        return tl::unexpected<Error>(parsed.error());
    }
    if (auto checked = checkParityHeader(*parsed, expectedParity, generation, position); !checked) {
        return tl::unexpected<Error>(checked.error());
    }
    return *size;
}

Result<void> Reader::loadSignatures() {
    signatures_.clear();
    return checkTrailerRecords(
        footer_.commitOffset + footer_.commitLength,
        footerOffset_,
        true,
        footer_.parity,
        commit_.generation
    );
}

Result<void> Reader::checkTrailerRecords(
    std::uint64_t commitEnd,
    std::uint64_t footerOffset,
    bool store,
    const ParityDescriptor& expectedParity,
    std::uint64_t generation
) {
    if (commitEnd > footerOffset) {
        return fail(ErrorKind::Malformed, "commit record does not precede footer", commitEnd);
    }

    RecordLimits limits{
        .maxPayloadLength = maxSignaturePayloadBytes,
        .maxDecodedLength = maxSignaturePayloadBytes,
    };
    RecordLimits parityLimits{
        .maxPayloadLength = maxParityRecordPayload,
        .maxDecodedLength = maxParityRecordPayload,
    };
    std::uint16_t wantFlags = encrypted_ ? encryptedRecordFlag : 0;
    std::vector<std::byte> recordBytes;
    std::uint64_t position = commitEnd;
    std::uint64_t trailerSignatures = 0;
    while (position < footerOffset) {
        if (footerOffset - position < recordFramingSize) {
            return fail(ErrorKind::Malformed, "stray bytes after the commit record", position);
        }
        std::array<std::byte, recordPrefixSize> prefix{};
        if (auto read = file_.readExactAt(position, prefix); !read) {
            return tl::unexpected<Error>(read.error());
        }
        auto peekType = loadLe<std::uint16_t>(prefix.data() + 4);
        if (peekType == static_cast<std::uint16_t>(RecordType::Parity)) {
            auto checked = checkParityTrailerRecord(
                position,
                footerOffset,
                generation,
                wantFlags,
                expectedParity,
                parityLimits,
                recordBytes
            );
            if (!checked) {
                return tl::unexpected<Error>(checked.error());
            }
            position += *checked;
            continue;
        }
        auto header = decodeRecordPrefix(prefix, limits, position);
        if (!header) {
            return tl::unexpected<Error>(header.error());
        }
        auto size = recordSize(header->payloadLength);
        if (!size) {
            return tl::unexpected<Error>(size.error());
        }
        if (!fitsWithin(position, *size, footerOffset)) {
            return fail(ErrorKind::Malformed, "record extends past the footer", position);
        }
        if (header->type != RecordType::Extension) {
            return fail(ErrorKind::Malformed, "unexpected record after the commit", position);
        }
        if (header->flags != wantFlags) {
            return fail(ErrorKind::Malformed, "trailer record has unexpected flags", position);
        }
        recordBytes.resize(static_cast<std::size_t>(*size));
        if (auto read = file_.readExactAt(position, recordBytes); !read) {
            return tl::unexpected<Error>(read.error());
        }
        auto record = decodeRecord(recordBytes, limits, position);
        if (!record) {
            return tl::unexpected<Error>(record.error());
        }
        auto kind = peekExtensionKind(record->payload, position + recordPrefixSize);
        if (!kind) {
            return tl::unexpected<Error>(kind.error());
        }
        // NOTE: the commit trailer carries signatures and nothing else; an unknown
        // NOTE: Extension here is rejected so stray bytes cannot hide behind the new gap.
        if (*kind != signatureExtensionKind) {
            return fail(
                ErrorKind::Unsupported,
                "unknown extension in the commit trailer",
                position
            );
        }
        if (trailerSignatures >= maxSignaturesPerCommit) {
            return fail(ErrorKind::LimitExceeded, "too many signatures", position);
        }
        ++trailerSignatures;
        auto signature = decodeSignature(record->payload, position + recordPrefixSize);
        if (!signature) {
            return tl::unexpected<Error>(signature.error());
        }
        if (store) {
            signatures_.push_back(*signature);
        }
        position += *size;
    }
    return {};
}

Result<void>
Reader::verifySignatures(std::span<const std::array<std::byte, signerIdSize>> keys) const {
    if (keys.empty()) {
        return fail(ErrorKind::Malformed, "no verification key was given");
    }
    if (signatures_.empty()) {
        return fail(ErrorKind::Integrity, "archive has no signatures", footerOffset_);
    }
    std::span<const std::byte, 16> id(superblock_.archiveId.data(), 16);
    std::span<const std::byte, 32> digest(commitDigest_.data(), 32);
    for (const auto& key : keys) {
        std::span<const std::byte> keySpan(key.data(), key.size());
        for (const auto& signature : signatures_) {
            auto checked =
                checkSignature(signature, keySpan, id, commit_.generation, commit_.epoch, digest);
            if (checked) {
                return {};
            }
            if (checked.error().kind != ErrorKind::Integrity) {
                return tl::unexpected<Error>(checked.error());
            }
        }
    }
    return fail(ErrorKind::Integrity, "no signature from the verification key verifies");
}

}
