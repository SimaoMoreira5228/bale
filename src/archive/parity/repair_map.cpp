#include "archive/parity/generation_repairer.hpp"

#include "archive/chunking/chunk.hpp"
#include "archive/encryption/encrypted.hpp"
#include "base/checked.hpp"
#include "checksum/blake3.hpp"
#include "crypto/crypto.hpp"

#include <algorithm>
#include <limits>

namespace bale::archive {

namespace {

constexpr std::uint64_t scanPayloadCap = (std::uint64_t{256} << 20) > maxEncryptedPayloadBytes
    ? (std::uint64_t{256} << 20)
    : maxEncryptedPayloadBytes;

Result<Extent> payloadExtent(std::uint64_t recordOffset, std::uint64_t recordLength) {
    if (recordLength < recordFramingSize) {
        return fail(ErrorKind::Malformed, "record shorter than framing", recordOffset);
    }
    auto payloadOffset = checkedAdd(recordOffset, static_cast<std::uint64_t>(recordPrefixSize));
    if (!payloadOffset) {
        return fail(ErrorKind::LimitExceeded, "record payload offset overflows", recordOffset);
    }
    return Extent{
        .offset = *payloadOffset,
        .length = recordLength - recordFramingSize,
    };
}

}

Result<void> GenerationRepairer::buildMap() {
    auto scan = scanGeneration(file_, genStart_, footerOffset_, scanPayloadCap);
    if (!scan) {
        return tl::unexpected<Error>(scan.error());
    }
    scan_ = std::move(*scan);
    for (const auto& record : scan_.records) {
        if (record.type == RecordType::Parity) {
            if (!collectParityRef(record)) {
                orphans_.insert(record.offset);
            }
            continue;
        }
        if (record.type == RecordType::Data) {
            auto payload = payloadExtent(record.offset, record.length);
            if (!payload) {
                return tl::unexpected<Error>(payload.error());
            }
            data_.push_back(
                DataSpan{
                    .payload = *payload,
                    .codec = record.codec,
                    .recordOffset = record.offset,
                    .recordLength = record.length,
                }
            );
            continue;
        }
        bool keyslotCandidate = record.hasExtensionKind
            ? record.extensionKind == keyslotExtensionKind
            : record.offset < footer_.commitOffset;
        if (record.type == RecordType::Extension && keyslotCandidate) {
            auto payload = payloadExtent(record.offset, record.length);
            if (!payload) {
                return tl::unexpected<Error>(payload.error());
            }
            keyslots_.push_back(
                MetaSpan{
                    .payload = *payload,
                    .recordOffset = record.offset,
                    .recordLength = record.length,
                }
            );
        }
    }
    if (encrypted_ && keys_ == nullptr) {
        return fail(
            ErrorKind::PasswordRequired,
            "parity repair of an encrypted generation needs keys"
        );
    }
    mapCommitSpan();
    return adoptCommit();
}

void GenerationRepairer::mapCommitSpan() {
    std::array<std::byte, recordPrefixSize> prefix{};
    if (!file_.readExactAt(footer_.commitOffset, prefix)) {
        return;
    }
    RecordLimits limits{
        .maxPayloadLength = encrypted_ ? maxEncryptedPayloadBytes : 4096,
        .maxDecodedLength = encrypted_ ? maxEncryptedPayloadBytes : 4096,
    };
    auto header = decodeRecordPrefix(prefix, limits, footer_.commitOffset);
    if (!header || header->type != RecordType::Commit) {
        return;
    }
    auto size = recordSize(header->payloadLength);
    if (!size || *size != footer_.commitLength) {
        return;
    }
    auto payload = payloadExtent(footer_.commitOffset, footer_.commitLength);
    if (!payload) {
        return;
    }
    commitSpan_ = MetaSpan{
        .payload = *payload,
        .recordOffset = footer_.commitOffset,
        .recordLength = footer_.commitLength,
        .digest = footer_.commitDigest,
    };
}

bool GenerationRepairer::collectParityRef(const ScannedRecord& record) {
    std::uint16_t wantFlags = parityRecordFlag;
    if (encrypted_) {
        wantFlags |= encryptedRecordFlag;
    }
    if (record.flags != wantFlags) {
        return false;
    }
    RecordLimits limits{
        .maxPayloadLength = maxParityRecordPayload,
        .maxDecodedLength = maxParityRecordPayload,
    };
    std::vector<std::byte> bytes(static_cast<std::size_t>(record.length));
    if (!file_.readExactAt(record.offset, bytes)) {
        return false;
    }
    auto decoded = decodeRecord(bytes, limits, record.offset);
    if (!decoded) {
        return false;
    }
    auto parsed = decodeParityRecord(decoded->payload, record.offset + recordPrefixSize);
    if (!parsed) {
        return false;
    }
    const auto& descriptor = footer_.parity;
    if (parsed->groupId != descriptor.groupId || parsed->generation != footer_.generation ||
        parsed->dataShards != descriptor.dataShards ||
        parsed->parityShards != descriptor.parityShards ||
        parsed->shardBytes != descriptor.shardBytes ||
        parsed->stripeCount != descriptor.stripeCount) {
        return false;
    }
    auto payload = payloadExtent(record.offset, record.length);
    if (!payload) {
        return false;
    }
    std::uint64_t headerLength =
        parityHeaderLength(descriptor.dataShards + descriptor.parityShards);
    if (payload->length < headerLength + descriptor.shardBytes) {
        return false;
    }
    auto shardOffset = checkedAdd(payload->offset, headerLength);
    if (!shardOffset) {
        return false;
    }
    parityRefs_.push_back(
        ParityRef{
            .recordOffset = record.offset,
            .recordLength = record.length,
            .payload =
                Extent{
                    .offset = *shardOffset,
                    .length = descriptor.shardBytes,
                },
            .header = *parsed,
        }
    );
    return true;
}

Result<void> GenerationRepairer::adoptCommit() {
    if (!commitSpan_) {
        return {};
    }
    RecordLimits commitLimits{
        .maxPayloadLength = encrypted_ ? maxEncryptedPayloadBytes : 4096,
        .maxDecodedLength = encrypted_ ? maxEncryptedPayloadBytes : 4096,
    };
    std::vector<std::byte> bytes(static_cast<std::size_t>(footer_.commitLength));
    if (auto read = file_.readExactAt(footer_.commitOffset, bytes); !read) {
        return tl::unexpected<Error>(read.error());
    }
    auto decoded = decodeRecord(bytes, commitLimits, footer_.commitOffset);
    if (!decoded) {
        return {};
    }
    std::uint16_t wantFlags = encrypted_ ? encryptedRecordFlag : 0;
    if (decoded->header.flags != wantFlags || decoded->header.codec != CodecId::Raw) {
        return {};
    }
    if (Blake3::of(HashDomain::Commit, decoded->payload) != footer_.commitDigest) {
        return {};
    }
    if (!encrypted_) {
        auto commit = decodeCommit(decoded->payload, footer_.commitOffset + recordPrefixSize);
        if (!commit || commit->generation != footer_.generation ||
            (commit->requiredFeatures & parityCommitFeature) == 0) {
            return {};
        }
        return adoptOverlay(*commit);
    }
    for (const auto& [epoch, key] : keys_->byEpoch) {
        if (decoded->payload.size() < crypto::nonceSize + crypto::tagSize) {
            break;
        }
        std::span<const std::byte, 16> id(keys_->archiveId.data(), 16);
        auto aad = commitAad(id, epoch);
        auto opened = crypto::open(
            key.bytes(),
            decoded->payload.first(crypto::nonceSize),
            decoded->payload.subspan(crypto::nonceSize),
            aad
        );
        if (!opened) {
            if (opened.error().kind != ErrorKind::Integrity) {
                return tl::unexpected<Error>(opened.error());
            }
            continue;
        }
        auto commit = decodeCommit(*opened, footer_.commitOffset + recordPrefixSize);
        bool usable = commit && commit->generation == footer_.generation &&
            (commit->requiredFeatures & parityCommitFeature) != 0 && commit->epoch == epoch;
        wipeBuffer(*opened);
        if (!usable) {
            continue;
        }
        return adoptOverlay(*commit);
    }
    return {};
}

Result<void> GenerationRepairer::adoptOverlay(const Commit& commit) {
    if (!commitSpan_) {
        return fail(ErrorKind::Integrity, "commit span missing for overlay");
    }
    Extent commitPayload = commitSpan_->payload;
    for (const RecordReference* reference : {&commit.manifest, &commit.index}) {
        if (reference->offset < genStart_ ||
            !fitsWithin(reference->offset, reference->length, footer_.commitOffset) ||
            reference->length < recordFramingSize) {
            return fail(ErrorKind::Integrity, "commit metadata reference outside its generation");
        }
    }
    if (commit.manifest.offset < commit.index.offset + commit.index.length &&
        commit.index.offset < commit.manifest.offset + commit.manifest.length) {
        return fail(ErrorKind::Integrity, "commit metadata records overlap");
    }
    RecordLimits metaLimits{
        .maxPayloadLength = repairMetaCap,
        .maxDecodedLength = repairMetaCap,
    };
    auto readMeta = [&](const RecordReference& reference,
                        RecordType type,
                        std::vector<std::byte>& bytes) -> Result<Record> {
        bytes.resize(static_cast<std::size_t>(reference.length));
        auto read = readThrough(reference.offset, bytes);
        if (!read) {
            return tl::unexpected<Error>(read.error());
        }
        if (!*read) {
            return fail(ErrorKind::Integrity, "metadata record unreadable");
        }
        auto record = decodeRecord(bytes, metaLimits, reference.offset);
        if (!record || record->header.type != type) {
            return fail(ErrorKind::Integrity, "metadata record failed validation");
        }
        return *record;
    };
    auto indexRecord = readMeta(commit.index, RecordType::Index, indexBytes_);
    if (!indexRecord) {
        return {};
    }
    auto manifestRecord = readMeta(commit.manifest, RecordType::Manifest, manifestBytes_);
    if (!manifestRecord) {
        return {};
    }
    std::span<const std::byte> indexPayload = indexRecord->payload;
    std::span<const std::byte> manifestPayload = manifestRecord->payload;
    std::vector<std::byte> plainIndex;
    std::vector<std::byte> plainManifest;
    if (encrypted_) {
        auto key = keys_->byEpoch.find(commit.epoch);
        if (key == keys_->byEpoch.end()) {
            return {};
        }
        std::span<const std::byte, 16> id(keys_->archiveId.data(), 16);
        auto openMeta = [&](std::span<const std::byte> payload,
                            const std::vector<std::byte>& aad,
                            std::vector<std::byte>& plain) -> Result<void> {
            if (payload.size() < crypto::nonceSize + crypto::tagSize) {
                return fail(ErrorKind::Integrity, "encrypted metadata too short");
            }
            auto opened = crypto::open(
                key->second.bytes(),
                payload.first(crypto::nonceSize),
                payload.subspan(crypto::nonceSize),
                aad
            );
            if (!opened) {
                return tl::unexpected<Error>(opened.error());
            }
            plain.assign(opened->begin(), opened->end());
            wipeBuffer(*opened);
            return {};
        };
        if (auto opened = openMeta(indexPayload, indexAad(id, commit.epoch), plainIndex); !opened) {
            if (opened.error().kind == ErrorKind::Integrity) {
                return {};
            }
            return tl::unexpected<Error>(opened.error());
        }
        if (auto opened = openMeta(manifestPayload, manifestAad(id, commit.epoch), plainManifest);
            !opened) {
            if (opened.error().kind == ErrorKind::Integrity) {
                return {};
            }
            return tl::unexpected<Error>(opened.error());
        }
        indexPayload = plainIndex;
        manifestPayload = plainManifest;
    }
    if (Blake3::of(HashDomain::Index, indexRecord->payload) != commit.index.digest ||
        Blake3::of(HashDomain::Manifest, manifestRecord->payload) != commit.manifest.digest) {
        return {};
    }
    std::vector<IndexEntry> entries;
    if (!decodeIndex(
            indexPayload,
            commit.index.offset + recordPrefixSize,
            std::numeric_limits<std::uint32_t>::max(),
            entries
        )) {
        return {};
    }
    Manifest manifest;
    if (!decodeManifest(
            manifestPayload,
            commit.manifest.offset + recordPrefixSize,
            limits_,
            manifest
        )) {
        return {};
    }
    if (encrypted_ && manifest.objectIds.size() != manifest.chunks.size()) {
        return {};
    }
    auto indexPayloadExtent = payloadExtent(commit.index.offset, commit.index.length);
    auto manifestPayloadExtent = payloadExtent(commit.manifest.offset, commit.manifest.length);
    if (!indexPayloadExtent || !manifestPayloadExtent) {
        return fail(ErrorKind::Integrity, "commit metadata shorter than framing");
    }
    commit_ = commit;
    commitTrusted_ = true;
    indexEntries_ = std::move(entries);
    manifest_ = std::move(manifest);
    plainKeys_.clear();
    for (std::size_t position = 0; position < manifest_.objectIds.size(); ++position) {
        plainKeys_.emplace(manifest_.objectIds[position], manifest_.chunks[position]);
    }
    index_ = MetaSpan{
        .payload = *indexPayloadExtent,
        .recordOffset = commit.index.offset,
        .recordLength = commit.index.length,
        .digest = commit.index.digest,
    };
    manifestSpan_ = MetaSpan{
        .payload = *manifestPayloadExtent,
        .recordOffset = commit.manifest.offset,
        .recordLength = commit.manifest.length,
        .digest = commit.manifest.digest,
    };
    commitSpan_ = MetaSpan{
        .payload = commitPayload,
        .recordOffset = footer_.commitOffset,
        .recordLength = footer_.commitLength,
        .digest = footer_.commitDigest,
    };
    manifestBytes_.clear();
    manifestBytes_.shrink_to_fit();
    return overlayDataSpans();
}

Result<void> GenerationRepairer::overlayDataSpans() {
    std::vector<DataSpan> overlaid;
    overlaid.reserve(indexEntries_.size());
    for (const auto& entry : indexEntries_) {
        auto entryEnd = checkedAdd(entry.recordOffset, entry.recordLength);
        if (entryEnd && *entryEnd <= genStart_) {
            continue;
        }
        if (entry.recordOffset < genStart_ ||
            !fitsWithin(entry.recordOffset, entry.recordLength, footer_.commitOffset)) {
            return fail(ErrorKind::Integrity, "index record outside its generation");
        }
        auto payload = payloadExtent(entry.recordOffset, entry.recordLength);
        if (!payload) {
            return fail(ErrorKind::Integrity, "indexed record shorter than framing");
        }
        overlaid.push_back(
            DataSpan{
                .payload = *payload,
                .codec = entry.codec,
                .recordOffset = entry.recordOffset,
                .recordLength = entry.recordLength,
            }
        );
    }
    std::ranges::sort(overlaid, {}, [](const DataSpan& span) {
        return span.recordOffset;
    });
    for (const auto& walked : data_) {
        bool found = false;
        for (const auto& span : overlaid) {
            if (span.recordOffset == walked.recordOffset) {
                if (span.recordLength != walked.recordLength || span.codec != walked.codec) {
                    return fail(ErrorKind::Integrity, "index disagrees with the record stream");
                }
                found = true;
                break;
            }
        }
        if (!found && !scan_.truncated) {
            return fail(ErrorKind::Integrity, "record stream disagrees with the index");
        }
    }
    data_ = std::move(overlaid);
    return {};
}

Result<void> GenerationRepairer::adoptRecoveredCommit() {
    if (!commitSpan_) {
        return fail(ErrorKind::Integrity, "commit span missing for recovery");
    }
    Extent commitPayload = commitSpan_->payload;
    std::uint64_t commitOffset = commitSpan_->recordOffset;
    std::uint64_t commitLength = commitSpan_->recordLength;
    std::vector<std::byte> bytes(static_cast<std::size_t>(commitLength));
    auto commitRead = readThrough(commitOffset, bytes);
    if (!commitRead) {
        return tl::unexpected<Error>(commitRead.error());
    }
    if (!*commitRead) {
        return fail(ErrorKind::Integrity, "recovered commit record still damaged");
    }
    RecordLimits commitLimits{
        .maxPayloadLength = encrypted_ ? maxEncryptedPayloadBytes : 4096,
        .maxDecodedLength = encrypted_ ? maxEncryptedPayloadBytes : 4096,
    };
    auto record = decodeRecord(bytes, commitLimits, commitOffset);
    if (!record) {
        return fail(ErrorKind::Integrity, "recovered commit record still damaged");
    }
    std::span<const std::byte> payload =
        std::span(bytes).subspan(recordPrefixSize, static_cast<std::size_t>(commitPayload.length));
    if (Blake3::of(HashDomain::Commit, payload) != footer_.commitDigest) {
        return fail(ErrorKind::Integrity, "recovered commit fails its digest");
    }
    if (!encrypted_) {
        auto commit = decodeCommit(payload, commitPayload.offset);
        if (!commit || commit->generation != footer_.generation) {
            return fail(ErrorKind::Integrity, "recovered commit does not parse");
        }
        return adoptOverlay(*commit);
    }
    if (keys_ == nullptr) {
        return fail(ErrorKind::PasswordRequired, "encrypted repair needs keys");
    }
    for (const auto& [epoch, key] : keys_->byEpoch) {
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
        auto commit = decodeCommit(*opened, commitPayload.offset);
        bool usable = commit && commit->generation == footer_.generation && commit->epoch == epoch;
        wipeBuffer(*opened);
        if (!usable) {
            continue;
        }
        return adoptOverlay(*commit);
    }
    return fail(ErrorKind::Integrity, "no key authenticates the recovered commit");
}

std::optional<GenerationRepairer::ScannedMetadata> GenerationRepairer::scanMetadata() const {
    if (scan_.truncated || !commitSpan_) {
        return std::nullopt;
    }
    std::optional<MetaSpan> index;
    std::optional<MetaSpan> manifest;
    for (const auto& record : scan_.records) {
        if (record.type != RecordType::Index && record.type != RecordType::Manifest) {
            continue;
        }
        auto payload = payloadExtent(record.offset, record.length);
        if (!payload) {
            return std::nullopt;
        }
        std::optional<MetaSpan>& slot = record.type == RecordType::Index ? index : manifest;
        if (slot) {
            return std::nullopt;
        }
        slot = MetaSpan{
            .payload = *payload,
            .recordOffset = record.offset,
            .recordLength = record.length,
        };
    }
    if (!index || !manifest) {
        return std::nullopt;
    }
    return ScannedMetadata{.index = *index, .manifest = *manifest};
}

void GenerationRepairer::appendMetaSegment(const MetaSpan& span, RecordType kind) {
    segments_.push_back(
        Segment{
            .fileOffset = span.payload.offset,
            .length = span.payload.length,
            .kind = kind,
            .recordOffset = span.recordOffset,
            .recordLength = span.recordLength,
        }
    );
}

void GenerationRepairer::buildSegments() {
    segments_.clear();
    for (const auto& span : data_) {
        segments_.push_back(
            Segment{
                .fileOffset = span.payload.offset,
                .length = span.payload.length,
                .kind = RecordType::Data,
                .codec = span.codec,
                .recordOffset = span.recordOffset,
                .recordLength = span.recordLength,
            }
        );
    }
    // NOTE: a trusted commit names the index and manifest records. Without one the layout comes
    // NOTE: from the record headers, which survive payload damage, and is only kept when the
    // NOTE: footer and the parity headers agree on the resulting stream length.
    if (commitSpan_) {
        MetaSpan commitRecord = *commitSpan_;
        if (commitTrusted_ && index_ && manifestSpan_) {
            MetaSpan indexRecord = *index_;
            MetaSpan manifestRecord = *manifestSpan_;
            appendMetaSegment(indexRecord, RecordType::Index);
            appendMetaSegment(manifestRecord, RecordType::Manifest);
            appendMetaSegment(commitRecord, RecordType::Commit);
        } else if (scannedLayout_) {
            auto found = scanMetadata();
            if (found) {
                appendMetaSegment(found->index, RecordType::Index);
                appendMetaSegment(found->manifest, RecordType::Manifest);
                appendMetaSegment(commitRecord, RecordType::Commit);
            }
        }
    }
    bool metadataMapped = segments_.size() > data_.size();
    if (metadataMapped) {
        for (const auto& keyslot : keyslots_) {
            appendMetaSegment(keyslot, RecordType::Extension);
        }
    }
    streamLength_ = 0;
    for (const auto& segment : segments_) {
        streamLength_ += segment.length;
    }
    mappedPrefix_ = streamLength_;
}

Result<void> GenerationRepairer::checkTotalLength() {
    bool provisional = !commitTrusted_ && scannedLayout_;
    if (!commitTrusted_ && !provisional) {
        return {};
    }
    auto stripes =
        stripeCountFor(streamLength_, footer_.parity.dataShards, footer_.parity.shardBytes);
    if (!stripes) {
        return tl::unexpected<Error>(stripes.error());
    }
    std::vector<ParityRef> matching;
    for (const auto& ref : parityRefs_) {
        if (ref.header.streamLength == streamLength_) {
            matching.push_back(ref);
        }
    }
    bool agrees = *stripes == footer_.parity.stripeCount;
    if (provisional && (!agrees || matching.empty())) {
        scannedLayout_ = false;
        buildSegments();
        return {};
    }
    if (!agrees) {
        return fail(ErrorKind::Integrity, "stripe stream length disagrees with its footer");
    }
    parityRefs_ = std::move(matching);
    if (provisional) {
        scannedSegments_ = segments_;
    }
    return {};
}

}
