#include "archive/parity/generation_repairer.hpp"

#include "base/checked.hpp"
#include "checksum/crc.hpp"
#include "parity/reed_solomon.hpp"

#include <algorithm>

namespace bale::archive {

Result<void> GenerationRepairer::repairStripes() {
    const auto& descriptor = footer_.parity;
    auto coder = parity::ReedSolomon::make(descriptor.dataShards, descriptor.parityShards);
    if (!coder) {
        return tl::unexpected<Error>(coder.error());
    }
    auto scratchSize =
        parity::ReedSolomon::scratchBytes(descriptor.dataShards, descriptor.parityShards);
    if (!scratchSize) {
        return tl::unexpected<Error>(scratchSize.error());
    }
    std::vector<std::byte> scratch(*scratchSize);
    std::uint32_t total = descriptor.dataShards + descriptor.parityShards;
    std::vector<std::vector<std::byte>> shards(
        total,
        std::vector<std::byte>(descriptor.shardBytes)
    );
    std::vector<std::span<std::byte>> shardViews(total);
    for (std::uint32_t shard = 0; shard < total; ++shard) {
        shardViews[shard] = shards[shard];
    }
    std::vector<std::uint32_t> missing;
    std::vector<std::byte> recordBuffer;
    ChunkDecoder decoder;
    std::uint64_t processed = 0;
    std::vector<std::uint64_t> deferred;

    enum class StripeResult : std::uint8_t {
        Settled,
        Deferred,
        Refused,
    };

    auto settle = [&](std::uint64_t stripe,
                      std::uint64_t stripeStart,
                      bool canDefer) -> Result<StripeResult> {
        auto gated = gateStripe(stripe, stripeStart, shards, missing, recordBuffer);
        if (!gated) {
            return tl::unexpected<Error>(gated.error());
        }
        if (missing.empty()) {
            return StripeResult::Settled;
        }
        if (missing.size() > descriptor.parityShards) {
            bool hasTable = std::ranges::any_of(parityRefs_, [stripe](const ParityRef& ref) {
                return ref.header.stripeIndex == stripe;
            });
            if (canDefer && !hasTable) {
                return StripeResult::Deferred;
            }
            return StripeResult::Refused;
        }
        for (std::uint32_t shard : missing) {
            std::ranges::fill(shards[shard], std::byte{0});
        }
        if (auto repaired = coder->repair(shardViews, missing, scratch); !repaired) {
            return tl::unexpected<Error>(repaired.error());
        }
        if (auto verified = verifyStripe(stripe, shards, missing); !verified) {
            return tl::unexpected<Error>(verified.error());
        }
        if (auto written = writeStripe(stripe, stripeStart, shards, missing); !written) {
            return tl::unexpected<Error>(written.error());
        }
        return StripeResult::Settled;
    };

    auto refuse = [&]() {
        report_.note = "erasures exceed the parity budget";
        stopped_ = true;
    };

    for (std::uint64_t stripe = 0; stripe < descriptor.stripeCount; ++stripe) {
        auto stripeStart = checkedMul(stripe, stripeBytes_);
        if (!stripeStart || *stripeStart >= mappedPrefix_) {
            break;
        }
        ++processed;
        auto settled = settle(stripe, *stripeStart, true);
        if (!settled) {
            if (settled.error().kind == ErrorKind::Io) {
                return tl::unexpected<Error>(settled.error());
            }
            return stop(settled.error());
        }
        if (*settled == StripeResult::Refused) {
            refuse();
            break;
        }
        if (*settled == StripeResult::Deferred) {
            deferred.push_back(stripe);
            continue;
        }
        auto stripeEnd = checkedAdd(*stripeStart, stripeBytes_);
        if (!stripeEnd) {
            return stop(
                Error{
                    .kind = ErrorKind::LimitExceeded,
                    .what = "parity stripe offset overflows",
                }
            );
        }
        if (!deferred.empty()) {
            continue;
        }
        if (auto validated = validateCompletedPayloads(*stripeEnd, decoder, recordBuffer);
            !validated) {
            return stop(validated.error());
        }
    }

    while (!stopped_ && !deferred.empty()) {
        std::vector<std::uint64_t> remaining;
        for (std::uint64_t stripe : deferred) {
            auto settled = settle(stripe, stripe * stripeBytes_, true);
            if (!settled) {
                if (settled.error().kind == ErrorKind::Io) {
                    return tl::unexpected<Error>(settled.error());
                }
                return stop(settled.error());
            }
            if (*settled == StripeResult::Refused) {
                refuse();
                break;
            }
            if (*settled == StripeResult::Deferred) {
                remaining.push_back(stripe);
            }
        }
        if (stopped_) {
            break;
        }
        if (remaining.size() == deferred.size()) {
            refuse();
            break;
        }
        deferred = std::move(remaining);
    }
    if (!stopped_ && processed != 0) {
        if (auto validated =
                validateCompletedPayloads(streamLength_ + stripeBytes_, decoder, recordBuffer);
            !validated) {
            return stop(validated.error());
        }
    }
    if (processed == 0 && report_.note.empty()) {
        report_.note = "no stripe fully mapped";
        stopped_ = true;
    }
    return {};
}

Result<void> GenerationRepairer::gateStripe(
    std::uint64_t stripe,
    std::uint64_t stripeStart,
    std::vector<std::vector<std::byte>>& shards,
    std::vector<std::uint32_t>& missing,
    std::vector<std::byte>& recordBuffer
) {
    missing.clear();
    const auto& descriptor = footer_.parity;
    std::uint32_t total = descriptor.dataShards + descriptor.parityShards;
    std::vector<const ParityRef*> refs;
    for (const auto& ref : parityRefs_) {
        if (ref.header.stripeIndex == stripe) {
            refs.push_back(&ref);
        }
    }
    std::vector<std::uint32_t> table;
    bool hasTable = false;
    for (const auto* ref : refs) {
        if (!hasTable) {
            table = ref->header.crc;
            hasTable = true;
        } else if (table != ref->header.crc) {
            return fail(ErrorKind::Integrity, "parity records disagree on a stripe table");
        }
    }
    if (hasTable && table.size() != total) {
        return fail(ErrorKind::Integrity, "stripe table does not cover every shard");
    }
    for (std::uint32_t shard = 0; shard < descriptor.dataShards; ++shard) {
        auto shardOffset =
            checkedAdd(stripeStart, static_cast<std::uint64_t>(shard) * descriptor.shardBytes);
        if (!shardOffset) {
            return fail(ErrorKind::LimitExceeded, "parity shard offset overflows");
        }
        auto shardRead = readStripeShard(*shardOffset, shards[shard]);
        if (!shardRead) {
            return tl::unexpected<Error>(shardRead.error());
        }
        if (!*shardRead) {
            missing.push_back(shard);
            continue;
        }
        bool present = false;
        if (hasTable) {
            present = Crc32c::of(shards[shard]) == table[shard];
        } else {
            auto gated = recordGate(*shardOffset, recordBuffer);
            if (!gated) {
                return tl::unexpected<Error>(gated.error());
            }
            present = *gated;
        }
        if (!present) {
            missing.push_back(shard);
        }
    }
    for (std::uint32_t parity = 0; parity < descriptor.parityShards; ++parity) {
        std::uint32_t shard = descriptor.dataShards + parity;
        const ParityRef* found = nullptr;
        for (const auto* ref : refs) {
            if (ref->header.shardIndex == shard) {
                found = ref;
                break;
            }
        }
        if (found == nullptr) {
            missing.push_back(shard);
            continue;
        }
        auto present = readThrough(found->payload.offset, shards[shard]);
        if (!present) {
            return tl::unexpected<Error>(present.error());
        }
        if (!*present) {
            missing.push_back(shard);
            continue;
        }
        if (hasTable && Crc32c::of(shards[shard]) != table[shard]) {
            missing.push_back(shard);
        }
    }
    return {};
}

Result<bool>
GenerationRepairer::readStripeShard(std::uint64_t streamOffset, std::span<std::byte> out) {
    std::uint64_t readable = streamLength_ > streamOffset ? streamLength_ - streamOffset : 0;
    if (readable > out.size()) {
        readable = out.size();
    }
    std::fill(out.begin() + static_cast<std::ptrdiff_t>(readable), out.end(), std::byte{0});
    std::uint64_t position = 0;
    std::size_t filled = 0;
    std::size_t want = static_cast<std::size_t>(readable);
    for (const auto& segment : segments_) {
        if (filled == want) {
            break;
        }
        auto segmentEnd = checkedAdd(position, segment.length);
        if (!segmentEnd) {
            return fail(ErrorKind::LimitExceeded, "parity stream range overflows");
        }
        if (streamOffset >= *segmentEnd) {
            position = *segmentEnd;
            continue;
        }
        std::uint64_t skip = streamOffset > position ? streamOffset - position : 0;
        std::size_t take = static_cast<std::size_t>(
            std::min(segment.length - skip, static_cast<std::uint64_t>(want - filled))
        );
        auto rangeStart = checkedAdd(segment.fileOffset, skip);
        if (!rangeStart) {
            return fail(ErrorKind::LimitExceeded, "parity stream range overflows");
        }
        auto chunk = readThrough(*rangeStart, out.subspan(filled, take));
        if (!chunk) {
            return tl::unexpected<Error>(chunk.error());
        }
        if (!*chunk) {
            return false;
        }
        filled += take;
        position = *segmentEnd;
    }
    return filled == want;
}

Result<bool>
GenerationRepairer::recordGate(std::uint64_t streamOffset, std::vector<std::byte>& recordBuffer) {
    const Segment* owner = segmentAt(streamOffset);
    if (owner == nullptr || owner->recordLength < recordFramingSize) {
        return false;
    }
    std::uint64_t payloadLength = owner->recordLength - recordFramingSize;
    if (payloadLength > repairMetaCap) {
        return false;
    }
    recordBuffer.resize(static_cast<std::size_t>(owner->recordLength));
    auto recordRead = readThrough(owner->recordOffset, recordBuffer);
    if (!recordRead) {
        return tl::unexpected<Error>(recordRead.error());
    }
    if (!*recordRead) {
        return false;
    }
    std::span<const std::byte> payload =
        std::span(recordBuffer).subspan(recordPrefixSize, static_cast<std::size_t>(payloadLength));
    std::span<const std::byte> trailer =
        std::span(recordBuffer)
            .subspan(recordPrefixSize + static_cast<std::size_t>(payloadLength), recordTrailerSize);
    return verifyRecordTrailer(payload, trailer, owner->recordOffset + recordPrefixSize)
        .has_value();
}

const Segment* GenerationRepairer::segmentAt(std::uint64_t streamOffset) const {
    std::uint64_t position = 0;
    for (const auto& segment : segments_) {
        if (streamOffset >= position && streamOffset < position + segment.length) {
            return &segment;
        }
        position += segment.length;
    }
    return nullptr;
}

Result<void> GenerationRepairer::verifyStripe(
    std::uint64_t stripe,
    std::vector<std::vector<std::byte>>& shards,
    std::span<const std::uint32_t> missing
) {
    const auto& descriptor = footer_.parity;
    std::uint32_t total = descriptor.dataShards + descriptor.parityShards;
    const std::vector<std::uint32_t>* table = nullptr;
    for (const auto& ref : parityRefs_) {
        if (ref.header.stripeIndex == stripe) {
            if (table == nullptr) {
                table = &ref.header.crc;
            } else if (*table != ref.header.crc) {
                return fail(ErrorKind::Integrity, "parity records disagree on a stripe table");
            }
        }
    }
    auto isMissing = [&](std::uint32_t shard) {
        return std::ranges::find(missing, shard) != missing.end();
    };
    if (table != nullptr) {
        if (table->size() != total) {
            return fail(ErrorKind::Integrity, "stripe table does not cover every shard");
        }
        for (std::uint32_t shard = 0; shard < total; ++shard) {
            if (!isMissing(shard)) {
                continue;
            }
            if (shard < descriptor.dataShards || hasParityRef(stripe, shard)) {
                if (Crc32c::of(std::span<const std::byte>(shards[shard])) != (*table)[shard]) {
                    return fail(ErrorKind::Integrity, "repaired stripe fails its crc table");
                }
            }
        }
    }
    return {};
}

bool GenerationRepairer::hasParityRef(std::uint64_t stripe, std::uint32_t shard) const {
    for (const auto& ref : parityRefs_) {
        if (ref.header.stripeIndex == stripe && ref.header.shardIndex == shard) {
            return true;
        }
    }
    return false;
}

Result<void> GenerationRepairer::writeStripe(
    std::uint64_t stripe,
    std::uint64_t stripeStart,
    std::vector<std::vector<std::byte>>& shards,
    std::span<const std::uint32_t> missing
) {
    const auto& descriptor = footer_.parity;
    for (std::uint32_t shard : missing) {
        if (shard >= descriptor.dataShards) {
            continue;
        }
        auto shardOffset =
            checkedAdd(stripeStart, static_cast<std::uint64_t>(shard) * descriptor.shardBytes);
        if (!shardOffset) {
            return fail(ErrorKind::LimitExceeded, "parity shard offset overflows");
        }
        auto scattered = scatterShard(*shardOffset, shards[shard]);
        if (!scattered) {
            return tl::unexpected<Error>(scattered.error());
        }
        if (!*scattered) {
            return fail(ErrorKind::Integrity, "repaired shard has nowhere to go");
        }
    }
    for (std::uint32_t shard : missing) {
        if (shard < descriptor.dataShards) {
            continue;
        }
        const ParityRef* found = nullptr;
        for (const auto& ref : parityRefs_) {
            if (ref.header.stripeIndex == stripe && ref.header.shardIndex == shard) {
                found = &ref;
                break;
            }
        }
        if (found == nullptr) {
            if (auto orphaned = rebuildOrphan(stripe, shard, shards); !orphaned) {
                return tl::unexpected<Error>(orphaned.error());
            }
            continue;
        }
        if (auto staged = journalWrite(found->payload.offset, shards[shard]); !staged) {
            return tl::unexpected<Error>(staged.error());
        }
        touchedRecords_.insert(found->recordOffset);
        ++stagedRecords_;
    }
    if (auto fixed = fixTouchedRecords(); !fixed) {
        return tl::unexpected<Error>(fixed.error());
    }
    return {};
}

Result<bool>
GenerationRepairer::scatterShard(std::uint64_t shardOffset, std::span<const std::byte> shard) {
    std::uint64_t position = 0;
    bool mapped = false;
    auto shardEnd = checkedAdd(shardOffset, static_cast<std::uint64_t>(shard.size()));
    if (!shardEnd) {
        return fail(ErrorKind::LimitExceeded, "parity shard range overflows");
    }
    for (std::size_t index = 0; index < segments_.size(); ++index) {
        const auto& segment = segments_[index];
        auto segmentEnd = checkedAdd(position, segment.length);
        if (!segmentEnd) {
            return fail(ErrorKind::LimitExceeded, "parity stream range overflows");
        }
        std::uint64_t low = std::max(shardOffset, position);
        std::uint64_t high = std::min(*shardEnd, *segmentEnd);
        if (high > low) {
            auto rangeStart = checkedAdd(segment.fileOffset, low - position);
            if (!rangeStart) {
                return fail(ErrorKind::LimitExceeded, "parity stream range overflows");
            }
            if (auto staged = journalWrite(
                    *rangeStart,
                    shard.subspan(
                        static_cast<std::size_t>(low - shardOffset),
                        static_cast<std::size_t>(high - low)
                    )
                );
                !staged) {
                return tl::unexpected<Error>(staged.error());
            }
            touchedRecords_.insert(segment.recordOffset);
            touchedSegments_.insert(index);
            stagedBytes_ += high - low;
            mapped = true;
        }
        position = *segmentEnd;
    }
    if (*shardEnd > streamLength_) {
        mapped = true;
    }
    return mapped;
}

Result<void> GenerationRepairer::rebuildOrphan(
    std::uint64_t stripe,
    std::uint32_t shardIndex,
    const std::vector<std::vector<std::byte>>& shards
) {
    if (!commitTrusted_) {
        return {};
    }
    const auto& descriptor = footer_.parity;
    std::uint32_t total = descriptor.dataShards + descriptor.parityShards;
    std::uint64_t wantLength =
        recordFramingSize + parityHeaderLength(total) + descriptor.shardBytes;
    std::uint64_t slot = 0;
    bool found = false;
    for (std::uint64_t candidate : orphans_) {
        const ScannedRecord* record = nullptr;
        for (const auto& scanned : scan_.records) {
            if (scanned.offset == candidate && scanned.type == RecordType::Parity) {
                record = &scanned;
                break;
            }
        }
        if (record != nullptr && record->length == wantLength) {
            slot = candidate;
            found = true;
            break;
        }
    }
    if (!found) {
        return {};
    }
    ParityHeader header;
    header.groupId = descriptor.groupId;
    header.generation = footer_.generation;
    header.stripeIndex = stripe;
    header.shardIndex = shardIndex;
    header.dataShards = descriptor.dataShards;
    header.parityShards = descriptor.parityShards;
    header.shardBytes = descriptor.shardBytes;
    header.stripeCount = descriptor.stripeCount;
    header.streamLength = streamLength_;
    header.crc.reserve(total);
    for (const auto& stripeShard : shards) {
        header.crc.push_back(Crc32c::of(stripeShard));
    }
    std::vector<std::byte> payload;
    if (!encodeParityRecord(header, shards[shardIndex], payload)) {
        return {};
    }
    if (auto staged = journalWrite(slot + recordPrefixSize, payload); !staged) {
        return tl::unexpected<Error>(staged.error());
    }
    touchedRecords_.insert(slot);
    orphans_.erase(slot);
    ++stagedRecords_;
    return {};
}

}
