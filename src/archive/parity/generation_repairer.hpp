#pragma once

#include "archive/chunking/codec.hpp"
#include "archive/parity/repair.hpp"
#include "archive/parity/scan.hpp"
#include "archive/snapshot/commit.hpp"
#include "archive/snapshot/index.hpp"
#include "archive/snapshot/manifest.hpp"
#include "base/error.hpp"
#include "format/record.hpp"
#include "io/file.hpp"
#include "security/budget.hpp"

#include <sodium/utils.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <vector>

namespace bale::archive {

constexpr std::uint64_t repairMetaCap = std::uint64_t{256} << 20;

struct Extent {
    std::uint64_t offset = 0;
    std::uint64_t length = 0;
};

struct DataSpan {
    Extent payload;
    CodecId codec = CodecId::Raw;
    std::uint64_t recordOffset = 0;
    std::uint64_t recordLength = 0;
};

struct MetaSpan {
    Extent payload;
    std::uint64_t recordOffset = 0;
    std::uint64_t recordLength = 0;
    Blake3Digest digest{};
};

struct ParityRef {
    std::uint64_t recordOffset = 0;
    std::uint64_t recordLength = 0;
    Extent payload;
    ParityHeader header;
};

struct Segment {
    std::uint64_t fileOffset = 0;
    std::uint64_t length = 0;
    RecordType kind = RecordType::Data;
    CodecId codec = CodecId::Raw;
    std::uint64_t recordOffset = 0;
    std::uint64_t recordLength = 0;
};

inline void wipeBuffer(std::vector<std::byte>& bytes) {
    if (!bytes.empty()) {
        sodium_memzero(bytes.data(), bytes.size());
    }
}

class GenerationRepairer {
  public:
    GenerationRepairer(
        File& file,
        const Superblock& superblock,
        const Limits& limits,
        const RepairKeys* keys,
        Footer footer,
        std::uint64_t footerOffset
    ) :
        file_(file), limits_(limits), keys_(keys),
        encrypted_((superblock.requiredFeatures & encryptedRequiredFeature) != 0), footer_(footer),
        footerOffset_(footerOffset) {
        report_.generation = footer.generation;
    }

    Result<GenerationRepair> run();

  private:
    struct JournalOp {
        std::uint64_t offset = 0;
        std::vector<std::byte> bytes;
    };

    struct ScannedMetadata {
        MetaSpan index;
        MetaSpan manifest;
    };

    [[nodiscard]] std::optional<ScannedMetadata> scanMetadata() const;
    void appendMetaSegment(const MetaSpan& span, RecordType kind);
    Result<GenerationRepair> note(const Error& error);
    Result<void> stop(const Error& error);
    Result<void> journalWrite(std::uint64_t offset, std::span<const std::byte> bytes);
    Result<bool> readThrough(std::uint64_t offset, std::span<std::byte> out);
    Result<void> applyJournal();
    Result<void> validateDescriptor();
    Result<std::uint64_t> fileSize();

    Result<void> buildMap();
    void mapCommitSpan();
    [[nodiscard]] bool collectParityRef(const ScannedRecord& record);
    Result<void> adoptCommit();
    Result<void> adoptOverlay(const Commit& commit);
    Result<void> overlayDataSpans();
    Result<void> adoptRecoveredCommit();
    void buildSegments();
    Result<void> checkTotalLength();

    Result<void> repairStripes();
    Result<void> gateStripe(
        std::uint64_t stripe,
        std::uint64_t stripeStart,
        std::vector<std::vector<std::byte>>& shards,
        std::vector<std::uint32_t>& missing,
        std::vector<std::byte>& recordBuffer
    );
    Result<bool> readStripeShard(std::uint64_t streamOffset, std::span<std::byte> out);
    Result<bool> recordGate(std::uint64_t streamOffset, std::vector<std::byte>& recordBuffer);
    [[nodiscard]] const Segment* segmentAt(std::uint64_t streamOffset) const;
    Result<void> verifyStripe(
        std::uint64_t stripe,
        std::vector<std::vector<std::byte>>& shards,
        std::span<const std::uint32_t> missing
    );
    [[nodiscard]] bool hasParityRef(std::uint64_t stripe, std::uint32_t shard) const;
    Result<void> writeStripe(
        std::uint64_t stripe,
        std::uint64_t stripeStart,
        std::vector<std::vector<std::byte>>& shards,
        std::span<const std::uint32_t> missing
    );
    Result<bool> scatterShard(std::uint64_t shardOffset, std::span<const std::byte> shard);
    Result<void> rebuildOrphan(
        std::uint64_t stripe,
        std::uint32_t shardIndex,
        const std::vector<std::vector<std::byte>>& shards
    );

    Result<void> fixTouchedRecords();
    Result<void> fixPrefixCrc(
        std::uint64_t recordOffset,
        std::uint64_t recordLength,
        std::span<const std::byte> record
    );
    Result<void> validateCompletedPayloads(
        std::uint64_t stripeEnd,
        ChunkDecoder& decoder,
        std::vector<std::byte>& recordBuffer
    );
    Result<void> validateSegmentPayload(
        const Segment& segment,
        ChunkDecoder& decoder,
        std::vector<std::byte>& recordBuffer
    );
    Result<void> verifyDataPayload(
        std::span<const std::byte> payload,
        std::uint64_t payloadOffset,
        CodecId codec,
        ChunkDecoder& decoder
    );
    Result<void> verifyOpaquePayload(
        std::span<const std::byte> payload,
        std::uint64_t payloadOffset,
        HashDomain domain,
        const std::optional<MetaSpan>& trusted
    );
    Result<void>
    verifyCommitPayload(std::span<const std::byte> payload, std::uint64_t payloadOffset);
    Result<void>
    verifyKeyslotPayload(std::span<const std::byte> payload, std::uint64_t payloadOffset);

    File& file_;
    const Limits& limits_;
    const RepairKeys* keys_;
    bool encrypted_;
    Footer footer_;
    std::uint64_t footerOffset_;
    std::uint64_t genStart_ = superblockSize;
    GenerationRepair report_;
    GenerationScan scan_;
    std::vector<DataSpan> data_;
    std::optional<MetaSpan> index_;
    std::optional<MetaSpan> manifestSpan_;
    std::optional<MetaSpan> commitSpan_;
    std::vector<MetaSpan> keyslots_;
    std::vector<ParityRef> parityRefs_;
    std::set<std::uint64_t> orphans_;
    std::vector<Segment> segments_;
    std::uint64_t streamLength_ = 0;
    std::uint64_t stripeBytes_ = 0;
    std::uint64_t mappedPrefix_ = 0;
    bool commitTrusted_ = false;
    bool scannedLayout_ = false;
    std::vector<Segment> scannedSegments_;
    bool stopped_ = false;
    Commit commit_;
    std::vector<IndexEntry> indexEntries_;
    Manifest manifest_;
    std::map<std::array<std::byte, 32>, ChunkKey> plainKeys_;
    std::vector<std::byte> indexBytes_;
    std::vector<std::byte> manifestBytes_;
    std::set<std::uint64_t> touchedRecords_;
    std::set<std::size_t> validated_;
    std::set<std::size_t> touchedSegments_;
    std::optional<std::uint64_t> cachedSize_;
    std::vector<JournalOp> journal_;
    std::uint64_t journalBytes_ = 0;
    std::uint64_t stagedBytes_ = 0;
    std::uint64_t stagedRecords_ = 0;
};

}
