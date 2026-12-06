#pragma once

#include "archive/chunking/chunk.hpp"
#include "archive/chunking/codec.hpp"
#include "archive/signatures/signatures.hpp"
#include "archive/snapshot/commit.hpp"
#include "archive/snapshot/index.hpp"
#include "archive/snapshot/manifest.hpp"
#include "archive/writer/writer.hpp"
#include "base/error.hpp"
#include "crypto/secrets.hpp"
#include "format/envelope.hpp"
#include "format/record.hpp"
#include "io/chunk_sink.hpp"
#include "io/file.hpp"
#include "security/budget.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <utility>
#include <vector>

namespace bale::archive {

struct ReaderOptions {
    Limits limits;
    std::uint64_t footerScanBlockSize = std::uint64_t{1} << 20;
    std::uint64_t maxMetadataBytes = std::uint64_t{256} << 20;
    std::uint64_t maxGenerations = 100'000;
};

enum class VerifyMode : std::uint8_t {
    Structure,
    Content,
};

struct VerifyReport {
    std::uint64_t records = 0;
    std::uint64_t dataRecords = 0;
    std::uint64_t unindexedDataRecords = 0;
    std::uint64_t chunksVerified = 0;
    std::uint64_t bytesVerified = 0;
};

class Reader {
  public:
    struct Generation {
        Footer footer;
        Commit commit;
        Blake3Digest digest{};
        std::uint64_t footerOffset = 0;
    };

    [[nodiscard]] static Result<Reader> open(File file, const ReaderOptions& options = {});
    [[nodiscard]] static Result<Reader>
    openEncrypted(File file, const ReaderOptions& options, ReaderUnlock&& unlock);

    [[nodiscard]] const Superblock& superblock() const {
        return superblock_;
    }

    [[nodiscard]] const Commit& commit() const {
        return commit_;
    }

    [[nodiscard]] const Blake3Digest& commitDigest() const {
        return commitDigest_;
    }

    [[nodiscard]] std::span<const Generation> history() const {
        return generations_;
    }

    [[nodiscard]] Result<void> selectGeneration(std::uint64_t generation);

    [[nodiscard]] const Manifest& manifest() const {
        return manifest_;
    }

    [[nodiscard]] std::span<const IndexEntry> index() const {
        return index_;
    }

    [[nodiscard]] std::uint32_t deltaDepth() const {
        return deltaDepth_;
    }

    [[nodiscard]] std::uint64_t footerOffset() const {
        return footerOffset_;
    }

    [[nodiscard]] std::uint64_t sequenceCount() const {
        return sequenceCount_;
    }

    [[nodiscard]] bool encrypted() const {
        return encrypted_;
    }

    [[nodiscard]] std::uint64_t epoch() const {
        return epoch_;
    }

    [[nodiscard]] const ParityDescriptor& parity() const {
        return footer_.parity;
    }

    [[nodiscard]] std::uint64_t ignoredTrailingBytes() const {
        return fileSize_ - footerOffset_ - footerSize;
    }

    [[nodiscard]] std::span<const Signature> signatures() const {
        return signatures_;
    }

    [[nodiscard]] bool hasSignatures() const {
        return !signatures_.empty();
    }

    [[nodiscard]] Result<void>
    verifySignatures(std::span<const std::array<std::byte, signerIdSize>> keys) const;

    [[nodiscard]] Result<std::span<const std::byte>> loadChunk(const ChunkKey& key);

    [[nodiscard]] Result<std::span<const std::byte>>
    loadEncryptedExtent(const std::array<std::byte, 32>& object, const ChunkKey& plain);

    template <ChunkSink Sink>
    [[nodiscard]] Result<void> streamFile(const ManifestEntry& entry, Sink&& sink) {
        if (entry.kind != EntryKind::Regular) {
            return fail(ErrorKind::Malformed, "entry is not a regular file");
        }

        if (!encrypted_) {
            for (const auto& key : manifest_.chunksOf(entry)) {
                auto chunk = loadChunk(key);
                if (!chunk) {
                    return tl::unexpected<Error>(chunk.error());
                }
                auto sunk = sink(*chunk);
                if (!sunk) {
                    return sunk;
                }
            }
            return {};
        }

        auto objects = std::span(manifest_.objectIds).subspan(entry.firstChunk, entry.chunkCount);
        auto plains = manifest_.chunksOf(entry);
        for (std::size_t index = 0; index < plains.size(); ++index) {
            auto chunk = loadEncryptedExtent(objects[index], plains[index]);
            if (!chunk) {
                return tl::unexpected<Error>(chunk.error());
            }
            auto sunk = sink(*chunk);
            if (!sunk) {
                return sunk;
            }
        }
        return {};
    }

    [[nodiscard]] Result<VerifyReport> verify(VerifyMode mode);

  private:
    friend class Writer;

    Reader(File file, const ReaderOptions& options, std::uint64_t fileSize) :
        file_(std::move(file)), options_(options), fileSize_(fileSize) {
    }

    [[nodiscard]] Result<void> findCommit();
    [[nodiscard]] Result<void> tryFooter(std::span<const std::byte> bytes, std::uint64_t offset);
    [[nodiscard]] Result<Record> readRecord(
        std::uint64_t offset,
        std::uint64_t length,
        RecordType type,
        std::uint64_t maxPayload,
        std::vector<std::byte>& buffer
    );
    struct MetadataLayer {
        std::vector<std::byte> manifestBytes;
        std::vector<std::byte> indexBytes;
        Manifest manifest;
        IndexLayer index;
    };

    [[nodiscard]] Result<void>
    readLayer(const Commit& commit, std::uint64_t commitOffset, MetadataLayer& layer);
    [[nodiscard]] Result<void> loadMetadata();
    [[nodiscard]] Result<void> loadMetadataEncrypted();
    [[nodiscard]] Result<void> loadSignatures();
    [[nodiscard]] Result<void> checkTrailerRecords(
        std::uint64_t commitEnd,
        std::uint64_t footerOffset,
        bool store,
        const ParityDescriptor& expectedParity,
        std::uint64_t generation
    );
    [[nodiscard]] Result<std::uint64_t> checkParityTrailerRecord(
        std::uint64_t position,
        std::uint64_t footerOffset,
        std::uint64_t generation,
        std::uint16_t wantFlags,
        const ParityDescriptor& expectedParity,
        const RecordLimits& limits,
        std::vector<std::byte>& scratch
    );
    [[nodiscard]] Result<void> checkLocations();
    [[nodiscard]] Result<void> checkLocationsEncrypted();
    [[nodiscard]] Result<VerifyReport> walkRecords();

    File file_;
    ReaderOptions options_;
    std::uint64_t fileSize_ = 0;
    std::uint64_t footerOffset_ = 0;
    std::uint64_t sequenceCount_ = 0;
    Superblock superblock_;
    Footer footer_;
    Commit commit_;
    Blake3Digest commitDigest_{};
    std::vector<std::byte> manifestBytes_;
    std::vector<std::byte> indexBytes_;
    std::vector<std::vector<std::byte>> retainedBytes_;
    std::uint32_t deltaDepth_ = 0;
    std::vector<std::byte> buffer_;
    std::vector<std::byte> decodedBuffer_;
    std::vector<std::byte> descriptor_;
    std::vector<std::byte> plainBuffer_;
    ChunkDecoder chunkDecoder_;
    Manifest manifest_;
    std::vector<IndexEntry> index_;
    std::vector<std::uint32_t> byOffset_;
    std::vector<Generation> generations_;
    bool encrypted_ = false;
    std::uint64_t epoch_ = 0;
    crypto::SecretBytes dataKey_;
    std::map<std::uint64_t, crypto::SecretBytes> epochKeys_;
    std::vector<Signature> signatures_;
};

}
