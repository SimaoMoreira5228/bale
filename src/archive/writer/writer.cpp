#include "archive/writer/writer.hpp"

#include "archive/chunking/pipeline.hpp"
#include "archive/encryption/encrypted.hpp"
#include "archive/reader/reader.hpp"
#include "archive/signatures/signatures.hpp"
#include "archive/snapshot/commit.hpp"
#include "base/checked.hpp"
#include "base/endian.hpp"
#include "checksum/crc.hpp"
#include "format/envelope.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <random>
#include <thread>
#include <utility>

namespace bale::archive {

namespace {

constexpr std::string_view writerName = "bale";
constexpr std::uint32_t defaultWorkerCap = 8;
constexpr std::size_t outputBufferSize = std::size_t{256} * 1024;

std::array<std::byte, 16> randomArchiveId() {
    std::random_device source;
    std::array<std::byte, 16> id{};
    for (std::size_t index = 0; index < id.size(); index += 4) {
        storeLe(id.data() + index, static_cast<std::uint32_t>(source()));
    }

    id[6] = (id[6] & std::byte{0x0F}) | std::byte{0x40};
    id[8] = (id[8] & std::byte{0x3F}) | std::byte{0x80};
    return id;
}

std::int64_t currentTimeNanoseconds() {
    auto now = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::nanoseconds>(now).count();
}

std::span<const std::byte, 16> archiveIdSpan(const std::array<std::byte, 16>& id) {
    return std::span<const std::byte, 16>(id.data(), 16);
}

}

std::uint32_t defaultWorkers() {
    return std::clamp<std::uint32_t>(std::thread::hardware_concurrency(), 1, defaultWorkerCap);
}

Result<void> Writer::checkAttributes(const EntryAttributes& attributes) {
    if (attributes.mode && *attributes.mode > maxPermissionBits) {
        return fail(ErrorKind::Malformed, "mode has bits outside the permission bits");
    }
    return {};
}

Writer::Writer(File file, const WriterOptions& options) :
    file_(std::move(file)), options_(options) {
    output_.reserve(outputBufferSize);
}

Writer::Writer(Writer&& other) noexcept = default;

Writer& Writer::operator=(Writer&& other) noexcept = default;

Writer::~Writer() {
    if (pipeline_) {
        pipeline_->cancel();
    }
    if (!failure_ && !output_.empty()) {
        [[maybe_unused]] auto ignored = file_.append(output_);
    }
}

ChunkingParams Writer::chunkingOf(const WriterOptions& options) {
    return ChunkingParams{
        .policy = options.chunkPolicy,
        .chunkSize = options.chunkSize,
        .cdc = options.cdc,
    };
}

Result<void> Writer::checkOptions(const WriterOptions& options) {
    auto chunking = validateChunking(chunkingOf(options));
    if (!chunking) {
        return chunking;
    }
    if (options.workers == 0 || options.workers > maxWorkers) {
        return fail(ErrorKind::LimitExceeded, "worker count outside the supported range");
    }
    return validateParityConfig(options.parity);
}

Result<void> Writer::startPipeline() {
    auto pipeline = ChunkPipeline::create(
        options_.compression,
        chunkingOf(options_).maxLength(),
        options_.workers
    );
    if (!pipeline) {
        return tl::unexpected<Error>(pipeline.error());
    }
    pipeline_ = std::move(*pipeline);
    return {};
}

Result<Writer> Writer::create(File file, const WriterOptions& options) {
    auto valid = checkOptions(options);
    if (!valid) {
        return tl::unexpected<Error>(valid.error());
    }
    if (options.experimentalEncryption) {
        return fail(
            ErrorKind::Malformed,
            "encrypted output requires createEncrypted with a password or recipient"
        );
    }

    Writer writer(std::move(file), options);
    auto started = writer.startPipeline();
    if (!started) {
        return tl::unexpected<Error>(started.error());
    }

    Superblock superblock;
    superblock.archiveId = options.archiveId ? *options.archiveId : randomArchiveId();
    superblock.creationTimeNs = options.creationTimeNanoseconds ? *options.creationTimeNanoseconds
                                                                : currentTimeNanoseconds();
    if (options.parity.enabled) {
        superblock.requiredFeatures |= parityRequiredFeature;
    }
    writer.archiveId_ = superblock.archiveId;
    auto encoded = encodeSuperblock(superblock);
    auto written = writer.appendRaw(encoded);
    if (!written) {
        return tl::unexpected<Error>(written.error());
    }
    return writer;
}

Result<Writer> Writer::append(File file, const WriterOptions& options) {
    auto valid = checkOptions(options);
    if (!valid) {
        return tl::unexpected<Error>(valid.error());
    }
    if (options.experimentalEncryption) {
        return fail(
            ErrorKind::Malformed,
            "encrypted output requires appendEncrypted with a password or recipient"
        );
    }

    auto readFile = file.duplicate();
    if (!readFile) {
        return tl::unexpected<Error>(readFile.error());
    }
    auto reader = Reader::open(std::move(*readFile));
    if (!reader) {
        return tl::unexpected<Error>(reader.error());
    }
    if ((reader->superblock().requiredFeatures & encryptedRequiredFeature) != 0) {
        return fail(ErrorKind::PasswordRequired, "archive is encrypted");
    }
    if (options.parity.enabled &&
        (reader->superblock().requiredFeatures & parityRequiredFeature) == 0) {
        return fail(
            ErrorKind::Malformed,
            "archive superblock was created without parity; recreate with --parity to enable it"
        );
    }
    auto verified = reader->verify(VerifyMode::Structure);
    if (!verified) {
        return tl::unexpected<Error>(verified.error());
    }
    if (reader->commit().generation == std::numeric_limits<std::uint64_t>::max()) {
        return fail(ErrorKind::LimitExceeded, "archive generation limit exceeded");
    }

    Writer writer(std::move(file), options);
    auto started = writer.startPipeline();
    if (!started) {
        return tl::unexpected<Error>(started.error());
    }

    std::uint64_t position = reader->footerOffset() + footerSize;
    auto truncated = writer.file_.truncate(position);
    if (!truncated) {
        return tl::unexpected<Error>(truncated.error());
    }

    writer.position_ = position;
    writer.sequence_ = verified->records;
    writer.generationStart_ = position;
    writer.generation_ = reader->commit().generation + 1;
    writer.previousCommit_ = reader->commitDigest();
    writer.previousFooterOffset_ = reader->footerOffset();
    writer.archiveId_ = reader->superblock().archiveId;
    writer.index_.assign(reader->index().begin(), reader->index().end());
    writer.previousIndexSize_ = writer.index_.size();
    for (std::uint32_t index = 0; index < writer.index_.size(); ++index) {
        writer.table_.insert(writer.index_, index);
    }
    writer.parent_ = std::make_shared<Reader>(std::move(*reader));
    return writer;
}

Result<void> Writer::check() const {
    if (failure_) {
        return tl::unexpected<Error>(*failure_);
    }
    if (finished_) {
        return fail(ErrorKind::Malformed, "archive already finished");
    }
    return {};
}

Result<void> Writer::poison(const Error& error) {
    failure_ = error;
    if (pipeline_) {
        pipeline_->cancel();
    }
    return tl::unexpected<Error>(error);
}

Writer::NameRef Writer::storeName(std::string_view path) {
    NameRef name{
        .offset = names_.size(),
        .size = path.size(),
    };
    names_.append(path);
    return name;
}

std::string_view Writer::nameAt(std::size_t offset, std::size_t size) const {
    return std::string_view(names_).substr(offset, size);
}

Result<Writer::PendingEntry*> Writer::beginEntry(std::string_view path, EntryKind kind) {
    auto usable = check();
    if (!usable) {
        return tl::unexpected<Error>(usable.error());
    }
    if (openFile_) {
        return fail(ErrorKind::Malformed, "previous file entry is still open");
    }
    if (entries_.size() >= options_.limits.maxEntries) {
        return fail(ErrorKind::LimitExceeded, "entry count limit exceeded");
    }

    auto valid = validateEntryPath(path, options_.limits, scratch_);
    if (!valid) {
        return tl::unexpected<Error>(valid.error());
    }

    auto name = storeName(path);
    PendingEntry& entry = entries_.emplace_back();
    entry.pathOffset = name.offset;
    entry.pathSize = name.size;
    entry.kind = kind;
    entry.firstChunk = static_cast<std::uint32_t>(chunks_.size());
    return &entry;
}

Result<void> Writer::appendRaw(std::span<const std::byte> data) {
    auto end = checkedAdd(position_, data.size());
    if (!end) {
        return poison(Error{.kind = ErrorKind::LimitExceeded, .what = "archive size overflows"});
    }

    if (output_.size() + data.size() > outputBufferSize) {
        auto flushed = flushOutput();
        if (!flushed) {
            return flushed;
        }
    }
    if (data.size() >= outputBufferSize) {
        auto written = file_.append(data);
        if (!written) {
            return poison(written.error());
        }
    } else {
        output_.insert(output_.end(), data.begin(), data.end());
    }
    position_ = *end;
    return {};
}

Result<void> Writer::flushOutput() {
    if (output_.empty()) {
        return {};
    }
    auto written = file_.append(output_);
    output_.clear();
    if (!written) {
        return poison(written.error());
    }
    return {};
}

Result<Writer::RecordSpan> Writer::writeRecord(
    RecordType type,
    std::span<const std::byte> head,
    std::span<const std::byte> body,
    CodecId codec,
    std::uint64_t decodedLength,
    std::uint16_t flags
) {
    std::uint64_t payloadLength = std::uint64_t{head.size()} + body.size();
    RecordHeader header;
    header.type = type;
    header.flags = flags;
    header.payloadLength = payloadLength;
    header.decodedLength = decodedLength == 0 ? payloadLength : decodedLength;
    header.sequence = sequence_;
    header.codec = codec;

    Crc32c checksum;
    checksum.update(head);
    checksum.update(body);

    RecordSpan span{
        .offset = position_,
        .length = recordFramingSize + payloadLength,
    };
    auto prefix = encodeRecordPrefix(header);
    auto trailer = encodeRecordTrailer(checksum.value());
    for (auto part :
         {std::span<const std::byte>(prefix), head, body, std::span<const std::byte>(trailer)}) {
        auto written = appendRaw(part);
        if (!written) {
            return tl::unexpected<Error>(written.error());
        }
    }

    ++sequence_;
    return span;
}

Result<void> Writer::addDirectory(std::string_view path, const EntryAttributes& attributes) {
    auto attributesValid = checkAttributes(attributes);
    if (!attributesValid) {
        return attributesValid;
    }

    auto entry = beginEntry(path, EntryKind::Directory);
    if (!entry) {
        return tl::unexpected<Error>(entry.error());
    }
    (*entry)->mtimeNanoseconds = attributes.mtimeNanoseconds;
    (*entry)->mode = attributes.mode;
    (*entry)->uid = attributes.uid;
    (*entry)->gid = attributes.gid;
    return {};
}

Result<void> Writer::addSymlink(
    std::string_view path,
    std::string_view target,
    const EntryAttributes& attributes
) {
    if (target.empty() || target.size() > options_.limits.maxPathBytes ||
        target.find('\0') != std::string_view::npos) {
        return fail(ErrorKind::UnsafePath, "symlink target empty, too long or containing NUL");
    }

    auto entry = beginEntry(path, EntryKind::Symlink);
    if (!entry) {
        return tl::unexpected<Error>(entry.error());
    }
    std::size_t position = entries_.size() - 1;

    auto name = storeName(target);
    entries_[position].targetOffset = name.offset;
    entries_[position].targetSize = name.size;
    entries_[position].mtimeNanoseconds = attributes.mtimeNanoseconds;
    return {};
}

Result<void> Writer::addHardLink(std::string_view path, std::string_view target) {
    auto valid = validateEntryPath(target, options_.limits, scratch_);
    if (!valid) {
        return valid;
    }

    auto entry = beginEntry(path, EntryKind::HardLink);
    if (!entry) {
        return tl::unexpected<Error>(entry.error());
    }
    std::size_t position = entries_.size() - 1;

    auto name = storeName(target);
    entries_[position].targetOffset = name.offset;
    entries_[position].targetSize = name.size;
    return {};
}

Result<void> Writer::sortEntries() {
    std::ranges::sort(entries_, [this](const PendingEntry& left, const PendingEntry& right) {
        return nameAt(left.pathOffset, left.pathSize) < nameAt(right.pathOffset, right.pathSize);
    });

    auto duplicate = std::ranges::adjacent_find(
        entries_,
        [this](const PendingEntry& left, const PendingEntry& right) {
            return nameAt(left.pathOffset, left.pathSize) ==
                nameAt(right.pathOffset, right.pathSize);
        }
    );
    if (duplicate != entries_.end()) {
        return poison(Error{.kind = ErrorKind::Malformed, .what = "duplicate path in archive"});
    }
    return {};
}

Result<void> Writer::resolveHardLinks() {
    auto find = [this](std::string_view path) -> std::size_t {
        auto found =
            std::ranges::lower_bound(entries_, path, {}, [this](const PendingEntry& entry) {
                return nameAt(entry.pathOffset, entry.pathSize);
            });
        if (found == entries_.end() || nameAt(found->pathOffset, found->pathSize) != path) {
            return entries_.size();
        }
        return static_cast<std::size_t>(found - entries_.begin());
    };

    constexpr std::size_t unknown = std::numeric_limits<std::size_t>::max();
    std::vector<std::size_t> direct(entries_.size(), unknown);
    for (std::size_t index = 0; index < entries_.size(); ++index) {
        if (entries_[index].kind != EntryKind::HardLink) {
            continue;
        }
        direct[index] = find(nameAt(entries_[index].targetOffset, entries_[index].targetSize));
    }

    auto failLink = [this]() -> Result<void> {
        return poison(
            Error{.kind = ErrorKind::Malformed, .what = "hard link target is not a regular entry"}
        );
    };

    std::vector<std::size_t> rootOf(entries_.size(), unknown);
    std::vector<std::uint8_t> state(entries_.size(), 0);
    std::vector<std::size_t> stack;
    for (std::size_t index = 0; index < entries_.size(); ++index) {
        if (entries_[index].kind != EntryKind::HardLink) {
            continue;
        }
        // NOTE: follow hardlink chains to the ultimate regular target so a link
        // NOTE: may be added before its target; cycles and dangling targets fail.
        std::size_t cursor = index;
        stack.clear();
        std::size_t root = unknown;
        while (true) {
            if (entries_[cursor].kind == EntryKind::Regular) {
                root = cursor;
                break;
            }
            if (entries_[cursor].kind != EntryKind::HardLink) {
                return failLink();
            }
            if (rootOf[cursor] != unknown) {
                root = rootOf[cursor];
                break;
            }
            if (state[cursor] != 0) {
                return failLink();
            }
            state[cursor] = 1;
            stack.push_back(cursor);
            std::size_t target = direct[cursor];
            if (target >= entries_.size()) {
                return failLink();
            }
            cursor = target;
        }
        for (std::size_t member : stack) {
            rootOf[member] = root;
            state[member] = 2;
        }
    }

    std::vector<std::size_t> groupRoot(entries_.size());
    std::vector<std::size_t> groupFirst(entries_.size());
    for (std::size_t index = 0; index < entries_.size(); ++index) {
        groupRoot[index] = index;
        groupFirst[index] = index;
    }

    for (std::size_t index = 0; index < entries_.size(); ++index) {
        if (entries_[index].kind != EntryKind::HardLink) {
            continue;
        }
        std::size_t target = rootOf[index];
        groupRoot[index] = target;
        groupFirst[target] = std::min(groupFirst[target], index);
    }

    for (std::size_t index = 0; index < entries_.size(); ++index) {
        std::size_t root = groupRoot[index];
        std::size_t first = groupFirst[root];
        if (index != root && entries_[index].kind == EntryKind::HardLink) {
            entries_[index].targetOffset = entries_[first].pathOffset;
            entries_[index].targetSize = entries_[first].pathSize;
        }
        if (index != root || first == root) {
            continue;
        }

        PendingEntry& owner = entries_[first];
        PendingEntry& former = entries_[root];
        owner.kind = EntryKind::Regular;
        owner.targetOffset = 0;
        owner.targetSize = 0;
        owner.length = former.length;
        owner.firstChunk = former.firstChunk;
        owner.chunkCount = former.chunkCount;
        owner.mtimeNanoseconds = former.mtimeNanoseconds;
        owner.mode = former.mode;
        owner.uid = former.uid;
        owner.gid = former.gid;

        former.kind = EntryKind::HardLink;
        former.length = 0;
        former.chunkCount = 0;
        former.mtimeNanoseconds.reset();
        former.mode.reset();
        former.uid.reset();
        former.gid.reset();
        former.targetOffset = owner.pathOffset;
        former.targetSize = owner.pathSize;
    }
    return {};
}

WriterMetadata Writer::describeSelf() const {
    if (inheritedWriter_) {
        return *inheritedWriter_;
    }

    std::uint32_t chunkSize =
        options_.chunkPolicy == ChunkPolicy::Cdc ? options_.cdc.target : options_.chunkSize;
    return describeWriter(
        writerName,
        options_.compression,
        options_.chunkPolicy,
        chunkSize,
        options_.cdc,
        options_.workers
    );
}

namespace {

constexpr std::uint32_t maxWriterDeltaDepth = 16;

bool sameEntry(
    const Manifest& left,
    const ManifestEntry& first,
    const Manifest& right,
    const ManifestEntry& second
) {
    if (first.kind != second.kind || first.length != second.length ||
        first.mtimeNanoseconds != second.mtimeNanoseconds || first.mode != second.mode ||
        first.uid != second.uid || first.gid != second.gid || first.target != second.target) {
        return false;
    }
    return std::ranges::equal(left.chunksOf(first), right.chunksOf(second));
}

}

Result<bool> Writer::diffAgainstParent(const Manifest& current, Manifest& delta) {
    if (!parent_ || encrypted_) {
        return false;
    }

    const Manifest& previous = parent_->manifest();
    const auto& before = previous.entries;
    const auto& after = current.entries;
    delta.delta = true;
    auto keep = [&](const ManifestEntry& source) {
        ManifestEntry entry = source;
        entry.firstChunk = static_cast<std::uint32_t>(delta.chunks.size());
        auto keys = current.chunksOf(source);
        delta.chunks.insert(delta.chunks.end(), keys.begin(), keys.end());
        delta.entries.push_back(entry);
    };

    std::size_t left = 0;
    std::size_t right = 0;
    while (left < before.size() || right < after.size()) {
        if (right == after.size() ||
            (left < before.size() && before[left].path < after[right].path)) {
            delta.removed.push_back(before[left++].path);
            continue;
        }
        if (left < before.size() && before[left].path == after[right].path) {
            if (!sameEntry(previous, before[left], current, after[right])) {
                keep(after[right]);
            }
            ++left;
            ++right;
            continue;
        }
        keep(after[right++]);
    }

    bool nothingNew = delta.entries.empty() && delta.removed.empty() &&
        index_.size() == previousIndexSize_ && previous.comment == options_.comment;
    unchangedContent_ = nothingNew;

    std::size_t touched = delta.entries.size() + delta.removed.size();
    bool small = touched <= after.size() / 2;
    return small && parent_->deltaDepth() < maxWriterDeltaDepth;
}

Result<void> Writer::encodeManifestPayload() {
    Manifest manifest;
    manifest.entries.reserve(entries_.size());
    for (const auto& pending : entries_) {
        ManifestEntry& entry = manifest.entries.emplace_back();
        entry.path = nameAt(pending.pathOffset, pending.pathSize);
        entry.target = nameAt(pending.targetOffset, pending.targetSize);
        entry.length = pending.length;
        entry.mtimeNanoseconds = pending.mtimeNanoseconds;
        entry.mode = pending.mode;
        entry.uid = pending.uid;
        entry.gid = pending.gid;
        entry.firstChunk = pending.firstChunk;
        entry.chunkCount = pending.chunkCount;
        entry.kind = pending.kind;
    }
    manifest.chunks = std::move(chunks_);
    if (encrypted_) {
        manifest.objectIds = std::move(objectIds_);
    }
    manifest.comment = options_.comment;
    manifest.writer = describeSelf();

    delta_ = false;
    unchangedContent_ = false;
    Result<void> encoded;
    Manifest delta;
    auto diffed = diffAgainstParent(manifest, delta);
    if (!diffed) {
        return tl::unexpected<Error>(poison(diffed.error()).error());
    }
    if (*diffed) {
        delta.comment = manifest.comment;
        delta.writer = manifest.writer;
        encoded = encodeManifest(delta, payload_);
        delta_ = true;
    } else {
        encoded = encodeManifest(manifest, payload_);
    }
    chunks_ = std::move(manifest.chunks);
    if (encrypted_) {
        objectIds_ = std::move(manifest.objectIds);
    }
    if (!encoded) {
        return tl::unexpected<Error>(poison(encoded.error()).error());
    }
    return {};
}

Result<Writer::RecordSpan> Writer::writeManifest(Blake3Digest& digest) {
    if (!encrypted_) {
        Manifest decoded;
        auto valid = decodeManifest(payload_, 0, options_.limits, decoded);
        if (!valid) {
            return tl::unexpected<Error>(poison(valid.error()).error());
        }

        digest = Blake3::of(HashDomain::Manifest, payload_);
        return writeRecord(RecordType::Manifest, payload_, {});
    }

    std::vector<std::byte> plain(payload_.begin(), payload_.end());
    auto nonce = makeRecordNonce();
    if (!nonce) {
        return tl::unexpected<Error>(poison(nonce.error()).error());
    }
    auto aad = manifestAad(archiveIdSpan(archiveId_), epoch_);
    auto sealed = crypto::seal(dataKey_.bytes(), *nonce, plain, aad);
    if (!sealed) {
        return tl::unexpected<Error>(poison(sealed.error()).error());
    }
    payload_.clear();
    payload_.insert(payload_.end(), nonce->begin(), nonce->end());
    payload_.insert(payload_.end(), sealed->begin(), sealed->end());
    digest = Blake3::of(HashDomain::Manifest, payload_);
    return writeRecord(RecordType::Manifest, payload_, {}, CodecId::Raw, 0, encryptedRecordFlag);
}

Result<Writer::RecordSpan> Writer::writeIndex(Blake3Digest& digest) {
    std::vector<IndexEntry> sorted;
    if (delta_) {
        sorted.assign(
            index_.begin() + static_cast<std::ptrdiff_t>(previousIndexSize_),
            index_.end()
        );
    } else {
        sorted = index_;
    }
    std::ranges::sort(sorted, {}, &IndexEntry::key);

    auto encoded = encodeIndex(sorted, payload_, delta_);
    if (!encoded) {
        return tl::unexpected<Error>(poison(encoded.error()).error());
    }

    if (!encrypted_) {
        digest = Blake3::of(HashDomain::Index, payload_);
        return writeRecord(RecordType::Index, payload_, {});
    }
    std::vector<std::byte> plain(payload_.begin(), payload_.end());
    auto nonce = makeRecordNonce();
    if (!nonce) {
        return tl::unexpected<Error>(poison(nonce.error()).error());
    }
    auto aad = indexAad(archiveIdSpan(archiveId_), epoch_);
    auto sealed = crypto::seal(dataKey_.bytes(), *nonce, plain, aad);
    if (!sealed) {
        return tl::unexpected<Error>(poison(sealed.error()).error());
    }
    payload_.clear();
    payload_.insert(payload_.end(), nonce->begin(), nonce->end());
    payload_.insert(payload_.end(), sealed->begin(), sealed->end());
    digest = Blake3::of(HashDomain::Index, payload_);
    return writeRecord(RecordType::Index, payload_, {}, CodecId::Raw, 0, encryptedRecordFlag);
}

Result<void> Writer::addSignSeed(crypto::SecretBytes seed) {
    auto usable = check();
    if (!usable) {
        return usable;
    }
    if (seed.size() != crypto::signSeedSize) {
        return fail(ErrorKind::Malformed, "signing seed must hold 32 bytes", seed.size());
    }
    if (signSeeds_.size() >= maxSignaturesPerCommit) {
        return fail(ErrorKind::LimitExceeded, "too many signing keys", signSeeds_.size());
    }
    signSeeds_.push_back(std::move(seed));
    return {};
}

Result<void> Writer::writeSignatures(
    const Blake3Digest& commitDigest,
    std::uint64_t generation,
    std::uint64_t epoch
) {
    if (signSeeds_.size() > maxSignaturesPerCommit) {
        return fail(ErrorKind::LimitExceeded, "too many signing keys", signSeeds_.size());
    }
    std::span<const std::byte, 16> id(archiveId_.data(), 16);
    std::span<const std::byte, 32> digest(commitDigest.data(), 32);
    for (const auto& seed : signSeeds_) {
        if (seed.size() != crypto::signSeedSize) {
            return fail(ErrorKind::Malformed, "signing seed must hold 32 bytes", seed.size());
        }
        auto made = makeSignature(seed.bytes(), id, generation, epoch, digest);
        if (!made) {
            return tl::unexpected<Error>(made.error());
        }
        std::vector<std::byte> payload;
        if (auto encoded = encodeSignature(*made, payload); !encoded) {
            return encoded;
        }
        auto record = writeRecord(
            RecordType::Extension,
            payload,
            {},
            CodecId::Raw,
            0,
            encrypted_ ? encryptedRecordFlag : 0
        );
        if (!record) {
            return tl::unexpected<Error>(record.error());
        }
    }
    return {};
}

bool Writer::isUnchanged() const {
    if (generation_ == 1 || encrypted_ || !signSeeds_.empty()) {
        return false;
    }
    return unchangedContent_;
}

Result<WriteSummary> Writer::finish() {
    auto usable = check();
    if (!usable) {
        return tl::unexpected<Error>(usable.error());
    }
    if (openFile_) {
        return fail(ErrorKind::Malformed, "file entry is still open");
    }
    auto drained = pump(true);
    if (!drained) {
        return tl::unexpected<Error>(drained.error());
    }

    auto sorted = sortEntries();
    if (!sorted) {
        return tl::unexpected<Error>(sorted.error());
    }
    auto linked = resolveHardLinks();
    if (!linked) {
        return tl::unexpected<Error>(linked.error());
    }

    Commit commit;
    commit.generation = generation_;
    commit.previous = previousCommit_;
    commit.previousFooterOffset = previousFooterOffset_;
    if (options_.parity.enabled) {
        commit.requiredFeatures |= parityCommitFeature;
    }
    if (encrypted_) {
        commit.requiredFeatures |= encryptedCommitFeature;
        commit.epoch = epoch_;
    }
    auto encodedManifest = encodeManifestPayload();
    if (!encodedManifest) {
        return tl::unexpected<Error>(encodedManifest.error());
    }
    if (delta_) {
        commit.requiredFeatures |= deltaCommitFeature;
    }
    if (isUnchanged()) {
        finished_ = true;
        return WriteSummary{
            .entries = entries_.size(),
            .dataRecords = index_.size(),
            .chunkReferences = chunks_.size(),
            .contentBytes = contentBytes_,
            .archiveSize = position_,
            .unchanged = true,
        };
    }
    auto manifest = writeManifest(commit.manifest.digest);
    if (!manifest) {
        return tl::unexpected<Error>(manifest.error());
    }
    commit.manifest.offset = manifest->offset;
    commit.manifest.length = manifest->length;

    auto index = writeIndex(commit.index.digest);
    if (!index) {
        return tl::unexpected<Error>(index.error());
    }
    commit.index.offset = index->offset;
    commit.index.length = index->length;

    auto encoded = encodeCommit(commit, payload_);
    if (!encoded) {
        return tl::unexpected<Error>(poison(encoded.error()).error());
    }
    if (!encrypted_) {
        auto commitDigest = Blake3::of(HashDomain::Commit, payload_);
        auto record = writeRecord(RecordType::Commit, payload_, {});
        if (!record) {
            return tl::unexpected<Error>(record.error());
        }
        if (auto signed_ = writeSignatures(commitDigest, commit.generation, commit.epoch);
            !signed_) {
            return tl::unexpected<Error>(poison(signed_.error()).error());
        }
        ParityDescriptor parity;
        if (options_.parity.enabled) {
            auto emitted = emitParity(*manifest, *index, *record);
            if (!emitted) {
                return tl::unexpected<Error>(emitted.error());
            }
            parity = *emitted;
        }
        auto flushed = flushOutput();
        if (!flushed) {
            return tl::unexpected<Error>(flushed.error());
        }

        if (options_.durable) {
            auto synced = file_.sync();
            if (!synced) {
                return tl::unexpected<Error>(poison(synced.error()).error());
            }
        }

        Footer footer;
        footer.commitOffset = record->offset;
        footer.commitLength = record->length;
        footer.generation = commit.generation;
        footer.commitDigest = commitDigest;
        footer.parity = parity;
        auto written = appendRaw(encodeFooter(footer));
        if (!written) {
            return tl::unexpected<Error>(written.error());
        }
        flushed = flushOutput();
        if (!flushed) {
            return tl::unexpected<Error>(flushed.error());
        }

        if (options_.durable) {
            auto synced = file_.sync();
            if (!synced) {
                return tl::unexpected<Error>(poison(synced.error()).error());
            }
        }

        finished_ = true;
        return WriteSummary{
            .entries = entries_.size(),
            .dataRecords = index_.size(),
            .chunkReferences = chunks_.size(),
            .contentBytes = contentBytes_,
            .archiveSize = position_,
        };
    }

    std::vector<std::byte> commitPlain(payload_.begin(), payload_.end());
    auto commitNonce = makeRecordNonce();
    if (!commitNonce) {
        return tl::unexpected<Error>(poison(commitNonce.error()).error());
    }
    auto commitAadBytes = commitAad(archiveIdSpan(archiveId_), epoch_);
    auto commitSealed = crypto::seal(dataKey_.bytes(), *commitNonce, commitPlain, commitAadBytes);
    if (!commitSealed) {
        return tl::unexpected<Error>(poison(commitSealed.error()).error());
    }
    payload_.clear();
    payload_.insert(payload_.end(), commitNonce->begin(), commitNonce->end());
    payload_.insert(payload_.end(), commitSealed->begin(), commitSealed->end());
    auto commitDigest = Blake3::of(HashDomain::Commit, payload_);
    auto commitRecord =
        writeRecord(RecordType::Commit, payload_, {}, CodecId::Raw, 0, encryptedRecordFlag);
    if (!commitRecord) {
        return tl::unexpected<Error>(commitRecord.error());
    }
    if (auto signed_ = writeSignatures(commitDigest, commit.generation, commit.epoch); !signed_) {
        return tl::unexpected<Error>(poison(signed_.error()).error());
    }
    ParityDescriptor parity;
    if (options_.parity.enabled) {
        auto emitted = emitParity(*manifest, *index, *commitRecord);
        if (!emitted) {
            return tl::unexpected<Error>(emitted.error());
        }
        parity = *emitted;
    }
    auto flushed = flushOutput();
    if (!flushed) {
        return tl::unexpected<Error>(flushed.error());
    }

    if (options_.durable) {
        auto synced = file_.sync();
        if (!synced) {
            return tl::unexpected<Error>(poison(synced.error()).error());
        }
    }

    Footer footer;
    footer.commitOffset = commitRecord->offset;
    footer.commitLength = commitRecord->length;
    footer.generation = commit.generation;
    footer.commitDigest = commitDigest;
    footer.parity = parity;
    auto written = appendRaw(encodeFooter(footer));
    if (!written) {
        return tl::unexpected<Error>(written.error());
    }
    flushed = flushOutput();
    if (!flushed) {
        return tl::unexpected<Error>(flushed.error());
    }

    if (options_.durable) {
        auto synced = file_.sync();
        if (!synced) {
            return tl::unexpected<Error>(poison(synced.error()).error());
        }
    }

    finished_ = true;
    return WriteSummary{
        .entries = entries_.size(),
        .dataRecords = index_.size(),
        .chunkReferences = chunks_.size(),
        .contentBytes = contentBytes_,
        .archiveSize = position_,
    };
}

}
