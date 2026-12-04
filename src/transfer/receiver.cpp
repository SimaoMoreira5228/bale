#include "transfer/receiver.hpp"

#include <utility>

namespace bale::transfer {

struct Receiver::Commit {
    explicit Commit(EntryWriter opened) : writer(std::move(opened)) {
    }

    EntryWriter writer;
    std::optional<File> existing;
    std::vector<std::byte> buffer;
    std::uint64_t offset = 0;
    std::size_t entry = 0;
    std::uint32_t chunk = 0;
    bool open = false;
};

Receiver::Receiver(Manifest manifest, ChunkStore store) :
    manifest_(std::move(manifest)), store_(std::move(store)) {
    for (const auto& key : store_.catalog().keys()) {
        chunkBytes_ += key.length;
    }
}

Receiver::Receiver(Receiver&&) noexcept = default;

Receiver::~Receiver() = default;

Result<Receiver> Receiver::open(const std::filesystem::path& stateDirectory, Manifest manifest) {
    auto store = ChunkStore::open(stateDirectory, manifest);
    if (!store) {
        return tl::unexpected<Error>(store.error());
    }
    return Receiver(std::move(manifest), std::move(*store));
}

Result<void> Receiver::checkUsable() const {
    if (closed_) {
        return fail(ErrorKind::Unsupported, "receive state has been removed");
    }
    if (!store_.resumed()) {
        return fail(ErrorKind::Unsupported, "stored chunks are not verified yet");
    }
    return {};
}

Result<bool> Receiver::resume() {
    if (closed_) {
        return fail(ErrorKind::Unsupported, "receive state has been removed");
    }
    return store_.resume();
}

ReceiveProgress Receiver::progress() const {
    std::uint64_t chunks = store_.catalog().keys().size();
    return ReceiveProgress{
        .entries = manifest_.totals().entries,
        .totalBytes = manifest_.totals().bytes,
        .chunks = chunks,
        .chunkBytes = chunkBytes_,
        .missingChunks = chunks - store_.heldChunks(),
        .missingBytes = chunkBytes_ - store_.heldBytes(),
    };
}

Result<std::vector<std::byte>> Receiver::want() const {
    auto usable = checkUsable();
    if (!usable) {
        return tl::unexpected<Error>(usable.error());
    }

    std::vector<bool> wanted(store_.catalog().keys().size());
    for (std::uint32_t index = 0; index < wanted.size(); ++index) {
        wanted[index] = !store_.holds(index);
    }
    return encodeWant(manifest_.digest(), wanted);
}

Result<ChunkOutcome> Receiver::accept(std::span<const std::byte> payload) {
    auto usable = checkUsable();
    if (!usable) {
        return tl::unexpected<Error>(usable.error());
    }

    auto chunk = decodeChunkPayload(payload);
    if (!chunk) {
        return tl::unexpected<Error>(chunk.error());
    }
    auto index = store_.catalog().find(chunk->key);
    if (!index) {
        return fail(ErrorKind::Malformed, "chunk is not part of the manifest");
    }
    if (store_.holds(*index)) {
        return ChunkOutcome::AlreadyHeld;
    }

    auto plain = unpacker_.unpack(*chunk);
    if (!plain) {
        return tl::unexpected<Error>(plain.error());
    }
    auto stored = store_.put(*index, *chunk);
    if (!stored) {
        return tl::unexpected<Error>(stored.error());
    }
    return ChunkOutcome::Stored;
}

Result<void>
Receiver::beginCommit(const std::filesystem::path& destination, const ExtractPolicy& policy) {
    auto usable = checkUsable();
    if (!usable) {
        return usable;
    }
    if (store_.heldChunks() != store_.catalog().keys().size()) {
        return fail(ErrorKind::Truncated, "chunks are still missing");
    }

    seed_.reset();
    commit_.reset();
    written_ = {};
    auto writer = EntryWriter::open(destination, policy);
    if (!writer) {
        return tl::unexpected<Error>(writer.error());
    }
    commit_ = std::make_unique<Commit>(std::move(*writer));
    return {};
}

Result<bool> Receiver::commitStep() {
    if (!commit_) {
        return fail(ErrorKind::Unsupported, "no commit is in progress");
    }

    auto finished = advanceCommit();
    written_ = commit_->writer.progress();
    if (!finished || *finished) {
        commit_.reset();
    }
    return finished;
}

Result<bool> Receiver::advanceCommit() {
    Commit& commit = *commit_;
    auto entries = manifest_.entries();
    if (commit.entry == entries.size()) {
        auto finished = commit.writer.finish();
        if (finished) {
            finished = store_.remove();
        }
        if (!finished) {
            return tl::unexpected<Error>(finished.error());
        }
        closed_ = true;
        return true;
    }

    const ManifestEntry& entry = entries[commit.entry];
    if (commit.existing) {
        return compareExisting(entry);
    }
    if (!commit.open) {
        auto kept = commit.writer.keepExistingLink(entry);
        if (!kept) {
            return tl::unexpected<Error>(kept.error());
        }
        if (*kept) {
            ++commit.entry;
            return false;
        }

        auto existing = commit.writer.openExisting(entry);
        if (!existing) {
            return tl::unexpected<Error>(existing.error());
        }
        if (*existing) {
            commit.existing = std::move(*existing);
            commit.offset = 0;
            commit.chunk = 0;
            return compareExisting(entry);
        }

        auto begun = commit.writer.begin(entry);
        if (!begun) {
            return tl::unexpected<Error>(begun.error());
        }
        commit.open = true;
        commit.chunk = 0;
    }

    if (commit.writer.needsData() && commit.chunk < entry.chunkCount) {
        auto written = writeChunk(manifest_.chunksOf(entry)[commit.chunk]);
        if (!written) {
            return tl::unexpected<Error>(written.error());
        }
        ++commit.chunk;
        if (commit.chunk < entry.chunkCount) {
            return false;
        }
    }

    auto ended = commit.writer.end();
    if (!ended) {
        return tl::unexpected<Error>(ended.error());
    }
    commit.open = false;
    ++commit.entry;
    return false;
}

Result<bool> Receiver::compareExisting(const ManifestEntry& entry) {
    Commit& commit = *commit_;
    if (commit.chunk < entry.chunkCount) {
        const ChunkKey& key = manifest_.chunksOf(entry)[commit.chunk];
        commit.buffer.resize(static_cast<std::size_t>(key.length));
        auto read = commit.existing->readExactAt(commit.offset, commit.buffer);
        if (!read) {
            return tl::unexpected<Error>(read.error());
        }
        if (archive::chunkKeyOf(commit.buffer) != key) {
            return fail(ErrorKind::AlreadyExists, "target already exists with other content");
        }
        commit.offset += key.length;
        ++commit.chunk;
        if (commit.chunk < entry.chunkCount) {
            return false;
        }
    }

    commit.existing.reset();
    commit.writer.countUnchanged();
    ++commit.entry;
    return false;
}

Result<void> Receiver::beginSeed(std::span<const std::filesystem::path> sources) {
    auto usable = checkUsable();
    if (!usable) {
        return usable;
    }
    if (commit_) {
        return fail(ErrorKind::Unsupported, "a commit is in progress");
    }
    seeded_ = {};
    seed_ = std::make_unique<SeedScan>(sources, manifest_.chunking());
    return {};
}

Result<bool> Receiver::seedStep() {
    if (!seed_) {
        return fail(ErrorKind::Unsupported, "no seeding is in progress");
    }

    auto finished = seed_->step(store_);
    seeded_ = seed_->progress();
    if (!finished || *finished) {
        seed_.reset();
    }
    return finished;
}

Result<void> Receiver::writeChunk(const ChunkKey& key) {
    auto index = store_.catalog().find(key);
    if (!index) {
        return fail(ErrorKind::Malformed, "chunk is not part of the manifest");
    }
    auto stored = store_.read(*index);
    if (!stored) {
        return tl::unexpected<Error>(stored.error());
    }

    // SECURITY: the state file may have changed since it was written or resumed.
    auto plain = unpacker_.unpack(*stored);
    if (!plain) {
        store_.drop(*index);
        return fail(ErrorKind::Integrity, "stored chunk is corrupt and must be received again");
    }
    return commit_->writer.write(*plain);
}

Result<void> Receiver::discard() {
    if (closed_) {
        return {};
    }
    seed_.reset();
    commit_.reset();
    auto removed = store_.remove();
    if (removed) {
        closed_ = true;
    }
    return removed;
}

}
