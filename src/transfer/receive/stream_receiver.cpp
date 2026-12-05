#include "transfer/receive/stream_receiver.hpp"

namespace bale::transfer {

Result<StreamReceiver>
StreamReceiver::open(const std::filesystem::path& destination, const ExtractPolicy& policy) {
    auto writer = EntryWriter::open(destination, policy);
    if (!writer) {
        return tl::unexpected<Error>(writer.error());
    }
    return StreamReceiver(std::move(*writer), policy.limits);
}

Result<void> StreamReceiver::accept(std::span<const std::byte> record) {
    if (failed_) {
        return fail(ErrorKind::Unsupported, "stream receive already failed");
    }
    auto applied = apply(record);
    failed_ = !applied;
    return applied;
}

Result<void> StreamReceiver::acceptChunk(std::span<const std::byte> payload) {
    if (failed_) {
        return fail(ErrorKind::Unsupported, "stream receive already failed");
    }
    auto applied = applyChunk(payload);
    failed_ = !applied;
    return applied;
}

Result<void> StreamReceiver::apply(std::span<const std::byte> record) {
    if (expected_) {
        return fail(ErrorKind::Malformed, "stream record before the announced chunk data");
    }
    auto parsed = reader_.accept(record);
    if (!parsed) {
        return tl::unexpected<Error>(parsed.error());
    }

    switch (parsed->kind) {
    case RecordKind::Start:
        return {};
    case RecordKind::Entry:
        return writer_.begin(parsed->entry);
    case RecordKind::Chunk:
        expected_ = parsed->chunk;
        return {};
    case RecordKind::FileEnd:
        return writer_.end();
    case RecordKind::End:
        return writer_.finish();
    }
    return fail(ErrorKind::Unsupported, "unknown stream record type");
}

Result<void> StreamReceiver::applyChunk(std::span<const std::byte> payload) {
    auto chunk = decodeChunkPayload(payload);
    if (!chunk) {
        return tl::unexpected<Error>(chunk.error());
    }
    if (!expected_ || chunk->key != *expected_) {
        return fail(ErrorKind::Malformed, "chunk data was not announced by the stream");
    }

    auto plain = unpacker_.unpack(*chunk);
    if (!plain) {
        return tl::unexpected<Error>(plain.error());
    }
    expected_.reset();
    return writer_.write(*plain);
}

}
