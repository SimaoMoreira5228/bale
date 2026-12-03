#include "capi/boundary.hpp"

#include "transfer/stream.hpp"
#include "transfer/stream_receiver.hpp"

#include <optional>
#include <vector>

using namespace bale;
using namespace bale::capi;

struct bale_stream_writer {
    explicit bale_stream_writer(transfer::StreamWriter created) : writer(std::move(created)) {
    }

    transfer::StreamWriter writer;
    std::vector<std::byte> header;
    bool broken = false;
};

struct bale_stream_receiver {
    explicit bale_stream_receiver(transfer::StreamReceiver opened) : receiver(std::move(opened)) {
    }

    transfer::StreamReceiver receiver;
    bool broken = false;
};

namespace {

using Record = Result<std::span<const std::byte>>;
using Chunk = Result<std::optional<transfer::StreamedChunk>>;

bale_status giveRecord(const Record& record, bale_bytes* out, bale_error* error) {
    if (!record) {
        return report(error, record.error());
    }
    *out = bytesOf(*record);
    return BALE_OK;
}

bale_status giveChunk(
    bale_stream_writer& writer,
    const Chunk& chunk,
    bale_stream_chunk* out,
    bale_error* error
) {
    if (!chunk) {
        return report(error, chunk.error());
    }
    *out = {};
    if (!*chunk) {
        return BALE_OK;
    }

    auto encoded = transfer::encodeChunkHeader((*chunk)->chunk, writer.header);
    if (!encoded) {
        return report(error, encoded.error());
    }
    out->record = bytesOf((*chunk)->record);
    out->chunk = {bytesOf(writer.header), bytesOf((*chunk)->chunk.bytes)};
    return BALE_OK;
}

template <typename Emit>
bale_status
emitRecord(bale_stream_writer* writer, bale_bytes* record, bale_error* error, Emit&& emit) {
    return guardHandle(writer, error, [&] {
        if (record == nullptr) {
            return invalidArgument(error, "record is null");
        }
        return giveRecord(emit(writer->writer), record, error);
    });
}

Result<transfer::ManifestEntry> entryFrom(const bale_entry& entry) {
    if (entry.path == nullptr) {
        return fail(ErrorKind::UnsafePath, "entry path is null");
    }
    if (entry.kind < BALE_ENTRY_FILE || entry.kind > BALE_ENTRY_SYMLINK) {
        return fail(ErrorKind::Unsupported, "unknown entry kind");
    }

    transfer::ManifestEntry result;
    result.path = entry.path;
    if (entry.target != nullptr) {
        result.target = entry.target;
    }
    if (entry.has_mtime) {
        result.mtimeNanoseconds = entry.mtime_nanoseconds;
    }
    if (entry.has_mode) {
        result.mode = entry.mode;
    }
    result.kind = static_cast<transfer::EntryKind>(entry.kind);
    return result;
}

}

bale_status bale_stream_writer_create(
    const bale_transfer_options* options,
    bale_stream_writer** writer,
    bale_error* error
) {
    return guard(error, [&] {
        if (writer == nullptr) {
            return invalidArgument(error, "writer output is null");
        }
        auto chosen = optionsFrom(options);
        if (!chosen) {
            return report(error, chosen.error());
        }

        transfer::StreamOptions stream{
            .chunking = chosen->chunking,
            .compression = chosen->compression,
            .limits = chosen->limits,
        };
        auto created = transfer::StreamWriter::create(stream);
        if (!created) {
            return report(error, created.error());
        }
        *writer = new bale_stream_writer(std::move(*created));
        return BALE_OK;
    });
}

bale_status
bale_stream_writer_start(bale_stream_writer* writer, bale_bytes* record, bale_error* error) {
    return emitRecord(writer, record, error, [](transfer::StreamWriter& stream) {
        return stream.start();
    });
}

bale_status bale_stream_writer_add(
    bale_stream_writer* writer,
    const bale_entry* entry,
    bale_bytes* record,
    bale_error* error
) {
    return guardHandle(writer, error, [&] {
        if (entry == nullptr || record == nullptr) {
            return invalidArgument(error, "entry or record is null");
        }
        auto converted = entryFrom(*entry);
        if (!converted) {
            return report(error, converted.error());
        }
        return giveRecord(writer->writer.addEntry(*converted), record, error);
    });
}

bale_status bale_stream_writer_write(
    bale_stream_writer* writer,
    const uint8_t** data,
    size_t* size,
    bale_stream_chunk* chunk,
    bale_error* error
) {
    return guardHandle(writer, error, [&] {
        if (data == nullptr || size == nullptr || chunk == nullptr ||
            (*data == nullptr && *size != 0)) {
            return invalidArgument(error, "data, size or chunk is null");
        }
        auto rest = spanOf(*data, *size);
        auto written = writer->writer.write(rest);
        *data = reinterpret_cast<const std::uint8_t*>(rest.data());
        *size = rest.size();
        return giveChunk(*writer, written, chunk, error);
    });
}

bale_status
bale_stream_writer_flush(bale_stream_writer* writer, bale_stream_chunk* chunk, bale_error* error) {
    return guardHandle(writer, error, [&] {
        if (chunk == nullptr) {
            return invalidArgument(error, "chunk is null");
        }
        return giveChunk(*writer, writer->writer.flush(), chunk, error);
    });
}

bale_status
bale_stream_writer_end_file(bale_stream_writer* writer, bale_bytes* record, bale_error* error) {
    return emitRecord(writer, record, error, [](transfer::StreamWriter& stream) {
        return stream.endFile();
    });
}

bale_status
bale_stream_writer_finish(bale_stream_writer* writer, bale_bytes* record, bale_error* error) {
    return emitRecord(writer, record, error, [](transfer::StreamWriter& stream) {
        return stream.finish();
    });
}

void bale_stream_writer_destroy(bale_stream_writer* writer) {
    delete writer;
}

bale_status bale_stream_receiver_open(
    const char* destination,
    const bale_extract_policy* policy,
    bale_stream_receiver** receiver,
    bale_error* error
) {
    return guard(error, [&] {
        if (receiver == nullptr) {
            return invalidArgument(error, "receiver output is null");
        }
        auto path = pathFrom(destination);
        if (!path) {
            return report(error, path.error());
        }
        auto chosen = policyFrom(policy);
        if (!chosen) {
            return report(error, chosen.error());
        }
        auto opened = transfer::StreamReceiver::open(*path, *chosen);
        if (!opened) {
            return report(error, opened.error());
        }
        *receiver = new bale_stream_receiver(std::move(*opened));
        return BALE_OK;
    });
}

bale_status bale_stream_receiver_accept(
    bale_stream_receiver* receiver,
    const uint8_t* record,
    size_t record_size,
    bale_error* error
) {
    return guardHandle(receiver, error, [&] {
        if (record == nullptr) {
            return invalidArgument(error, "record is null");
        }
        auto accepted = receiver->receiver.accept(spanOf(record, record_size));
        if (!accepted) {
            return report(error, accepted.error());
        }
        return BALE_OK;
    });
}

bale_status bale_stream_receiver_accept_chunk(
    bale_stream_receiver* receiver,
    const uint8_t* message,
    size_t message_size,
    bale_error* error
) {
    return guardHandle(receiver, error, [&] {
        if (message == nullptr) {
            return invalidArgument(error, "message is null");
        }
        auto accepted = receiver->receiver.acceptChunk(spanOf(message, message_size));
        if (!accepted) {
            return report(error, accepted.error());
        }
        return BALE_OK;
    });
}

bale_stream_status bale_stream_receiver_get_status(const bale_stream_receiver* receiver) {
    if (receiver == nullptr) {
        return {};
    }
    auto totals = receiver->receiver.totals();
    const auto& written = receiver->receiver.progress();
    return {
        {totals.entries, totals.bytes},
        {written.extracted, written.skipped, written.filtered, written.bytes},
        receiver->receiver.awaitingChunk(),
        receiver->receiver.finished(),
    };
}

void bale_stream_receiver_destroy(bale_stream_receiver* receiver) {
    delete receiver;
}
