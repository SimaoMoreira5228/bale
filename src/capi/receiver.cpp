#include "capi/boundary.hpp"

#include "transfer/receiver.hpp"

#include <vector>

using namespace bale;
using namespace bale::capi;

struct bale_receiver {
    explicit bale_receiver(transfer::Receiver opened) : receiver(std::move(opened)) {
    }

    transfer::Receiver receiver;
    std::vector<std::byte> want;
    bool broken = false;
};

bale_status bale_receiver_open(
    const char* state_directory,
    const uint8_t* manifest,
    size_t manifest_size,
    const bale_limits* limits,
    bale_receiver** receiver,
    bale_error* error
) {
    return guard(error, [&] {
        if (manifest == nullptr || receiver == nullptr) {
            return invalidArgument(error, "manifest or receiver is null");
        }
        auto directory = pathFrom(state_directory);
        if (!directory) {
            return report(error, directory.error());
        }

        auto bytes = spanOf(manifest, manifest_size);
        auto decoded = transfer::Manifest::decode({bytes.begin(), bytes.end()}, limitsFrom(limits));
        if (!decoded) {
            return report(error, decoded.error());
        }
        auto opened = transfer::Receiver::open(*directory, std::move(*decoded));
        if (!opened) {
            return report(error, opened.error());
        }
        *receiver = new bale_receiver(std::move(*opened));
        return BALE_OK;
    });
}

bale_status bale_receiver_resume(bale_receiver* receiver, bool* done, bale_error* error) {
    return guardHandle(receiver, error, [&] {
        if (done == nullptr) {
            return invalidArgument(error, "done is null");
        }
        auto resumed = receiver->receiver.resume();
        if (!resumed) {
            return report(error, resumed.error());
        }
        *done = *resumed;
        return BALE_OK;
    });
}

bale_receive_progress bale_receiver_get_progress(const bale_receiver* receiver) {
    if (receiver == nullptr) {
        return {};
    }
    auto progress = receiver->receiver.progress();
    return {
        progress.entries,
        progress.totalBytes,
        progress.chunks,
        progress.chunkBytes,
        progress.missingChunks,
        progress.missingBytes,
    };
}

bale_status bale_receiver_want(bale_receiver* receiver, bale_bytes* want, bale_error* error) {
    return guardHandle(receiver, error, [&] {
        if (want == nullptr) {
            return invalidArgument(error, "want is null");
        }
        auto encoded = receiver->receiver.want();
        if (!encoded) {
            return report(error, encoded.error());
        }
        receiver->want = std::move(*encoded);
        *want = bytesOf(receiver->want);
        return BALE_OK;
    });
}

bale_status bale_receiver_accept(
    bale_receiver* receiver,
    const uint8_t* message,
    size_t message_size,
    bale_chunk_outcome* outcome,
    bale_error* error
) {
    return guardHandle(receiver, error, [&] {
        if (message == nullptr) {
            return invalidArgument(error, "message is null");
        }
        auto accepted = receiver->receiver.accept(spanOf(message, message_size));
        if (!accepted) {
            return report(error, accepted.error());
        }
        if (outcome != nullptr) {
            *outcome = *accepted == transfer::ChunkOutcome::Stored ? BALE_CHUNK_STORED
                                                                   : BALE_CHUNK_ALREADY_HELD;
        }
        return BALE_OK;
    });
}

bale_status bale_receiver_commit_start(
    bale_receiver* receiver,
    const char* destination,
    const bale_extract_policy* policy,
    bale_error* error
) {
    return guardHandle(receiver, error, [&] {
        auto path = pathFrom(destination);
        if (!path) {
            return report(error, path.error());
        }
        auto chosen = policyFrom(policy);
        if (!chosen) {
            return report(error, chosen.error());
        }
        auto begun = receiver->receiver.beginCommit(*path, *chosen);
        if (!begun) {
            return report(error, begun.error());
        }
        return BALE_OK;
    });
}

bale_status bale_receiver_commit_step(bale_receiver* receiver, bool* done, bale_error* error) {
    return guardHandle(receiver, error, [&] {
        if (done == nullptr) {
            return invalidArgument(error, "done is null");
        }
        auto stepped = receiver->receiver.commitStep();
        if (!stepped) {
            return report(error, stepped.error());
        }
        *done = *stepped;
        return BALE_OK;
    });
}

bale_write_progress bale_receiver_get_commit_progress(const bale_receiver* receiver) {
    if (receiver == nullptr) {
        return {};
    }
    const auto& progress = receiver->receiver.commitProgress();
    return {progress.extracted, progress.skipped, progress.filtered, progress.bytes};
}

bale_status bale_receiver_discard(bale_receiver* receiver, bale_error* error) {
    return guardHandle(receiver, error, [&] {
        auto discarded = receiver->receiver.discard();
        if (!discarded) {
            return report(error, discarded.error());
        }
        return BALE_OK;
    });
}

void bale_receiver_destroy(bale_receiver* receiver) {
    delete receiver;
}
