#include "capi/boundary.hpp"

#include "transfer/receive/receiver.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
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

struct bale_state_list {
    std::vector<transfer::PartialState> states;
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

bale_status bale_receiver_seed_start(
    bale_receiver* receiver,
    const char* const* paths,
    size_t path_count,
    bale_error* error
) {
    return guardHandle(receiver, error, [&] {
        if (paths == nullptr && path_count != 0) {
            return invalidArgument(error, "paths is null");
        }
        std::vector<std::filesystem::path> sources;
        for (const char* text : std::span(paths, path_count)) {
            auto source = pathFrom(text);
            if (!source) {
                return report(error, source.error());
            }
            sources.push_back(std::move(*source));
        }
        auto begun = receiver->receiver.beginSeed(sources);
        if (!begun) {
            return report(error, begun.error());
        }
        return BALE_OK;
    });
}

bale_status bale_receiver_seed_step(bale_receiver* receiver, bool* done, bale_error* error) {
    return guardHandle(receiver, error, [&] {
        if (done == nullptr) {
            return invalidArgument(error, "done is null");
        }
        auto stepped = receiver->receiver.seedStep();
        if (!stepped) {
            return report(error, stepped.error());
        }
        *done = *stepped;
        return BALE_OK;
    });
}

bale_seed_progress bale_receiver_get_seed_progress(const bale_receiver* receiver) {
    if (receiver == nullptr) {
        return {};
    }
    const auto& progress = receiver->receiver.seedProgress();
    return {
        progress.files,
        progress.bytes,
        progress.reusedChunks,
        progress.reusedBytes,
        progress.skipped,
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
    return writeProgressOf(receiver->receiver.commitProgress());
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

bale_status
bale_state_list_open(const char* state_directory, bale_state_list** list, bale_error* error) {
    return guard(error, [&] {
        if (list == nullptr) {
            return invalidArgument(error, "list is null");
        }
        auto directory = pathFrom(state_directory);
        if (!directory) {
            return report(error, directory.error());
        }
        auto states = transfer::listPartialStates(*directory);
        if (!states) {
            return report(error, states.error());
        }
        *list = new bale_state_list{std::move(*states)};
        return BALE_OK;
    });
}

size_t bale_state_list_count(const bale_state_list* list) {
    return list == nullptr ? 0 : list->states.size();
}

bale_state bale_state_list_at(const bale_state_list* list, size_t index) {
    if (list == nullptr || index >= list->states.size()) {
        return {};
    }
    const auto& state = list->states[index];
    return {state.name.c_str(), state.size, state.lastUsedSeconds};
}

void bale_state_list_destroy(bale_state_list* list) {
    delete list;
}

bale_status bale_state_prune(
    const char* state_directory,
    uint64_t minimum_age_seconds,
    bale_pruned_states* pruned,
    bale_error* error
) {
    return guard(error, [&] {
        auto directory = pathFrom(state_directory);
        if (!directory) {
            return report(error, directory.error());
        }
        constexpr std::uint64_t longest = std::numeric_limits<std::int64_t>::max();
        auto seconds = static_cast<std::int64_t>(std::min(minimum_age_seconds, longest));
        auto removed = transfer::prunePartialStates(*directory, std::chrono::seconds(seconds));
        if (!removed) {
            return report(error, removed.error());
        }
        if (pruned != nullptr) {
            *pruned = {removed->states, removed->bytes};
        }
        return BALE_OK;
    });
}
