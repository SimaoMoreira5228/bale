#include "capi/boundary.hpp"

#include "transfer/pack/pack.hpp"

#include <memory>
#include <optional>

using namespace bale;
using namespace bale::capi;

struct bale_pack {
    std::optional<transfer::Pack> pack;
    bool aborted = false;
    bool broken = false;
};

namespace {

bale_status adopt(
    std::unique_ptr<bale_pack> handle,
    Result<transfer::Pack> created,
    bale_pack** out,
    bale_error* error
) {
    if (!created) {
        return report(error, created.error());
    }
    handle->pack.emplace(std::move(*created));
    *out = handle.release();
    return BALE_OK;
}

}

bale_status bale_pack_zip_start(
    const bale_input* inputs,
    size_t input_count,
    const char* output_path,
    const bale_limits* limits,
    bale_pack** pack,
    bale_error* error
) {
    return guard(error, [&] {
        if (pack == nullptr) {
            return invalidArgument(error, "pack output is null");
        }
        auto paths = inputsFrom(inputs, input_count);
        if (!paths) {
            return report(error, paths.error());
        }
        auto output = pathFrom(output_path);
        if (!output) {
            return report(error, output.error());
        }
        auto handle = std::make_unique<bale_pack>();
        auto created = transfer::Pack::zip(*paths, *output, limitsFrom(limits));
        return adopt(std::move(handle), std::move(created), pack, error);
    });
}

bale_status bale_pack_cpio_start(
    const bale_input* inputs,
    size_t input_count,
    uint32_t compression,
    bale_sink sink,
    void* sink_context,
    const bale_limits* limits,
    bale_pack** pack,
    bale_error* error
) {
    return guard(error, [&] {
        if (pack == nullptr || sink == nullptr) {
            return invalidArgument(error, "pack output or sink is null");
        }
        if (compression != BALE_PACK_DVZIP && compression != BALE_PACK_GZIP) {
            return invalidArgument(error, "unknown pack compression");
        }
        auto paths = inputsFrom(inputs, input_count);
        if (!paths) {
            return report(error, paths.error());
        }

        auto handle = std::make_unique<bale_pack>();
        auto forward = [owner = handle.get(), sink, sink_context](std::span<const std::byte> data) {
            auto bytes = bytesOf(data);
            int refused = sink(sink_context, bytes.data, bytes.size);
            owner->aborted = owner->aborted || refused != 0;
            return refused;
        };
        auto chosen = compression == BALE_PACK_DVZIP ? transfer::PackCompression::Dvzip
                                                     : transfer::PackCompression::Gzip;
        auto created = transfer::Pack::cpio(*paths, chosen, forward, limitsFrom(limits));
        return adopt(std::move(handle), std::move(created), pack, error);
    });
}

bale_status bale_pack_step(bale_pack* pack, bool* done, bale_error* error) {
    return guardHandle(pack, error, [&] {
        if (done == nullptr) {
            return invalidArgument(error, "done is null");
        }
        auto stepped = pack->pack->step();
        if (!stepped) {
            auto status = report(error, stepped.error());
            if (!pack->aborted) {
                return status;
            }
            if (error != nullptr) {
                error->status = BALE_ERROR_ABORTED;
            }
            return BALE_ERROR_ABORTED;
        }
        *done = *stepped;
        return BALE_OK;
    });
}

bale_pack_progress bale_pack_get_progress(const bale_pack* pack) {
    if (pack == nullptr || !pack->pack) {
        return {};
    }
    auto progress = pack->pack->progress();
    return {
        progress.bytes,
        progress.totalBytes,
        progress.totalFiles,
        progress.totalEntries,
        progress.outputBytes,
        progress.listed,
    };
}

size_t bale_pack_skipped_count(const bale_pack* pack) {
    if (pack == nullptr || !pack->pack) {
        return 0;
    }
    return pack->pack->skipped().size();
}

bale_skipped bale_pack_skipped_at(const bale_pack* pack, size_t index) {
    if (pack == nullptr || !pack->pack) {
        return {};
    }
    const auto& all = pack->pack->skipped();
    if (index >= all.size()) {
        return {};
    }
    return {all[index].path.c_str(), literalText(all[index].reason)};
}

void bale_pack_destroy(bale_pack* pack) {
    delete pack;
}
