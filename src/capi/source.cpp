#include "capi/boundary.hpp"

#include "transfer/chunks/message.hpp"
#include "transfer/chunks/want.hpp"
#include "transfer/source/scan.hpp"

#include <algorithm>
#include <optional>
#include <string>
#include <vector>

using namespace bale;
using namespace bale::capi;

struct bale_scan {
    std::optional<transfer::SourceScan> scan;
    bale_scan_progress finalProgress{};
    bool broken = false;
};

struct bale_source {
    explicit bale_source(transfer::ChunkSource opened) : source(std::move(opened)) {
    }

    transfer::ChunkSource source;
    std::vector<bale_chunk_key> wanted;
    std::vector<std::byte> header;
    bool broken = false;
};

namespace {

bale_scan_progress progressOf(const transfer::SourceScan& scan) {
    auto progress = scan.progress();
    return {progress.hashedBytes, progress.totalBytes, progress.entries, progress.listed};
}

}

uint32_t bale_abi_version(void) {
    return BALE_ABI_VERSION;
}

bale_status bale_scan_start(
    const bale_input* inputs,
    size_t input_count,
    const bale_transfer_options* options,
    bale_scan** scan,
    bale_error* error
) {
    return guard(error, [&] {
        if (scan == nullptr) {
            return invalidArgument(error, "scan output is null");
        }
        auto paths = inputsFrom(inputs, input_count);
        if (!paths) {
            return report(error, paths.error());
        }
        auto chosen = optionsFrom(options);
        if (!chosen) {
            return report(error, chosen.error());
        }

        auto started = transfer::SourceScan::start(*paths, *chosen);
        if (!started) {
            return report(error, started.error());
        }
        *scan = new bale_scan{std::move(*started)};
        return BALE_OK;
    });
}

bale_status bale_scan_step(bale_scan* scan, bool* done, bale_error* error) {
    return guardHandle(scan, error, [&] {
        if (done == nullptr || !scan->scan) {
            return invalidArgument(error, "done is null or the scan is already finished");
        }
        auto stepped = scan->scan->step();
        if (!stepped) {
            return report(error, stepped.error());
        }
        *done = *stepped;
        return BALE_OK;
    });
}

bale_scan_progress bale_scan_get_progress(const bale_scan* scan) {
    if (scan == nullptr) {
        return {};
    }
    return scan->scan ? progressOf(*scan->scan) : scan->finalProgress;
}

bale_status bale_scan_finish(bale_scan* scan, bale_source** source, bale_error* error) {
    return guardHandle(scan, error, [&] {
        if (source == nullptr || !scan->scan) {
            return invalidArgument(error, "source is null or the scan is already finished");
        }
        auto progress = progressOf(*scan->scan);
        auto finished = std::move(*scan->scan).finish();
        if (!finished) {
            return report(error, finished.error());
        }
        scan->finalProgress = progress;
        scan->scan.reset();
        *source = new bale_source(std::move(*finished));
        return BALE_OK;
    });
}

void bale_scan_destroy(bale_scan* scan) {
    delete scan;
}

bale_bytes bale_source_get_manifest(const bale_source* source) {
    if (source == nullptr) {
        return {};
    }
    return bytesOf(source->source.manifest().encoded());
}

bale_totals bale_source_get_totals(const bale_source* source) {
    if (source == nullptr) {
        return {};
    }
    const auto& totals = source->source.manifest().totals();
    return {totals.entries, totals.bytes};
}

size_t bale_source_skipped_count(const bale_source* source) {
    return source == nullptr ? 0 : source->source.skipped().size();
}

bale_skipped bale_source_skipped_at(const bale_source* source, size_t index) {
    if (index >= bale_source_skipped_count(source)) {
        return {};
    }
    const auto& skipped = source->source.skipped()[index];
    return {skipped.path.c_str(), literalText(skipped.reason)};
}

bale_status bale_source_decode_want(
    bale_source* source,
    const uint8_t* want,
    size_t want_size,
    const bale_chunk_key** keys,
    size_t* key_count,
    bale_error* error
) {
    return guardHandle(source, error, [&] {
        if (want == nullptr || keys == nullptr || key_count == nullptr) {
            return invalidArgument(error, "want or an output is null");
        }
        auto decoded = transfer::decodeWant(spanOf(want, want_size), source->source.manifest());
        if (!decoded) {
            return report(error, decoded.error());
        }

        source->wanted.clear();
        source->wanted.reserve(decoded->size());
        for (const auto& key : *decoded) {
            bale_chunk_key& out = source->wanted.emplace_back();
            std::ranges::copy(key.digest, reinterpret_cast<std::byte*>(out.digest));
            out.length = key.length;
        }
        *keys = source->wanted.data();
        *key_count = source->wanted.size();
        return BALE_OK;
    });
}

bale_status bale_source_read(
    bale_source* source,
    const bale_chunk_key* key,
    bale_chunk* chunk,
    bale_error* error
) {
    return guardHandle(source, error, [&] {
        if (key == nullptr || chunk == nullptr) {
            return invalidArgument(error, "key or chunk is null");
        }
        transfer::ChunkKey wanted;
        std::ranges::copy(spanOf(key->digest, sizeof(key->digest)), wanted.digest.begin());
        wanted.length = key->length;

        auto packed = source->source.read(wanted);
        if (!packed) {
            return report(error, packed.error());
        }
        auto encoded = transfer::encodeChunkHeader(*packed, source->header);
        if (!encoded) {
            return report(error, encoded.error());
        }
        *chunk = {bytesOf(source->header), bytesOf(packed->bytes)};
        return BALE_OK;
    });
}

void bale_source_destroy(bale_source* source) {
    delete source;
}
