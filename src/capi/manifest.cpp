#include "capi/boundary.hpp"

#include "transfer/chunks/manifest.hpp"

#include <memory>
#include <string>
#include <string_view>
#include <vector>

using namespace bale;
using namespace bale::capi;

struct bale_manifest {
    std::string text;
    std::vector<bale_manifest_entry> entries;
    bale_totals totals{};
};

namespace {

void list(const transfer::Manifest& decoded, bale_manifest& out) {
    std::size_t length = 0;
    for (const auto& entry : decoded.entries()) {
        length += entry.path.size() + entry.target.size() + 2;
    }
    out.text.reserve(length);
    for (const auto& entry : decoded.entries()) {
        out.text.append(entry.path);
        out.text.push_back('\0');
        out.text.append(entry.target);
        out.text.push_back('\0');
    }

    out.entries.reserve(decoded.entries().size());
    std::size_t offset = 0;
    for (const auto& entry : decoded.entries()) {
        bale_manifest_entry& listed = out.entries.emplace_back();
        listed.entry.path = out.text.data() + offset;
        offset += entry.path.size() + 1;
        listed.entry.target = out.text.data() + offset;
        offset += entry.target.size() + 1;
        listed.entry.mtime_nanoseconds = entry.mtimeNanoseconds.value_or(0);
        listed.entry.mode = entry.mode.value_or(0);
        listed.entry.kind = static_cast<std::uint32_t>(entry.kind);
        listed.entry.has_mtime = entry.mtimeNanoseconds.has_value();
        listed.entry.has_mode = entry.mode.has_value();
        listed.size = entry.size;
    }
    out.totals = {decoded.totals().entries, decoded.totals().bytes};
}

}

bale_status bale_manifest_open(
    const uint8_t* data,
    size_t size,
    const bale_limits* limits,
    bale_manifest** manifest,
    bale_error* error
) {
    return guard(error, [&] {
        if (data == nullptr || manifest == nullptr) {
            return invalidArgument(error, "data or manifest is null");
        }
        auto bytes = spanOf(data, size);
        auto decoded = transfer::Manifest::decode({bytes.begin(), bytes.end()}, limitsFrom(limits));
        if (!decoded) {
            return report(error, decoded.error());
        }

        auto handle = std::make_unique<bale_manifest>();
        list(*decoded, *handle);
        *manifest = handle.release();
        return BALE_OK;
    });
}

bale_totals bale_manifest_get_totals(const bale_manifest* manifest) {
    return manifest == nullptr ? bale_totals{} : manifest->totals;
}

size_t bale_manifest_entry_count(const bale_manifest* manifest) {
    return manifest == nullptr ? 0 : manifest->entries.size();
}

bale_manifest_entry bale_manifest_entry_at(const bale_manifest* manifest, size_t index) {
    if (index >= bale_manifest_entry_count(manifest)) {
        return {};
    }
    return manifest->entries[index];
}

void bale_manifest_destroy(bale_manifest* manifest) {
    delete manifest;
}
