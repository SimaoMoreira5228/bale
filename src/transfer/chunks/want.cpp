#include "transfer/chunks/want.hpp"

#include "format/tlv.hpp"

#include <algorithm>
#include <numeric>

namespace bale::transfer {

namespace {

// NOTE: wire format: version byte, manifest digest, then two ULEB128 values per run of wanted
// NOTE: chunks: the gap since the previous run (minus one after the first) and the length minus
// NOTE: one. Positions count distinct chunk keys in order of first appearance in the manifest.
constexpr std::byte wantVersion{1};

constexpr std::size_t headerSize = 1 + blake3DigestSize;

}

ChunkCatalog::ChunkCatalog(const Manifest& manifest) {
    auto chunks = manifest.chunks();
    auto keyAt = [chunks](std::uint32_t position) -> const ChunkKey& {
        return chunks[position];
    };

    std::vector<std::uint32_t> positions(chunks.size());
    std::iota(positions.begin(), positions.end(), std::uint32_t{0});
    std::ranges::stable_sort(positions, {}, keyAt);
    auto repeated = std::ranges::unique(positions, {}, keyAt);
    positions.erase(repeated.begin(), repeated.end());

    std::vector<std::uint32_t> firsts = positions;
    std::ranges::sort(firsts);
    keys_.reserve(firsts.size());
    for (auto position : firsts) {
        keys_.push_back(chunks[position]);
    }

    sorted_.reserve(positions.size());
    for (auto position : positions) {
        auto rank = std::ranges::lower_bound(firsts, position) - firsts.begin();
        sorted_.push_back(static_cast<std::uint32_t>(rank));
    }
}

std::optional<std::uint32_t> ChunkCatalog::find(const ChunkKey& key) const {
    auto keyOf = [this](std::uint32_t index) -> const ChunkKey& {
        return keys_[index];
    };
    auto found = std::ranges::lower_bound(sorted_, key, {}, keyOf);
    if (found == sorted_.end() || keys_[*found] != key) {
        return std::nullopt;
    }
    return *found;
}

std::vector<std::byte> encodeWant(const Blake3Digest& manifest, const std::vector<bool>& wanted) {
    std::vector<std::byte> out;
    out.push_back(wantVersion);
    out.insert(out.end(), manifest.begin(), manifest.end());

    std::size_t previousEnd = 0;
    bool first = true;
    std::size_t index = 0;
    while (index < wanted.size()) {
        if (!wanted[index]) {
            ++index;
            continue;
        }

        std::size_t start = index;
        while (index < wanted.size() && wanted[index]) {
            ++index;
        }
        appendLeb128(out, start - previousEnd - (first ? 0 : 1));
        appendLeb128(out, index - start - 1);
        previousEnd = index;
        first = false;
    }
    return out;
}

Result<std::vector<ChunkKey>>
decodeWant(std::span<const std::byte> encoded, const Manifest& manifest) {
    if (encoded.size() < headerSize) {
        return fail(ErrorKind::Truncated, "want message is too short");
    }
    if (encoded[0] != wantVersion) {
        return fail(ErrorKind::Unsupported, "unsupported want version");
    }
    if (!std::ranges::equal(encoded.subspan(1, blake3DigestSize), manifest.digest())) {
        return fail(ErrorKind::Integrity, "want message is for another manifest");
    }

    ChunkCatalog catalog(manifest);
    auto keys = catalog.keys();
    std::vector<ChunkKey> wanted;
    std::uint64_t position = 0;
    std::size_t offset = headerSize;
    while (offset < encoded.size()) {
        auto gap = decodeLeb128(encoded.subspan(offset), offset);
        if (!gap) {
            return tl::unexpected<Error>(gap.error());
        }
        offset += gap->size;
        auto extra = decodeLeb128(encoded.subspan(offset), offset);
        if (!extra) {
            return tl::unexpected<Error>(extra.error());
        }
        offset += extra->size;

        std::uint64_t skip = wanted.empty() ? 0 : 1;
        std::uint64_t left = keys.size() - position;
        if (left <= skip || gap->value >= left - skip) {
            return fail(ErrorKind::Malformed, "want run starts past the last chunk", offset);
        }
        position += gap->value + skip;
        if (extra->value >= keys.size() - position) {
            return fail(ErrorKind::Malformed, "want run extends past the last chunk", offset);
        }

        auto run = keys.subspan(
            static_cast<std::size_t>(position),
            static_cast<std::size_t>(extra->value) + 1
        );
        wanted.insert(wanted.end(), run.begin(), run.end());
        position += run.size();
    }
    return wanted;
}

}
