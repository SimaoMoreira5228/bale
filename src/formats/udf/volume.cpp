#include "formats/udf/volume.hpp"

#include "base/checked.hpp"
#include "base/endian.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <unordered_map>
#include <vector>

namespace bale::udf {

namespace {

struct LongAd {
    std::uint8_t type = 0;
    std::uint32_t length = 0;
    std::uint32_t block = 0;
    std::uint16_t partition = 0;
};

struct ExtentAd {
    std::uint32_t length = 0;
    std::uint32_t block = 0;
};

LongAd readLongAd(std::span<const std::byte> bytes, std::size_t offset) {
    const std::uint32_t rawLength = loadLe<std::uint32_t>(bytes.data() + offset);
    return LongAd{
        .type = static_cast<std::uint8_t>(rawLength >> 30),
        .length = rawLength & 0x3FFFFFFF,
        .block = loadLe<std::uint32_t>(bytes.data() + offset + 4),
        .partition = loadLe<std::uint16_t>(bytes.data() + offset + 8),
    };
}

ExtentAd readExtentAd(std::span<const std::byte> bytes, std::size_t offset) {
    return ExtentAd{
        .length = loadLe<std::uint32_t>(bytes.data() + offset),
        .block = loadLe<std::uint32_t>(bytes.data() + offset + 4),
    };
}

Result<std::vector<std::byte>> readBlock(const File& file, std::uint64_t block) {
    std::vector<std::byte> bytes(static_cast<std::size_t>(blockSize));
    auto read = file.readExactAt(block * blockSize, bytes);
    if (!read) {
        return tl::unexpected<Error>(read.error());
    }
    return bytes;
}

std::vector<std::uint32_t> anchorCandidates(std::uint64_t fileSize) {
    const std::uint64_t blocks = fileSize / blockSize;
    std::vector<std::uint32_t> candidates;
    auto add = [&candidates](std::uint64_t block) {
        if (block <= std::numeric_limits<std::uint32_t>::max() &&
            std::ranges::find(candidates, static_cast<std::uint32_t>(block)) == candidates.end()) {
            candidates.push_back(static_cast<std::uint32_t>(block));
        }
    };

    if (blocks > 256) {
        add(256);
    }
    if (blocks > 0) {
        add(blocks - 1);
    }
    if (blocks > 256) {
        add(blocks - 256);
    }
    return candidates;
}

Result<ExtentAd> readAnchor(const File& file, std::uint64_t fileSize) {
    for (std::uint32_t block : anchorCandidates(fileSize)) {
        auto bytes = readBlock(file, block);
        if (!bytes) {
            continue;
        }

        auto tag = parseTag(*bytes, static_cast<std::uint64_t>(block) * blockSize, block);
        if (!tag || tag->identifier != tagAnchor) {
            continue;
        }
        return readExtentAd(*bytes, 16);
    }
    return fail(
        ErrorKind::Malformed,
        "UDF anchor volume descriptor pointer is missing; only 2048-byte logical blocks are "
        "supported"
    );
}

struct PartitionDescriptor {
    std::uint32_t start = 0;
    std::uint32_t length = 0;
};

Result<std::vector<Partition>> parsePartitionMaps(
    std::span<const std::byte> lvd,
    const std::unordered_map<std::uint16_t, PartitionDescriptor>& descriptors,
    const Limits& limits
) {
    constexpr std::size_t mapOffset = 440;
    if (lvd.size() < mapOffset) {
        return fail(ErrorKind::Malformed, "UDF partition map table is missing");
    }

    const std::uint32_t mapLength = loadLe<std::uint32_t>(lvd.data() + 264);
    const std::uint32_t mapCount = loadLe<std::uint32_t>(lvd.data() + 268);
    if (mapCount == 0 || mapCount > limits.maxPartitionMaps) {
        return fail(ErrorKind::Unsupported, "UDF logical volume has no usable partition map");
    }
    if (mapLength > lvd.size() - mapOffset || mapCount > mapLength / 2) {
        return fail(ErrorKind::Malformed, "UDF partition map table is malformed");
    }

    std::vector<Partition> partitions;
    partitions.reserve(mapCount);
    std::size_t offset = mapOffset;
    for (std::uint32_t index = 0; index < mapCount; ++index) {
        if (offset + 2 > mapOffset + mapLength) {
            return fail(ErrorKind::Malformed, "UDF partition map is cut short");
        }
        const auto type = static_cast<std::uint8_t>(lvd[offset]);
        const auto length = static_cast<std::uint8_t>(lvd[offset + 1]);
        if (length < 2 || offset + length > mapOffset + mapLength) {
            return fail(ErrorKind::Malformed, "UDF partition map entry is malformed");
        }
        if (type != 1 || length != 6) {
            return fail(
                ErrorKind::Unsupported,
                "UDF virtual, sparable and metadata partition maps are not supported"
            );
        }

        const std::uint16_t partitionNumber = loadLe<std::uint16_t>(lvd.data() + offset + 4);
        auto descriptor = descriptors.find(partitionNumber);
        if (descriptor == descriptors.end()) {
            return fail(ErrorKind::Malformed, "UDF partition map references a missing descriptor");
        }
        partitions.push_back(
            Partition{
                .startBlock = descriptor->second.start,
                .lengthBlocks = descriptor->second.length,
            }
        );
        offset += length;
    }
    return partitions;
}

}

Result<std::uint64_t> resolveExtent(
    const std::vector<Partition>& partitions,
    std::uint16_t partitionReference,
    std::uint32_t block,
    std::uint32_t length,
    std::uint64_t fileSize,
    std::uint64_t contextOffset
) {
    if (partitionReference >= partitions.size()) {
        return fail(ErrorKind::Malformed, "UDF partition reference is out of range", contextOffset);
    }

    const Partition& partition = partitions[partitionReference];
    auto relative = checkedMul(static_cast<std::uint64_t>(block), blockSize);
    if (!relative) {
        return fail(ErrorKind::Malformed, "UDF extent offset overflows", contextOffset);
    }
    auto partitionBytes = checkedMul(static_cast<std::uint64_t>(partition.lengthBlocks), blockSize);
    if (!partitionBytes || !fitsWithin(*relative, length, *partitionBytes)) {
        return fail(ErrorKind::Malformed, "UDF extent is outside its partition", contextOffset);
    }

    auto absoluteBlock = checkedAdd(
        static_cast<std::uint64_t>(partition.startBlock),
        static_cast<std::uint64_t>(block)
    );
    auto absolute = absoluteBlock ? checkedMul(*absoluteBlock, blockSize) : std::nullopt;
    if (!absolute || !fitsWithin(*absolute, length, fileSize)) {
        return fail(ErrorKind::Truncated, "UDF extent is outside the image", contextOffset);
    }
    return *absolute;
}

Result<VolumeInfo> parseVolume(const File& file, std::uint64_t fileSize, const Limits& limits) {
    auto anchor = readAnchor(file, fileSize);
    if (!anchor) {
        return tl::unexpected<Error>(anchor.error());
    }
    if (anchor->length == 0 || anchor->length % blockSize != 0) {
        return fail(ErrorKind::Malformed, "UDF main descriptor sequence length is invalid");
    }

    auto sequenceOffset = checkedMul(static_cast<std::uint64_t>(anchor->block), blockSize);
    if (!sequenceOffset || !fitsWithin(*sequenceOffset, anchor->length, fileSize)) {
        return fail(ErrorKind::Truncated, "UDF main descriptor sequence is outside the image");
    }

    std::unordered_map<std::uint16_t, PartitionDescriptor> partitionDescriptors;
    std::vector<std::byte> lvd;
    std::uint64_t lvdOffset = 0;
    bool sawTerminator = false;
    const std::uint64_t blocks = anchor->length / blockSize;
    constexpr std::uint64_t maxVolumeDescriptorBlocks = 256;
    if (blocks > maxVolumeDescriptorBlocks) {
        return fail(ErrorKind::LimitExceeded, "UDF descriptor sequence is too long");
    }
    for (std::uint64_t index = 0; index < blocks; ++index) {
        auto blockIndex = checkedAdd(
            static_cast<std::uint64_t>(anchor->block),
            static_cast<std::uint64_t>(index)
        );
        if (!blockIndex) {
            return fail(ErrorKind::Malformed, "UDF descriptor sequence offset overflows");
        }
        auto bytes = readBlock(file, *blockIndex);
        if (!bytes) {
            return tl::unexpected<Error>(bytes.error());
        }
        if (*blockIndex > std::numeric_limits<std::uint32_t>::max()) {
            return fail(ErrorKind::Malformed, "UDF descriptor block index is too large");
        }

        auto tag =
            parseTag(*bytes, *blockIndex * blockSize, static_cast<std::uint32_t>(*blockIndex));
        if (!tag) {
            return tl::unexpected<Error>(tag.error());
        }

        if (tag->identifier == tagPartition) {
            const std::uint16_t number = loadLe<std::uint16_t>(bytes->data() + 22);
            if (partitionDescriptors.contains(number)) {
                return fail(ErrorKind::Malformed, "UDF partition descriptor number is duplicated");
            }
            partitionDescriptors.emplace(
                number,
                PartitionDescriptor{
                    .start = loadLe<std::uint32_t>(bytes->data() + 188),
                    .length = loadLe<std::uint32_t>(bytes->data() + 192),
                }
            );
            continue;
        }
        if (tag->identifier == tagLogicalVolume) {
            if (!lvd.empty()) {
                return fail(ErrorKind::Malformed, "UDF logical volume descriptor is duplicated");
            }
            lvdOffset = *blockIndex * blockSize;
            bytes->resize(16 + tag->crcLength);
            lvd = std::move(*bytes);
            continue;
        }
        if (tag->identifier == tagTerminating) {
            sawTerminator = true;
            break;
        }
    }

    if (!sawTerminator) {
        return fail(ErrorKind::Malformed, "UDF descriptor sequence has no terminator");
    }
    if (lvd.empty()) {
        return fail(ErrorKind::Malformed, "UDF logical volume descriptor is missing");
    }
    if (lvd.size() < 440) {
        return fail(ErrorKind::Malformed, "UDF logical volume descriptor is cut short");
    }

    const std::uint32_t logicalBlockSize = loadLe<std::uint32_t>(lvd.data() + 212);
    if (logicalBlockSize != blockSize) {
        return fail(
            ErrorKind::Unsupported,
            "UDF logical block size is not supported",
            lvdOffset + 212
        );
    }

    const LongAd fileSet = readLongAd(lvd, 248);
    if (fileSet.type != 0) {
        return fail(ErrorKind::Malformed, "UDF file set descriptor extent has an invalid type");
    }
    auto partitions = parsePartitionMaps(lvd, partitionDescriptors, limits);
    if (!partitions) {
        return tl::unexpected<Error>(partitions.error());
    }
    if (fileSet.length < 512) {
        return fail(ErrorKind::Malformed, "UDF file set descriptor extent is too small", lvdOffset);
    }

    auto fsdOffset = resolveExtent(
        *partitions,
        fileSet.partition,
        fileSet.block,
        fileSet.length,
        fileSize,
        lvdOffset + 248
    );
    if (!fsdOffset) {
        return tl::unexpected<Error>(fsdOffset.error());
    }

    std::vector<std::byte> fsd(512);
    auto fsdRead = file.readExactAt(*fsdOffset, fsd);
    if (!fsdRead) {
        return tl::unexpected<Error>(fsdRead.error());
    }
    auto fsdTag = parseTag(fsd, *fsdOffset, fileSet.block);
    if (!fsdTag) {
        return tl::unexpected<Error>(fsdTag.error());
    }
    if (fsdTag->identifier != tagFileSet) {
        return fail(ErrorKind::Malformed, "UDF file set descriptor has the wrong tag", *fsdOffset);
    }

    const LongAd root = readLongAd(fsd, 400);
    if (root.type != 0 || root.length < 176) {
        return fail(
            ErrorKind::Malformed,
            "UDF root directory entry is too small",
            *fsdOffset + 400
        );
    }

    return VolumeInfo{
        .fileSize = fileSize,
        .partitions = std::move(*partitions),
        .rootBlock = root.block,
        .rootPartition = root.partition,
        .rootLength = root.length,
    };
}

}
