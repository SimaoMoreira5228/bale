#pragma once

#include "base/error.hpp"
#include "formats/udf/header.hpp"
#include "io/file.hpp"

#include <cstdint>
#include <vector>

namespace bale::udf {

struct Partition {
    std::uint32_t startBlock = 0;
    std::uint32_t lengthBlocks = 0;
};

struct VolumeInfo {
    std::uint64_t fileSize = 0;
    std::vector<Partition> partitions;
    std::uint32_t rootBlock = 0;
    std::uint16_t rootPartition = 0;
    std::uint32_t rootLength = 0;
};

[[nodiscard]] Result<VolumeInfo>
parseVolume(const File& file, std::uint64_t fileSize, const Limits& limits);

[[nodiscard]] Result<std::uint64_t> resolveExtent(
    const std::vector<Partition>& partitions,
    std::uint16_t partitionReference,
    std::uint32_t block,
    std::uint32_t length,
    std::uint64_t fileSize,
    std::uint64_t contextOffset
);

}
