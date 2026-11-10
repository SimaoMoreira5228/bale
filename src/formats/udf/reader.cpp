#include "formats/udf/reader.hpp"

#include "base/checked.hpp"
#include "base/endian.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace bale::udf {

namespace {

struct LongAd {
    std::uint8_t type = 0;
    std::uint32_t length = 0;
    std::uint32_t block = 0;
    std::uint16_t partition = 0;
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

std::uint32_t posixMode(std::uint32_t permissions, std::uint16_t flags, std::uint8_t type) {
    std::uint32_t mode = 0;
    auto apply = [&mode, permissions](unsigned base, unsigned shift) {
        if ((permissions & (1U << base)) != 0) {
            mode |= 1U << shift;
        }
        if ((permissions & (1U << (base + 1))) != 0) {
            mode |= 2U << shift;
        }
        if ((permissions & (1U << (base + 2))) != 0) {
            mode |= 4U << shift;
        }
    };
    apply(0, 0);
    apply(5, 3);
    apply(10, 6);

    if ((flags & 0x0008) != 0) {
        mode |= 04000;
    }
    if ((flags & 0x0010) != 0) {
        mode |= 02000;
    }
    if ((flags & 0x0020) != 0) {
        mode |= 01000;
    }

    switch (type) {
    case fileTypeDirectory:
        mode |= 0040000;
        break;
    case fileTypeRegular:
        mode |= 0100000;
        break;
    case fileTypeBlockDevice:
        mode |= 0060000;
        break;
    case fileTypeCharDevice:
        mode |= 0020000;
        break;
    case fileTypeFifo:
        mode |= 0010000;
        break;
    case fileTypeSocket:
        mode |= 0140000;
        break;
    case fileTypeSymlink:
        mode |= 0120000;
        break;
    default:
        break;
    }
    return mode;
}

EntryKind entryKind(std::uint8_t type) {
    switch (type) {
    case fileTypeDirectory:
        return EntryKind::Directory;
    case fileTypeRegular:
        return EntryKind::Regular;
    case fileTypeBlockDevice:
        return EntryKind::BlockDevice;
    case fileTypeCharDevice:
        return EntryKind::CharDevice;
    case fileTypeFifo:
        return EntryKind::Fifo;
    case fileTypeSocket:
        return EntryKind::Socket;
    case fileTypeSymlink:
        return EntryKind::Symlink;
    default:
        return EntryKind::Other;
    }
}

bool isZeroPadding(std::span<const std::byte> data) {
    return std::ranges::all_of(data, [](std::byte value) {
        return value == std::byte{0};
    });
}

std::string_view component(std::span<const std::byte> data) {
    return std::string_view(reinterpret_cast<const char*>(data.data()), data.size());
}

std::uint64_t directoryKey(std::uint16_t partition, std::uint32_t block) {
    return (static_cast<std::uint64_t>(partition) << 32) | block;
}

}

Result<Reader> Reader::open(File file, const Limits& limits) {
    auto size = file.size();
    if (!size) {
        return tl::unexpected<Error>(size.error());
    }
    if (*size < 257 * blockSize) {
        return fail(ErrorKind::Malformed, "UDF image is too small");
    }
    if (!looksLikeUdf(file, *size)) {
        return fail(ErrorKind::Malformed, "not a UDF image");
    }

    auto volume = parseVolume(file, *size, limits);
    if (!volume) {
        return tl::unexpected<Error>(volume.error());
    }

    Reader reader(std::move(file), std::move(*volume), limits);
    auto walked = reader.walk();
    if (!walked) {
        return tl::unexpected<Error>(walked.error());
    }
    return reader;
}

Result<void> Reader::walk() {
    auto root = readFileEntry(volume_.rootBlock, volume_.rootPartition, volume_.rootLength);
    if (!root) {
        return tl::unexpected<Error>(root.error());
    }
    if (root->type != fileTypeDirectory) {
        return fail(ErrorKind::Malformed, "UDF root entry is not a directory");
    }

    std::unordered_set<std::uint64_t> visited;
    visited.insert(directoryKey(volume_.rootPartition, volume_.rootBlock));
    return walkDirectory(*root, "", 0, visited);
}

Result<Reader::FileEntry>
Reader::readFileEntry(std::uint32_t block, std::uint16_t partition, std::uint32_t length) {
    if (length < 176) {
        return fail(ErrorKind::Malformed, "UDF file entry is too small");
    }

    const auto readLength =
        static_cast<std::uint32_t>(std::min<std::uint64_t>(length, maxDescriptorBytes));
    auto offset = resolveExtent(
        volume_.partitions,
        partition,
        block,
        readLength,
        volume_.fileSize,
        static_cast<std::uint64_t>(block) * blockSize
    );
    if (!offset) {
        return tl::unexpected<Error>(offset.error());
    }

    buffer_.resize(readLength);
    auto read = file_.readExactAt(*offset, buffer_);
    if (!read) {
        return tl::unexpected<Error>(read.error());
    }

    auto tag = parseTag(buffer_, *offset, block);
    if (!tag) {
        return tl::unexpected<Error>(tag.error());
    }
    if (tag->identifier != tagFileEntry && tag->identifier != tagExtendedFileEntry) {
        return fail(
            ErrorKind::Malformed,
            "UDF directory entry does not point to a file entry",
            *offset
        );
    }

    const std::uint64_t descriptorLength = 16 + tag->crcLength;
    if (descriptorLength > buffer_.size()) {
        return fail(ErrorKind::Truncated, "UDF file entry descriptor is cut short", *offset);
    }

    std::size_t mtimeOffset = 0;
    std::size_t extendedAttributesOffset = 0;
    std::size_t allocationDescriptorsOffset = 0;
    std::size_t headerSize = 0;
    if (tag->identifier == tagFileEntry) {
        mtimeOffset = 84;
        extendedAttributesOffset = 168;
        allocationDescriptorsOffset = 172;
        headerSize = 176;
    } else {
        mtimeOffset = 92;
        extendedAttributesOffset = 208;
        allocationDescriptorsOffset = 212;
        headerSize = 216;
    }
    if (buffer_.size() < headerSize || descriptorLength < headerSize) {
        return fail(ErrorKind::Malformed, "UDF file entry header is cut short", *offset);
    }

    const std::uint16_t flags = loadLe<std::uint16_t>(buffer_.data() + 34);
    const std::uint32_t permissions = loadLe<std::uint32_t>(buffer_.data() + 44);
    const std::uint64_t informationLength = loadLe<std::uint64_t>(buffer_.data() + 56);
    if (informationLength > limits_.maxEntryBytes ||
        informationLength > std::numeric_limits<std::size_t>::max()) {
        return fail(ErrorKind::LimitExceeded, "UDF file entry exceeds the size limit", *offset);
    }

    const std::uint32_t extendedAttributesLength =
        loadLe<std::uint32_t>(buffer_.data() + extendedAttributesOffset);
    const std::uint32_t allocationDescriptorsLength =
        loadLe<std::uint32_t>(buffer_.data() + allocationDescriptorsOffset);
    if (!fitsWithin(headerSize, extendedAttributesLength, descriptorLength)) {
        return fail(ErrorKind::Malformed, "UDF extended attributes are outside the entry", *offset);
    }
    const std::uint64_t dataOffset =
        static_cast<std::uint64_t>(headerSize) + extendedAttributesLength;
    if (!fitsWithin(dataOffset, allocationDescriptorsLength, descriptorLength)) {
        return fail(
            ErrorKind::Malformed,
            "UDF allocation descriptors are outside the entry",
            *offset
        );
    }

    FileEntry entry;
    entry.type = static_cast<std::uint8_t>(buffer_[27]);
    entry.flags = flags;
    entry.permissions = permissions;
    entry.informationLength = informationLength;
    entry.mtimeSeconds =
        timestampToUnix(std::span<const std::byte>(buffer_).subspan(mtimeOffset, 12)).value_or(0);

    const std::uint8_t allocationType = static_cast<std::uint8_t>(flags & 0x7);
    if (allocationType == 3) {
        if (!fitsWithin(dataOffset, informationLength, descriptorLength)) {
            return fail(ErrorKind::Malformed, "UDF embedded data is outside the entry", *offset);
        }
        entry.embedded = true;
        entry.embeddedData = std::span<const std::byte>(buffer_).subspan(
            static_cast<std::size_t>(dataOffset),
            static_cast<std::size_t>(informationLength)
        );
        return entry;
    }

    std::size_t descriptorSize = 0;
    switch (allocationType) {
    case 0:
        descriptorSize = 8;
        break;
    case 1:
        descriptorSize = 16;
        break;
    case 2:
        descriptorSize = 20;
        break;
    default:
        return fail(ErrorKind::Malformed, "UDF allocation descriptor type is invalid", *offset);
    }
    if (allocationDescriptorsLength % descriptorSize != 0) {
        return fail(ErrorKind::Malformed, "UDF allocation descriptor list is malformed", *offset);
    }

    const std::size_t count = allocationDescriptorsLength / descriptorSize;
    if (count > limits_.maxExtents) {
        return fail(ErrorKind::LimitExceeded, "UDF extent count exceeds the limit", *offset);
    }
    entry.extents.reserve(count);

    std::uint64_t remaining = informationLength;
    for (std::size_t index = 0; index < count && remaining > 0; ++index) {
        const std::size_t position = static_cast<std::size_t>(dataOffset) + index * descriptorSize;
        const std::uint32_t rawLength = loadLe<std::uint32_t>(buffer_.data() + position);
        const std::uint8_t extentType = static_cast<std::uint8_t>(rawLength >> 30);
        if (extentType == 3) {
            return fail(
                ErrorKind::Unsupported,
                "UDF allocation extent continuation is not supported",
                *offset
            );
        }

        std::uint32_t extentBlock = loadLe<std::uint32_t>(buffer_.data() + position + 4);
        std::uint16_t extentPartition = partition;
        std::uint64_t logical = rawLength & 0x3FFFFFFF;
        std::uint64_t recorded = logical;
        if (allocationType == 2) {
            recorded = loadLe<std::uint32_t>(buffer_.data() + position + 4);
            logical = loadLe<std::uint32_t>(buffer_.data() + position + 8);
            extentBlock = loadLe<std::uint32_t>(buffer_.data() + position + 12);
            extentPartition = loadLe<std::uint16_t>(buffer_.data() + position + 16);
        } else if (allocationType == 1) {
            extentPartition = loadLe<std::uint16_t>(buffer_.data() + position + 8);
        }
        if (logical == 0) {
            continue;
        }

        const std::uint64_t take = std::min(logical, remaining);
        if (extentType != 0) {
            entry.extents.push_back(
                Extent{
                    .offset = 0,
                    .length = take,
                    .hole = true,
                }
            );
            remaining -= take;
            continue;
        }

        const std::uint64_t recordedTake = std::min(recorded, take);
        if (recordedTake > 0) {
            auto resolved = resolveExtent(
                volume_.partitions,
                extentPartition,
                extentBlock,
                static_cast<std::uint32_t>(recordedTake),
                volume_.fileSize,
                *offset + position
            );
            if (!resolved) {
                return tl::unexpected<Error>(resolved.error());
            }
            entry.extents.push_back(
                Extent{
                    .offset = *resolved,
                    .length = recordedTake,
                    .hole = false,
                }
            );
            remaining -= recordedTake;
        }
        if (take > recordedTake) {
            entry.extents.push_back(
                Extent{
                    .offset = 0,
                    .length = take - recordedTake,
                    .hole = true,
                }
            );
            remaining -= take - recordedTake;
        }
    }

    if (remaining != 0) {
        return fail(ErrorKind::Malformed, "UDF extent map does not cover the file", *offset);
    }
    return entry;
}

Result<std::vector<std::byte>> Reader::readData(const FileEntry& entry, std::uint64_t maxBytes) {
    if (entry.informationLength > maxBytes) {
        return fail(ErrorKind::LimitExceeded, "UDF entry data exceeds the limit");
    }
    if (entry.informationLength > std::numeric_limits<std::size_t>::max()) {
        return fail(ErrorKind::LimitExceeded, "UDF entry is too large to load");
    }

    std::vector<std::byte> data(static_cast<std::size_t>(entry.informationLength));
    if (entry.embedded) {
        if (entry.embeddedData.size() != data.size()) {
            return fail(ErrorKind::Malformed, "UDF embedded data length is inconsistent");
        }
        std::ranges::copy(entry.embeddedData, data.begin());
        return data;
    }

    std::uint64_t offset = 0;
    std::uint64_t remaining = entry.informationLength;
    for (const Extent& extent : entry.extents) {
        const std::uint64_t take = std::min(extent.length, remaining);
        if (!extent.hole && take > 0) {
            auto read = file_.readExactAt(
                extent.offset,
                std::span<std::byte>(data)
                    .subspan(static_cast<std::size_t>(offset), static_cast<std::size_t>(take))
            );
            if (!read) {
                return tl::unexpected<Error>(read.error());
            }
        }
        offset += take;
        remaining -= take;
        if (remaining == 0) {
            break;
        }
    }
    if (remaining != 0) {
        return fail(ErrorKind::Malformed, "UDF extent map does not cover the entry");
    }
    return data;
}

Result<void> Reader::walkDirectory(
    const FileEntry& directory,
    std::string_view parent,
    std::uint32_t depth,
    std::unordered_set<std::uint64_t>& visited
) {
    struct PendingDirectory {
        std::uint32_t block = 0;
        std::uint16_t partition = 0;
        std::uint32_t length = 0;
        std::string_view path;
    };

    std::vector<PendingDirectory> pending;
    {
        auto data = readData(directory, limits_.maxDirectoryBytes);
        if (!data) {
            return tl::unexpected<Error>(data.error());
        }

        std::unordered_set<std::string> siblings;
        std::size_t offset = 0;
        while (offset + 38 <= data->size()) {
            auto remaining = std::span<const std::byte>(*data).subspan(offset);
            if (isZeroPadding(remaining)) {
                break;
            }

            auto tag = parseTag(remaining, offset);
            if (!tag) {
                return tl::unexpected<Error>(tag.error());
            }
            if (tag->identifier != tagFileIdentifier) {
                return fail(ErrorKind::Malformed, "UDF directory entry has the wrong tag", offset);
            }

            const auto characteristics = static_cast<std::uint8_t>(data->at(offset + 18));
            const auto nameLength = static_cast<std::size_t>(data->at(offset + 19));
            const std::uint16_t implementationLength =
                loadLe<std::uint16_t>(data->data() + offset + 36);
            const std::size_t unpaddedLength = 38 + implementationLength + nameLength;
            const std::size_t fidLength = (unpaddedLength + 3) & ~std::size_t{3};
            const std::size_t coveredLength = 16 + tag->crcLength;
            if (fidLength < 38 || fidLength > remaining.size() || coveredLength < unpaddedLength ||
                coveredLength > fidLength) {
                return fail(ErrorKind::Malformed, "UDF file identifier is malformed", offset);
            }

            const std::size_t fidOffset = offset;
            offset += fidLength;
            if ((characteristics & fileCharacteristicDeleted) != 0 ||
                (characteristics & fileCharacteristicParent) != 0 ||
                (characteristics & fileCharacteristicMetadata) != 0) {
                continue;
            }
            if (nameLength == 0) {
                return fail(ErrorKind::Malformed, "UDF directory entry has an empty name", offset);
            }

            const auto nameStart = fidOffset + 38 + implementationLength;
            auto name = decodeOstaString(
                std::span<const std::byte>(*data).subspan(nameStart, nameLength),
                nameStart
            );
            if (!name) {
                return tl::unexpected<Error>(name.error());
            }
            if (name->empty() || name->size() > limits_.maxNameBytes ||
                name->find('/') != std::string::npos || name->find('\0') != std::string::npos ||
                *name == "." || *name == "..") {
                return fail(
                    ErrorKind::Malformed,
                    "UDF directory entry has an unsafe name",
                    nameStart
                );
            }
            if (!siblings.insert(*name).second) {
                return fail(ErrorKind::Malformed, "UDF directory has duplicate names", nameStart);
            }

            const auto child = readLongAd(*data, fidOffset + 20);
            if (child.type != 0) {
                return fail(
                    ErrorKind::Malformed,
                    "UDF directory entry has an invalid ICB type",
                    fidOffset
                );
            }
            auto pathBytes = checkedAdd(
                static_cast<std::uint64_t>(parent.size()),
                static_cast<std::uint64_t>(name->size()) + (parent.empty() ? 0 : 1)
            );
            if (!pathBytes || *pathBytes > limits_.maxPathBytes) {
                return fail(ErrorKind::LimitExceeded, "UDF path exceeds the limit", nameStart);
            }

            std::string path(parent);
            if (!path.empty()) {
                path.push_back('/');
            }
            path.append(*name);

            auto entry = readFileEntry(child.block, child.partition, child.length);
            if (!entry) {
                return tl::unexpected<Error>(entry.error());
            }

            const EntryKind kind = entryKind(entry->type);
            if (kind == EntryKind::Directory) {
                if (depth + 1 > limits_.maxDepth) {
                    return fail(ErrorKind::LimitExceeded, "UDF directory depth exceeds the limit");
                }
                if (!visited.insert(directoryKey(child.partition, child.block)).second) {
                    return fail(
                        ErrorKind::Malformed,
                        "UDF directory graph contains a cycle",
                        nameStart
                    );
                }
                auto added = addEntry(std::move(path), kind, 0, *entry, {}, {});
                if (!added) {
                    return added;
                }
                pending.push_back(
                    PendingDirectory{
                        .block = child.block,
                        .partition = child.partition,
                        .length = child.length,
                        .path = names_.back(),
                    }
                );
                continue;
            }

            if (kind == EntryKind::Symlink) {
                auto targetData = readData(*entry, limits_.maxSymlinkBytes);
                if (!targetData) {
                    return tl::unexpected<Error>(targetData.error());
                }
                auto target = decodeSymlinkTarget(*targetData, limits_.maxSymlinkBytes);
                if (!target) {
                    return tl::unexpected<Error>(target.error());
                }
                auto added = addEntry(std::move(path), kind, 0, *entry, *target, {});
                if (!added) {
                    return added;
                }
                continue;
            }

            const std::uint64_t size = kind == EntryKind::Regular ? entry->informationLength : 0;
            auto added = addEntry(
                std::move(path),
                kind,
                size,
                *entry,
                {},
                entry->embedded ? entry->embeddedData : std::span<const std::byte>{}
            );
            if (!added) {
                return added;
            }
        }

        if (offset < data->size() &&
            !isZeroPadding(std::span<const std::byte>(*data).subspan(offset))) {
            return fail(ErrorKind::Malformed, "UDF directory data has no complete entry", offset);
        }
    }

    for (const PendingDirectory& child : pending) {
        auto entry = readFileEntry(child.block, child.partition, child.length);
        if (!entry) {
            return tl::unexpected<Error>(entry.error());
        }
        auto walked = walkDirectory(*entry, child.path, depth + 1, visited);
        if (!walked) {
            return walked;
        }
    }
    return {};
}

Result<std::string> decodeSymlinkTarget(std::span<const std::byte> data, std::uint32_t maxBytes) {
    if (data.empty()) {
        return fail(ErrorKind::Malformed, "UDF symlink has no target");
    }

    std::string target;
    std::size_t offset = 0;
    auto append = [&target](std::string_view part) {
        if (!target.empty() && target.back() != '/') {
            target.push_back('/');
        }
        target.append(part);
    };

    while (offset < data.size()) {
        if (offset + 2 > data.size()) {
            return fail(ErrorKind::Malformed, "UDF symlink component is cut short");
        }
        const auto type = static_cast<std::uint8_t>(data[offset]);
        const auto length = static_cast<std::size_t>(data[offset + 1]);
        offset += 2;
        if (length > data.size() - offset) {
            return fail(ErrorKind::Malformed, "UDF symlink component is cut short");
        }
        auto ident = data.subspan(offset, length);
        offset += length;

        switch (type) {
        case 1:
        case 2:
            if (target.empty()) {
                target = "/";
            } else if (target.back() != '/') {
                target.push_back('/');
            }
            break;
        case 3:
            append("..");
            break;
        case 4:
            append(".");
            break;
        case 5: {
            auto name = decodeOstaString(ident, offset - length);
            if (!name) {
                return tl::unexpected<Error>(name.error());
            }
            if (name->empty() || name->find('\0') != std::string::npos ||
                name->find('/') != std::string::npos) {
                return fail(ErrorKind::Malformed, "UDF symlink has an unsafe component");
            }
            append(*name);
            break;
        }
        default:
            return fail(ErrorKind::Unsupported, "UDF symlink component type is unsupported");
        }
        if (target.size() > maxBytes) {
            return fail(ErrorKind::LimitExceeded, "UDF symlink target exceeds the limit");
        }
    }
    return target;
}

Result<void> Reader::addEntry(
    std::string path,
    EntryKind kind,
    std::uint64_t size,
    const FileEntry& fileEntry,
    std::string_view target,
    std::span<const std::byte> embeddedData
) {
    if (entries_.size() >= limits_.maxEntries) {
        return fail(ErrorKind::LimitExceeded, "UDF entry count exceeds the limit");
    }
    if (size > limits_.maxEntryBytes) {
        return fail(ErrorKind::LimitExceeded, "UDF entry exceeds the size limit");
    }
    auto total = checkedAdd(totalBytes_, size);
    if (!total || *total > limits_.maxTotalBytes) {
        return fail(ErrorKind::LimitExceeded, "UDF total size exceeds the limit");
    }
    totalBytes_ = *total;

    names_.push_back(std::move(path));
    Entry entry;
    entry.name = names_.back();
    entry.size = size;
    entry.mtimeSeconds = fileEntry.mtimeSeconds;
    entry.mode = posixMode(fileEntry.permissions, fileEntry.flags, fileEntry.type);
    entry.kind = kind;
    if (!target.empty()) {
        targets_.emplace_back(target);
        entry.linkTarget = targets_.back();
    }
    if (kind == EntryKind::Regular) {
        auto totalExtents = checkedAdd(
            static_cast<std::uint64_t>(extents_.size()),
            static_cast<std::uint64_t>(fileEntry.extents.size())
        );
        if (!totalExtents || *totalExtents > limits_.maxExtentsTotal) {
            return fail(ErrorKind::LimitExceeded, "UDF extent storage exceeds the limit");
        }
        entry.extentBegin = extents_.size();
        extents_.insert(extents_.end(), fileEntry.extents.begin(), fileEntry.extents.end());
        entry.extentEnd = extents_.size();
        if (!embeddedData.empty()) {
            embedded_.emplace_back(component(embeddedData));
            entry.embedded = embedded_.back();
        }
    }
    entries_.push_back(entry);
    return {};
}

}
