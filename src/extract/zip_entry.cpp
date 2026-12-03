#include "extract/zip_entry.hpp"

namespace bale {

namespace {

constexpr std::uint64_t maxSymlinkTargetBytes = 4096;
constexpr std::uint32_t fileTypeMask = 0170000;
constexpr std::uint32_t symlinkType = 0120000;
constexpr std::uint32_t permissionBits = 07777;

}

EntryMetadata zipMetadata(const zip::Entry& entry) {
    EntryMetadata metadata;
    // NOTE: some writers claim a Unix origin but store no permissions, which would mean mode 000.
    if (entry.unixMode && (*entry.unixMode & permissionBits) != 0) {
        metadata.mode = *entry.unixMode;
    }
    if (entry.modifiedUnixTime) {
        metadata.mtimeNanoseconds = unixNanoseconds(*entry.modifiedUnixTime);
    }
    return metadata;
}

bool isZipSymlink(const zip::Entry& entry) {
    return entry.unixMode && (*entry.unixMode & fileTypeMask) == symlinkType;
}

Result<void> readZipLinkTarget(
    zip::Reader& reader,
    const zip::Entry& entry,
    std::span<std::byte> scratch,
    std::string& target
) {
    if (entry.uncompressedSize > maxSymlinkTargetBytes) {
        return fail(ErrorKind::LimitExceeded, "symlink target too long");
    }

    target.clear();
    return reader.streamEntry(entry, scratch, [&target](std::span<const std::byte> chunk) {
        target.append(reinterpret_cast<const char*>(chunk.data()), chunk.size());
        return Result<void>{};
    });
}

}
