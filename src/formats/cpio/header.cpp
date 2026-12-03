#include "formats/cpio/header.hpp"

#include "base/checked.hpp"

#include <array>

namespace bale::cpio {

namespace {

constexpr std::uint32_t fileTypeMask = 0170000;
constexpr std::uint32_t socketType = 0140000;
constexpr std::uint32_t symlinkType = 0120000;
constexpr std::uint32_t regularType = 0100000;
constexpr std::uint32_t blockType = 0060000;
constexpr std::uint32_t directoryType = 0040000;
constexpr std::uint32_t charType = 0020000;
constexpr std::uint32_t fifoType = 0010000;

Result<std::uint64_t> parseHex(std::span<const std::byte> field, std::uint64_t at) {
    std::uint64_t value = 0;
    for (std::byte byte : field) {
        auto digit = static_cast<char>(byte);
        std::uint64_t nibble = 0;
        if (digit >= '0' && digit <= '9') {
            nibble = static_cast<std::uint64_t>(digit - '0');
        } else if (digit >= 'a' && digit <= 'f') {
            nibble = static_cast<std::uint64_t>(digit - 'a') + 10;
        } else if (digit >= 'A' && digit <= 'F') {
            nibble = static_cast<std::uint64_t>(digit - 'A') + 10;
        } else {
            return fail(ErrorKind::Malformed, "invalid cpio hex field", at);
        }

        if (value > (0xFFFFFFFFFFFFFFFFULL >> 4)) {
            return fail(ErrorKind::Malformed, "cpio numeric field overflows", at);
        }
        value = (value << 4) | nibble;
    }
    return value;
}

Result<std::uint64_t> parseOctal(std::span<const std::byte> field, std::uint64_t at) {
    std::uint64_t value = 0;
    for (std::byte byte : field) {
        auto digit = static_cast<char>(byte);
        if (digit < '0' || digit > '7') {
            return fail(ErrorKind::Malformed, "invalid cpio octal field", at);
        }
        value = (value << 3) | static_cast<std::uint64_t>(digit - '0');
    }
    return value;
}

EntryKind entryKind(std::uint32_t mode) {
    switch (mode & fileTypeMask) {
    case regularType:
        return EntryKind::Regular;
    case directoryType:
        return EntryKind::Directory;
    case symlinkType:
        return EntryKind::Symlink;
    case blockType:
        return EntryKind::BlockDevice;
    case charType:
        return EntryKind::CharDevice;
    case fifoType:
        return EntryKind::Fifo;
    case socketType:
        return EntryKind::Socket;
    default:
        return EntryKind::Other;
    }
}

}

namespace {

struct OdcField {
    std::size_t offset = 0;
    std::size_t length = 0;
};

constexpr std::array<OdcField, 9> odcFields{{
    {6, 6},
    {12, 6},
    {18, 6},
    {24, 6},
    {30, 6},
    {36, 6},
    {42, 6},
    {48, 11},
    {65, 11},
}};

constexpr OdcField odcNameSize{59, 6};

Result<Header> parseOdc(std::span<const std::byte> body, std::uint64_t offset) {
    std::array<std::uint64_t, odcFields.size()> values{};
    for (std::size_t index = 0; index < odcFields.size(); ++index) {
        const auto field = odcFields[index];
        auto value = parseOctal(body.subspan(field.offset, field.length), offset + field.offset);
        if (!value) {
            return tl::unexpected<Error>(value.error());
        }
        values[index] = *value;
    }
    const auto [dev, ino, mode, uid, gid, nlink, rdev, mtime, size] = values;

    Header parsed;
    parsed.variant = Variant::Odc;
    parsed.size = size;
    parsed.ino = ino;
    parsed.nlink = nlink;
    parsed.uid = uid;
    parsed.gid = gid;
    parsed.mtimeSeconds = static_cast<std::int64_t>(mtime);
    parsed.mode = static_cast<std::uint32_t>(mode);
    parsed.fsMinor = static_cast<std::uint32_t>(dev);
    parsed.devMajor = static_cast<std::uint32_t>(rdev >> 8);
    parsed.devMinor = static_cast<std::uint32_t>(rdev & 0xFF);
    parsed.kind = entryKind(parsed.mode);
    return parsed;
}

}

bool looksLikeCpio(std::span<const std::byte> head) {
    return variantOf(head).has_value();
}

Result<Variant> variantOf(std::span<const std::byte> head, std::uint64_t offset) {
    if (head.size() >= magicLength) {
        std::string_view magic(reinterpret_cast<const char*>(head.data()), magicLength);
        if (magic == odcMagic) {
            return Variant::Odc;
        }
        if (magic == newcMagic) {
            return Variant::Newc;
        }
        if (magic == crcMagic) {
            return Variant::Crc;
        }
    }
    return fail(ErrorKind::Malformed, "unknown cpio magic", offset);
}

Result<std::uint64_t> parseNameSize(std::span<const std::byte> header, std::uint64_t offset) {
    auto variant = variantOf(header, offset);
    if (!variant) {
        return tl::unexpected<Error>(variant.error());
    }
    if (header.size() < headerBytes(*variant)) {
        return fail(ErrorKind::Truncated, "cpio header is incomplete", offset);
    }
    if (*variant == Variant::Odc) {
        auto field = header.subspan(odcNameSize.offset, odcNameSize.length);
        return parseOctal(field, offset + odcNameSize.offset);
    }
    return parseHex(header.subspan(namesizeOffset, fieldLength), offset + namesizeOffset);
}

Result<Header> parseHeader(
    std::span<const std::byte> header,
    std::string_view name,
    std::uint64_t offset,
    std::uint64_t dataOffset
) {
    auto variant = variantOf(header, offset);
    if (!variant) {
        return tl::unexpected<Error>(variant.error());
    }
    if (header.size() < headerBytes(*variant)) {
        return fail(ErrorKind::Truncated, "cpio header is incomplete", offset);
    }
    if (*variant == Variant::Odc) {
        auto parsed = parseOdc(header, offset);
        if (parsed) {
            parsed->name = name;
            parsed->dataOffset = dataOffset;
            parsed->trailer = name == trailerName;
        }
        return parsed;
    }

    auto body = header;
    auto field = [&](std::size_t at) {
        return parseHex(body.subspan(at, fieldLength), offset + at);
    };

    auto ino = field(inoOffset);
    if (!ino) {
        return tl::unexpected<Error>(ino.error());
    }

    auto mode = field(modeOffset);
    if (!mode) {
        return tl::unexpected<Error>(mode.error());
    }

    auto uid = field(uidOffset);
    if (!uid) {
        return tl::unexpected<Error>(uid.error());
    }

    auto gid = field(gidOffset);
    if (!gid) {
        return tl::unexpected<Error>(gid.error());
    }

    auto nlink = field(nlinkOffset);
    if (!nlink) {
        return tl::unexpected<Error>(nlink.error());
    }

    auto mtime = field(mtimeOffset);
    if (!mtime) {
        return tl::unexpected<Error>(mtime.error());
    }

    auto filesize = field(filesizeOffset);
    if (!filesize) {
        return tl::unexpected<Error>(filesize.error());
    }

    auto devMajor = field(devMajorOffset);
    if (!devMajor) {
        return tl::unexpected<Error>(devMajor.error());
    }

    auto devMinor = field(devMinorOffset);
    if (!devMinor) {
        return tl::unexpected<Error>(devMinor.error());
    }

    auto rdevMajor = field(rdevMajorOffset);
    if (!rdevMajor) {
        return tl::unexpected<Error>(rdevMajor.error());
    }

    auto rdevMinor = field(rdevMinorOffset);
    if (!rdevMinor) {
        return tl::unexpected<Error>(rdevMinor.error());
    }

    auto check = field(checkOffset);
    if (!check) {
        return tl::unexpected<Error>(check.error());
    }

    auto narrowed =
        [&](std::uint64_t value, std::size_t at, const char* what) -> Result<std::uint32_t> {
        auto cast = checkedCast<std::uint32_t>(value);
        if (!cast) {
            return fail(ErrorKind::Malformed, what, offset + at);
        }
        return *cast;
    };

    auto fileMode = narrowed(*mode, modeOffset, "cpio mode out of range");
    if (!fileMode) {
        return tl::unexpected<Error>(fileMode.error());
    }

    auto checksum = narrowed(*check, checkOffset, "cpio checksum out of range");
    if (!checksum) {
        return tl::unexpected<Error>(checksum.error());
    }

    auto major = narrowed(*rdevMajor, rdevMajorOffset, "cpio device number out of range");
    if (!major) {
        return tl::unexpected<Error>(major.error());
    }

    auto minor = narrowed(*rdevMinor, rdevMinorOffset, "cpio device number out of range");
    if (!minor) {
        return tl::unexpected<Error>(minor.error());
    }

    auto filesystemMajor = narrowed(*devMajor, devMajorOffset, "cpio device number out of range");
    if (!filesystemMajor) {
        return tl::unexpected<Error>(filesystemMajor.error());
    }

    auto filesystemMinor = narrowed(*devMinor, devMinorOffset, "cpio device number out of range");
    if (!filesystemMinor) {
        return tl::unexpected<Error>(filesystemMinor.error());
    }

    auto seconds = checkedCast<std::int64_t>(*mtime);
    if (!seconds) {
        return fail(ErrorKind::Malformed, "cpio timestamp out of range", offset + mtimeOffset);
    }

    Header parsed;
    parsed.name = name;
    parsed.dataOffset = dataOffset;
    parsed.size = *filesize;
    parsed.ino = *ino;
    parsed.nlink = *nlink;
    parsed.uid = *uid;
    parsed.gid = *gid;
    parsed.mtimeSeconds = *seconds;
    parsed.mode = *fileMode;
    parsed.fsMajor = *filesystemMajor;
    parsed.fsMinor = *filesystemMinor;
    parsed.devMajor = *major;
    parsed.devMinor = *minor;
    parsed.check = *checksum;
    parsed.checksum = *variant == Variant::Crc;
    parsed.variant = *variant;
    parsed.kind = entryKind(*fileMode);
    parsed.trailer = name == trailerName;
    return parsed;
}

std::uint64_t namePadding(Variant variant, std::uint64_t namesize) {
    return variant == Variant::Odc ? 0 : (4 - (headerSize + namesize) % 4) % 4;
}

std::uint64_t dataPadding(Variant variant, std::uint64_t size) {
    return variant == Variant::Odc ? 0 : (4 - size % 4) % 4;
}

bool namesRoot(std::string_view name) {
    while (name.starts_with("./")) {
        name.remove_prefix(2);
    }
    return name == "." || name.empty();
}

}
