#include "formats/cpio/writer.hpp"

#include "security/budget.hpp"

namespace bale::cpio {

namespace {

constexpr std::string_view odcMagic = "070707";

constexpr std::uint32_t permissionBits = 07777;
constexpr std::uint32_t regularType = 0100000;
constexpr std::uint32_t directoryType = 0040000;
constexpr std::uint32_t symlinkType = 0120000;

constexpr std::uint64_t maxHex8 = 0xFFFFFFFF;
constexpr std::uint64_t maxOctal6 = 0777777;
constexpr std::uint64_t maxOctal11 = 077777777777;

constexpr int odcShortDigits = 6;
constexpr int odcLongDigits = 11;

std::span<const std::byte> bytesOf(std::string_view text) {
    return std::as_bytes(std::span(text.data(), text.size()));
}

void appendDigits(std::string& out, std::uint64_t value, int digits, int bitsPerDigit) {
    constexpr std::string_view alphabet = "0123456789abcdef";
    std::uint64_t mask = (std::uint64_t{1} << bitsPerDigit) - 1;
    for (int index = digits - 1; index >= 0; --index) {
        out.push_back(alphabet[(value >> (index * bitsPerDigit)) & mask]);
    }
}

Result<std::uint32_t> typeBits(EntryKind kind) {
    switch (kind) {
    case EntryKind::Regular:
        return regularType;
    case EntryKind::Directory:
        return directoryType;
    case EntryKind::Symlink:
        return symlinkType;
    case EntryKind::HardLink:
    case EntryKind::CharDevice:
    case EntryKind::BlockDevice:
    case EntryKind::Fifo:
    case EntryKind::Socket:
    case EntryKind::Other:
        break;
    }
    return fail(ErrorKind::Unsupported, "cpio writer only writes files, directories and symlinks");
}

}

Result<void> Writer::check() const {
    if (failure_) {
        return tl::unexpected<Error>(*failure_);
    }
    if (finished_) {
        return fail(ErrorKind::Malformed, "cpio archive already finished");
    }
    return {};
}

Result<void> Writer::acceptData(std::size_t count) {
    auto usable = check();
    if (!usable) {
        return usable;
    }
    if (count > dataLeft_) {
        return fail(ErrorKind::Malformed, "cpio entry data longer than its size");
    }
    dataLeft_ -= count;
    return {};
}

Result<void> Writer::resolveName(const WriteEntry& entry) {
    if (entry.path == "." && entry.kind == EntryKind::Directory) {
        name_.assign(".");
        return {};
    }

    auto path =
        normalizeArchivePath(bytesOf(entry.path), options_.pathPolicy, bale::Limits{}, normalized_);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (path->directory && entry.kind != EntryKind::Directory) {
        return fail(ErrorKind::UnsafePath, "non-directory cpio path ends with a separator");
    }
    if (path->path == trailerName) {
        return fail(ErrorKind::UnsafePath, "cpio entry name is reserved for the trailer");
    }

    name_.assign(options_.dotPrefix ? "./" : "");
    name_.append(path->path);
    return {};
}

Result<void> Writer::checkRange(const Fields& fields, std::string_view name) const {
    bool newc = options_.format == Format::Newc;
    std::uint64_t maxShort = newc ? maxHex8 : maxOctal6;
    std::uint64_t maxLong = newc ? maxHex8 : maxOctal11;

    if (fields.size > maxLong) {
        return fail(ErrorKind::LimitExceeded, "entry size does not fit in a cpio header");
    }
    if (fields.mtime > maxLong) {
        return fail(ErrorKind::LimitExceeded, "timestamp does not fit in a cpio header");
    }
    if (fields.uid > maxShort || fields.gid > maxShort) {
        return fail(ErrorKind::LimitExceeded, "owner id does not fit in a cpio header");
    }
    if (fields.ino > maxShort) {
        return fail(ErrorKind::LimitExceeded, "too many entries for a cpio archive");
    }
    if (name.size() >= maxShort) {
        return fail(ErrorKind::LimitExceeded, "name does not fit in a cpio header");
    }
    return {};
}

void Writer::appendPadding(std::uint64_t count) {
    record_.append(static_cast<std::size_t>(count), '\0');
}

void Writer::appendHeader(const Fields& fields, std::string_view name) {
    std::uint64_t nameSize = name.size() + 1;

    if (options_.format == Format::Odc) {
        auto shortField = [&](std::uint64_t value) {
            appendDigits(record_, value, odcShortDigits, 3);
        };
        auto longField = [&](std::uint64_t value) {
            appendDigits(record_, value, odcLongDigits, 3);
        };

        record_.append(odcMagic);
        shortField(0);
        shortField(fields.ino);
        shortField(fields.mode);
        shortField(fields.uid);
        shortField(fields.gid);
        shortField(fields.nlink);
        shortField(0);
        longField(fields.mtime);
        shortField(nameSize);
        longField(fields.size);
        record_.append(name);
        record_.push_back('\0');
        return;
    }

    auto field = [&](std::uint64_t value) {
        appendDigits(record_, value, static_cast<int>(fieldLength), 4);
    };

    record_.append(newcMagic);
    field(fields.ino);
    field(fields.mode);
    field(fields.uid);
    field(fields.gid);
    field(fields.nlink);
    field(fields.mtime);
    field(fields.size);
    field(0);
    field(0);
    field(0);
    field(0);
    field(nameSize);
    field(0);
    record_.append(name);
    record_.push_back('\0');
    appendPadding(namePadding(nameSize));
}

Result<std::span<const std::byte>> Writer::encodeEntry(const WriteEntry& entry) {
    auto usable = check();
    if (!usable) {
        return tl::unexpected<Error>(usable.error());
    }
    if (dataLeft_ != 0) {
        return fail(ErrorKind::Malformed, "cpio entry data shorter than its size");
    }

    auto type = typeBits(entry.kind);
    if (!type) {
        return tl::unexpected<Error>(type.error());
    }

    bool symlink = entry.kind == EntryKind::Symlink;
    if (symlink == entry.linkTarget.empty() ||
        entry.linkTarget.find('\0') != std::string_view::npos) {
        return fail(ErrorKind::Malformed, "cpio link target must be set exactly for symlinks");
    }
    if (entry.kind != EntryKind::Regular && entry.size != 0) {
        return fail(ErrorKind::Malformed, "only regular cpio entries carry data");
    }
    if (entry.mtimeSeconds < 0) {
        return fail(ErrorKind::LimitExceeded, "cpio cannot express timestamps before 1970");
    }

    auto resolved = resolveName(entry);
    if (!resolved) {
        return tl::unexpected<Error>(resolved.error());
    }

    Fields fields{
        .ino = entries_ + 1,
        .mode = *type | (entry.mode & permissionBits),
        .uid = entry.uid,
        .gid = entry.gid,
        .nlink = entry.kind == EntryKind::Directory ? 2U : 1U,
        .mtime = static_cast<std::uint64_t>(entry.mtimeSeconds),
        .size = symlink ? entry.linkTarget.size() : entry.size,
    };
    auto inRange = checkRange(fields, name_);
    if (!inRange) {
        return tl::unexpected<Error>(inRange.error());
    }

    record_.clear();
    appendPadding(dataPad_);
    appendHeader(fields, name_);

    std::uint64_t padding = options_.format == Format::Newc ? dataPadding(fields.size) : 0;
    if (symlink) {
        record_.append(entry.linkTarget);
        appendPadding(padding);
        padding = 0;
    }

    ++entries_;
    dataLeft_ = entry.size;
    dataPad_ = padding;
    return bytesOf(record_);
}

Result<std::span<const std::byte>> Writer::encodeTrailer() {
    auto usable = check();
    if (!usable) {
        return tl::unexpected<Error>(usable.error());
    }
    if (dataLeft_ != 0) {
        return fail(ErrorKind::Malformed, "cpio entry data shorter than its size");
    }

    record_.clear();
    appendPadding(dataPad_);
    appendHeader(Fields{}, trailerName);
    finished_ = true;
    return bytesOf(record_);
}

}
