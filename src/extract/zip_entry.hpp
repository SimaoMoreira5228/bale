#pragma once

#include "base/error.hpp"
#include "extract/extractor.hpp"
#include "formats/zip/reader.hpp"

#include <cstddef>
#include <span>
#include <string>

namespace bale {

[[nodiscard]] EntryMetadata zipMetadata(const zip::Entry& entry);

[[nodiscard]] bool isZipSymlink(const zip::Entry& entry);

[[nodiscard]] Result<void> readZipLinkTarget(
    zip::Reader& reader,
    const zip::Entry& entry,
    std::span<std::byte> scratch,
    std::string& target
);

}
