#include "cli/archives/input.hpp"

#include "base/checked.hpp"
#include "cli/archives/filesystem_path.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace bale::cli {

namespace {

constexpr std::uint64_t maxStandardInputBytes = std::uint64_t{32} << 30;
constexpr std::size_t spoolChunkBytes = std::size_t{256} << 10;
constexpr std::string_view standardStream = "-";

struct StandardInput {
    std::optional<File> file;
};

StandardInput& standardInput() {
    static StandardInput input;
    return input;
}

Result<File> spoolStandardInput(StandardInput& input, File source) {
    auto created = File::createTemporary();
    if (!created) {
        return tl::unexpected<Error>(created.error());
    }

    std::vector<std::byte> buffer(spoolChunkBytes);
    std::uint64_t total = 0;
    while (true) {
        auto count = source.readSome(buffer);
        if (!count) {
            return tl::unexpected<Error>(count.error());
        }
        if (*count == 0) {
            break;
        }

        auto next = checkedAdd(total, static_cast<std::uint64_t>(*count));
        if (!next || *next > maxStandardInputBytes) {
            return fail(ErrorKind::LimitExceeded, "standard input exceeds the spool limit");
        }

        auto written = created->append(std::span(buffer).first(*count));
        if (!written) {
            return tl::unexpected<Error>(written.error());
        }
        total = *next;
    }

    auto rewound = created->rewind();
    if (!rewound) {
        return tl::unexpected<Error>(rewound.error());
    }
    input.file = std::move(*created);
    return input.file->duplicate();
}

}

bool isStandardStream(std::string_view path) {
    return path == standardStream;
}

bool supportsStreamingOutput(OutputFormat format) {
    switch (format) {
    case OutputFormat::Bale:
    case OutputFormat::Tar:
    case OutputFormat::TarGzip:
    case OutputFormat::TarZstd:
        return true;
    case OutputFormat::Zip:
    case OutputFormat::SevenZip:
        return false;
    }
    return false;
}

Result<File> openInputFile(std::string_view path) {
    if (!isStandardStream(path)) {
        return File::openRead(pathFromUtf8(path));
    }

    auto& input = standardInput();
    if (!input.file) {
        auto source = File::openStandardInput();
        if (!source) {
            return tl::unexpected<Error>(source.error());
        }
        if (source->seekable()) {
            auto rewound = source->rewind();
            if (!rewound) {
                return tl::unexpected<Error>(rewound.error());
            }
            input.file = std::move(*source);
        } else {
            return spoolStandardInput(input, std::move(*source));
        }
    }
    return input.file->duplicate();
}

Result<File> openOutputFile(std::string_view path) {
    if (isStandardStream(path)) {
        return File::openStandardOutput();
    }
    return File::createNew(pathFromUtf8(path));
}

}
