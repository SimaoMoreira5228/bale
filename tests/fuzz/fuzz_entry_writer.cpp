#include "fuzz/memory_file.hpp"
#include "transfer/receive/entry_writer.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string>
#include <string_view>
#include <system_error>

#include <unistd.h>

namespace {

namespace transfer = bale::transfer;

std::string_view take(std::string_view& input, std::size_t count) {
    const auto taken = input.substr(0, count);
    input.remove_prefix(taken.size());
    return taken;
}

std::uint8_t takeByte(std::string_view& input) {
    const auto byte = take(input, 1);
    return byte.empty() ? 0 : static_cast<std::uint8_t>(byte.front());
}

void writeEntries(transfer::EntryWriter& writer, std::string_view input) {
    while (!input.empty()) {
        const std::uint8_t flags = takeByte(input);
        transfer::ManifestEntry entry;
        entry.kind = static_cast<transfer::EntryKind>(flags % 3 + 1);
        entry.path = take(input, takeByte(input) % 32);
        if (entry.kind == transfer::EntryKind::Symlink) {
            entry.target = take(input, takeByte(input) % 32);
        }
        const auto content = take(input, takeByte(input));

        std::optional<std::uint64_t> size;
        if ((flags & 0x08) != 0) {
            size = content.size();
        }
        if (!writer.begin(entry, size)) {
            continue;
        }
        const auto bytes = std::as_bytes(std::span(content));
        const std::size_t half = bytes.size() / 2;
        if (!writer.write(bytes.first(half)) || !writer.write(bytes.subspan(half))) {
            writer.abort();
            continue;
        }
        if ((flags & 0x10) != 0) {
            writer.abort();
            continue;
        }
        static_cast<void>(writer.end());
    }
    static_cast<void>(writer.finish());
}

}

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    namespace fs = std::filesystem;
    if (size == 0) {
        return 0;
    }
    static const fs::path scratch = "/dev/shm/bale-fuzz-entry-" + std::to_string(getpid());

    bale::ExtractPolicy policy;
    policy.symlinks = bale::SymlinkPolicy::AllowContained;
    policy.overwrite = static_cast<bale::OverwritePolicy>(data[0] % 3);
    policy.windowsNames = (data[0] & 0x80) != 0;
    policy.limits.maxEntries = 64;
    policy.limits.maxDepth = 8;

    const std::string_view input(reinterpret_cast<const char*>(data + 1), size - 1);
    for (int round = 0; round < 2; ++round) {
        auto writer = transfer::EntryWriter::open(scratch / "root" / "out", policy);
        if (!writer) {
            break;
        }
        writeEntries(*writer, input);
    }

    // SECURITY: nothing may be created beside the destination.
    std::error_code ignored;
    for (const auto& item : fs::directory_iterator(scratch / "root", ignored)) {
        if (item.path().filename() != "out") {
            __builtin_trap();
        }
    }
    fs::remove_all(scratch, ignored);
    return 0;
}
