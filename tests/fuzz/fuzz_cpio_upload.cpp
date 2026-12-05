#include "fuzz/memory_file.hpp"
#include "transfer/receive/cpio_receive.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <system_error>

#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    namespace fs = std::filesystem;
    if (size == 0) {
        return 0;
    }
    static const fs::path scratch = "/dev/shm/bale-fuzz-upload-" + std::to_string(getpid());
    const auto destination = scratch / "out";

    bale::ExtractPolicy policy;
    policy.symlinks = bale::SymlinkPolicy::AllowContained;
    policy.overwrite = bale::OverwritePolicy::Replace;
    policy.limits.maxEntries = 64;
    policy.limits.maxTotalBytes = std::uint64_t{4} << 20;
    policy.limits.maxEntryBytes = std::uint64_t{1} << 20;
    policy.limits.maxDepth = 8;

    const std::size_t piece = std::size_t{data[0]} * 17 + 1;
    auto rest = bale::fuzz::bytesOf(data + 1, size - 1);
    {
        auto receive = bale::transfer::CpioReceive::open(destination, policy);
        if (!receive) {
            return 0;
        }
        while (!rest.empty()) {
            const auto chunk = rest.first(std::min(piece, rest.size()));
            if (!receive->write(chunk)) {
                break;
            }
            rest = rest.subspan(chunk.size());
        }
        static_cast<void>(receive->finish());
    }

    std::error_code ignored;
    fs::remove_all(scratch, ignored);
    return 0;
}
