#include "transfer/receive/zip_receive.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>

#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    namespace fs = std::filesystem;
    if (size == 0) {
        return 0;
    }
    static const fs::path scratch = "/dev/shm/bale-fuzz-zip-" + std::to_string(getpid());
    fs::create_directories(scratch);
    const auto archive = scratch / "in.zip";
    std::ofstream(archive, std::ios::binary)
        .write(reinterpret_cast<const char*>(data + 1), static_cast<std::streamsize>(size - 1));

    bale::ExtractPolicy policy;
    policy.symlinks = bale::SymlinkPolicy::AllowContained;
    policy.overwrite = static_cast<bale::OverwritePolicy>(data[0] % 3);
    policy.windowsNames = (data[0] & 0x80) != 0;
    policy.limits.maxEntries = 64;
    policy.limits.maxTotalBytes = std::uint64_t{4} << 20;
    policy.limits.maxEntryBytes = std::uint64_t{1} << 20;
    policy.limits.maxDepth = 8;

    // NOTE: the second round extracts over the first one's output.
    for (int round = 0; round < 2; ++round) {
        auto receive = bale::transfer::ZipReceive::open(archive, policy.limits);
        if (!receive || !receive->start(scratch / "out", policy)) {
            break;
        }
        while (true) {
            auto done = receive->step();
            if (!done || *done) {
                break;
            }
        }
    }

    std::error_code ignored;
    fs::remove_all(scratch, ignored);
    return 0;
}
