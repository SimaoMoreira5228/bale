#include "cli/archives/commands.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/unlock.hpp"
#include "cli/arguments.hpp"
#include "cli/commands.hpp"
#include "cli/commands/formats.hpp"

#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <limits>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace bale::cli {

int runExtract(std::span<const std::string_view> arguments) {
    bale::ExtractPolicy policy;
    std::string_view archive;
    std::string_view output = ".";
    std::optional<std::string> keyFile;
    bale::cli::VerifyKeys verifyKeys;
    std::uint32_t imageIndex = 0;
    std::optional<std::uint64_t> generation;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        std::string_view argument = arguments[index];
        if (argument == "-o" || argument == "--output") {
            if (index + 1 == arguments.size()) {
                return usageError("--output needs a directory");
            }
            ++index;
            output = arguments[index];
            continue;
        }
        if (argument == "--image") {
            if (index + 1 == arguments.size()) {
                return usageError("--image needs an index");
            }
            auto parsed = parseImageIndex(arguments[++index]);
            if (!parsed) {
                return usageError("--image needs a positive index");
            }
            imageIndex = *parsed;
            continue;
        }
        if (argument == "--generation") {
            if (index + 1 == arguments.size()) {
                return usageError("--generation needs a number");
            }
            auto parsed = parseGeneration(arguments[++index]);
            if (!parsed) {
                return usageError("--generation needs a positive number");
            }
            generation = parsed;
            continue;
        }
        if (argument == "--key-file") {
            if (index + 1 == arguments.size()) {
                return usageError("--key-file needs a path");
            }
            keyFile = std::string(arguments[++index]);
            continue;
        }
        if (argument == "--verify-key") {
            if (index + 1 == arguments.size()) {
                return usageError("--verify-key needs a key");
            }
            ++index;
            auto parsed = bale::cli::parseVerifyKey(arguments[index]);
            if (!parsed) {
                return usageError("invalid --verify-key");
            }
            verifyKeys.push_back(*parsed);
            continue;
        }
        if (argument == "--replace") {
            policy.overwrite = bale::OverwritePolicy::Replace;
            continue;
        }
        if (argument == "--skip-existing") {
            policy.overwrite = bale::OverwritePolicy::Skip;
            continue;
        }
        if (argument == "--portable-names") {
            policy.windowsNames = true;
            continue;
        }
        if (argument == "--same-owner") {
            policy.restoreOwnership = true;
            continue;
        }
        if (argument == "--special-mode-bits") {
            policy.restoreSpecialModeBits = true;
            continue;
        }
        if (argument == "--allow-symlinks") {
            policy.symlinks = bale::SymlinkPolicy::AllowContained;
            continue;
        }
        if (argument == "--include" || argument == "--exclude") {
            if (index + 1 == arguments.size()) {
                return usageError("--include and --exclude need a pattern");
            }
            ++index;
            if (arguments[index].empty()) {
                return usageError("--include and --exclude patterns must not be empty");
            }
            if (argument == "--include") {
                policy.includes.emplace_back(arguments[index]);
            } else {
                policy.excludes.emplace_back(arguments[index]);
            }
            continue;
        }
        if (argument == "--sync") {
            policy.durable = true;
            continue;
        }
        if (argument == "--max-total" || argument == "--max-entry" || argument == "--max-entries") {
            if (index + 1 == arguments.size()) {
                return usageError("--max-total, --max-entry and --max-entries need a number");
            }
            auto parsed = parseByteCount(arguments[++index]);
            if (!parsed || *parsed == 0) {
                return usageError("limits must be positive numbers, sizes take K, M, G or T");
            }
            if (argument == "--max-total") {
                policy.limits.maxTotalBytes = *parsed;
            } else if (argument == "--max-entry") {
                policy.limits.maxEntryBytes = *parsed;
            } else {
                policy.limits.maxEntries = *parsed;
            }
            continue;
        }
        if (isOption(argument)) {
            return usageError("unknown option for extract");
        }
        if (!archive.empty()) {
            return usageError("extract takes one archive");
        }
        archive = argument;
    }

    if (archive.empty()) {
        return usageError("extract needs an archive");
    }
    return exitWith(
        bale::cli::extractArchive(
            archive,
            output,
            policy,
            keyFile,
            verifyKeys,
            imageIndex,
            generation
        )
    );
}

}
