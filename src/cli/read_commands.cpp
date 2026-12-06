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

int runList(std::span<const std::string_view> arguments) {
    bale::cli::ListOptions options;
    std::string_view archive;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        std::string_view argument = arguments[index];
        if (argument == "--long" || argument == "-l") {
            options.detailed = true;
            continue;
        }
        if (argument == "--json") {
            options.json = true;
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
            options.imageIndex = *parsed;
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
            options.generation = parsed;
            continue;
        }
        if (argument == "--key-file") {
            if (index + 1 == arguments.size()) {
                return usageError("--key-file needs a path");
            }
            options.keyFile = std::string(arguments[++index]);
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
            options.verifyKeys.push_back(*parsed);
            continue;
        }
        if (isOption(argument)) {
            return usageError("unknown option for list");
        }
        if (!archive.empty()) {
            return usageError("list takes one archive");
        }
        archive = argument;
    }

    if (archive.empty()) {
        return usageError("list needs an archive");
    }
    return exitWith(bale::cli::listArchive(archive, options));
}

int runInspect(std::span<const std::string_view> arguments) {
    bale::cli::InspectOptions options;
    std::string_view archive;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        const std::string_view argument = arguments[index];
        if (argument == "--records") {
            options.records = true;
            continue;
        }
        if (isOption(argument)) {
            return usageError("unknown option for inspect");
        }
        if (!archive.empty()) {
            return usageError("inspect takes one archive");
        }
        archive = argument;
    }
    if (archive.empty()) {
        return usageError("inspect needs an archive");
    }
    return exitWith(bale::cli::inspectArchive(archive, options));
}

int runHistory(std::span<const std::string_view> arguments) {
    std::optional<std::string> keyFile;
    bale::cli::VerifyKeys verifyKeys;
    std::string_view archive;
    bool json = false;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        const std::string_view argument = arguments[index];
        if (argument == "--json") {
            json = true;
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
            auto parsed = bale::cli::parseVerifyKey(arguments[++index]);
            if (!parsed) {
                return usageError("invalid --verify-key");
            }
            verifyKeys.push_back(*parsed);
            continue;
        }
        if (isOption(argument)) {
            return usageError("unknown option for history");
        }
        if (!archive.empty()) {
            return usageError("history takes one archive");
        }
        archive = argument;
    }
    if (archive.empty()) {
        return usageError("history needs an archive");
    }
    return exitWith(bale::cli::historyArchive(archive, keyFile, verifyKeys, json));
}

int runTest(std::span<const std::string_view> arguments) {
    std::optional<std::string> keyFile;
    bale::cli::VerifyKeys verifyKeys;
    std::uint32_t imageIndex = 0;
    std::optional<std::uint64_t> generation;
    std::string_view archive;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        std::string_view argument = arguments[index];
        if (argument == "--key-file") {
            if (index + 1 == arguments.size()) {
                return usageError("--key-file needs a path");
            }
            keyFile = std::string(arguments[++index]);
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
        if (isOption(argument)) {
            return usageError("test takes an archive and --key-file");
        }
        if (!archive.empty()) {
            return usageError("test takes exactly one archive");
        }
        archive = argument;
    }
    if (archive.empty()) {
        return usageError("test takes exactly one archive");
    }
    return exitWith(bale::cli::testArchive(archive, keyFile, verifyKeys, imageIndex, generation));
}

int runRepair(std::span<const std::string_view> arguments) {
    std::optional<std::string> keyFile;
    bale::cli::VerifyKeys verifyKeys;
    std::string_view archive;
    for (std::size_t index = 0; index < arguments.size(); ++index) {
        std::string_view argument = arguments[index];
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
        if (isOption(argument)) {
            return usageError("repair takes an archive and --key-file");
        }
        if (!archive.empty()) {
            return usageError("repair takes exactly one archive");
        }
        archive = argument;
    }
    if (archive.empty()) {
        return usageError("repair takes exactly one archive");
    }
    if (isStandardStream(archive)) {
        return usageError("repair needs a writable archive file");
    }
    return exitWith(bale::cli::repairArchive(archive, keyFile, verifyKeys));
}

int runContext(std::span<const std::string_view> arguments) {
    if (arguments.size() != 2) {
        return usageError("context takes an action and one path");
    }
    if (arguments[0] == "add") {
        return exitWith(bale::cli::createArchiveFromPath(arguments[1]));
    }
    if (arguments[0] == "extract-here") {
        return exitWith(bale::cli::extractArchiveHere(arguments[1]));
    }
    if (arguments[0] == "extract-folder") {
        return exitWith(bale::cli::extractArchiveToFolder(arguments[1]));
    }
    return usageError("unknown context action");
}

int runFormats(std::span<const std::string_view> arguments) {
    bool json = false;
    for (const std::string_view argument : arguments) {
        if (argument == "--json") {
            json = true;
            continue;
        }
        return usageError("formats takes --json");
    }
    return exitWith(bale::cli::formatsCommand(json));
}

}
