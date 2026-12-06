#include "cli/archives/commands.hpp"
#include "cli/archives/input.hpp"
#include "cli/archives/unlock.hpp"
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

#include "cli/arguments.hpp"
#include "cli/commands.hpp"

namespace {

using namespace bale::cli;

int run(std::span<const std::string_view> argv) {
    if (argv.size() < 2) {
        return usageError("missing command");
    }
    auto arguments = argv.subspan(1);
    std::string_view command = arguments.front();
    auto rest = std::span<const std::string_view>(arguments).subspan(1);
    auto expanded = expandOptionValues(rest);
    auto options = std::span<const std::string_view>(expanded);
    if (command == "list") {
        return runList(options);
    }
    if (command == "create") {
        return runCreate(options);
    }
    if (command == "update") {
        return runCreate(options, true);
    }
    if (command == "compact") {
        return runCompact(options);
    }
    if (command == "convert") {
        return runConvert(options);
    }
    if (command == "info") {
        std::optional<std::string> keyFile;
        bale::cli::VerifyKeys verifyKeys;
        std::string_view archive;
        bool json = false;
        std::optional<std::uint64_t> generation;
        for (std::size_t index = 0; index < options.size(); ++index) {
            if (options[index] == "--json") {
                json = true;
                continue;
            }
            if (options[index] == "--generation") {
                if (index + 1 == options.size()) {
                    return usageError("--generation needs a number");
                }
                auto parsed = parseGeneration(options[++index]);
                if (!parsed) {
                    return usageError("--generation needs a positive number");
                }
                generation = parsed;
                continue;
            }
            if (options[index] == "--key-file") {
                if (index + 1 == options.size()) {
                    return usageError("--key-file needs a path");
                }
                keyFile = std::string(options[++index]);
                continue;
            }
            if (options[index] == "--verify-key") {
                if (index + 1 == options.size()) {
                    return usageError("--verify-key needs a key");
                }
                ++index;
                auto parsed = bale::cli::parseVerifyKey(options[index]);
                if (!parsed) {
                    return usageError("invalid --verify-key");
                }
                verifyKeys.push_back(*parsed);
                continue;
            }
            if (isOption(options[index]) || !archive.empty()) {
                return usageError("info takes exactly one archive and --key-file");
            }
            archive = options[index];
        }
        if (archive.empty()) {
            return usageError("info takes exactly one archive");
        }
        return exitWith(bale::cli::describeArchive(archive, keyFile, verifyKeys, json, generation));
    }
    if (command == "history") {
        return runHistory(options);
    }
    if (command == "inspect") {
        return runInspect(options);
    }
    if (command == "test") {
        return runTest(options);
    }
    if (command == "repair") {
        return runRepair(options);
    }
    if (command == "extract") {
        return runExtract(options);
    }
    if (command == "context") {
        return runContext(options);
    }
    if (command == "formats") {
        return runFormats(options);
    }
    if (command == "help" || command == "--help" || command == "-h") {
        std::print("{}", usage);
        return exitWith(ExitCode::Ok);
    }
    return usageError("unknown command");
}

}

#ifdef _WIN32
std::optional<std::string> toUtf8(std::wstring_view value) {
    if (value.empty()) {
        return std::string{};
    }
    if (std::cmp_greater(value.size(), std::numeric_limits<int>::max())) {
        return std::nullopt;
    }

    int wideLength = static_cast<int>(value.size());
    int byteLength = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        value.data(),
        wideLength,
        nullptr,
        0,
        nullptr,
        nullptr
    );
    if (byteLength <= 0) {
        return std::nullopt;
    }

    std::string result(static_cast<std::size_t>(byteLength), '\0');
    int converted = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        value.data(),
        wideLength,
        result.data(),
        byteLength,
        nullptr,
        nullptr
    );
    if (converted != byteLength) {
        return std::nullopt;
    }
    return result;
}

int wmain(int argc, wchar_t** argv) {
    try {
        std::vector<std::string> storage;
        storage.reserve(static_cast<std::size_t>(argc));
        for (int index = 0; index < argc; ++index) {
            auto converted = toUtf8(argv[index]);
            if (!converted) {
                return usageError("command line contains invalid UTF-16");
            }
            storage.push_back(std::move(*converted));
        }

        std::vector<std::string_view> arguments;
        arguments.reserve(storage.size());
        for (const auto& value : storage) {
            arguments.push_back(value);
        }
        return run(arguments);
    } catch (const std::exception& error) {
        std::fputs("bale: internal error: ", stderr);
        std::fputs(error.what(), stderr);
        std::fputs("\n", stderr);
        return exitWith(ExitCode::Io);
    }
}
#else
int main(int argc, char** argv) {
    try {
        std::vector<std::string_view> arguments;
        arguments.reserve(static_cast<std::size_t>(argc));
        for (int index = 0; index < argc; ++index) {
            arguments.emplace_back(argv[index]);
        }
        return run(arguments);
    } catch (const std::exception& error) {
        std::fputs("bale: internal error: ", stderr);
        std::fputs(error.what(), stderr);
        std::fputs("\n", stderr);
        return exitWith(ExitCode::Io);
    }
}
#endif
