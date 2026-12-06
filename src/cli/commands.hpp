#pragma once

#include <span>
#include <string_view>

namespace bale::cli {

int runList(std::span<const std::string_view> arguments);
int runInspect(std::span<const std::string_view> arguments);
int runHistory(std::span<const std::string_view> arguments);
int runTest(std::span<const std::string_view> arguments);
int runRepair(std::span<const std::string_view> arguments);
int runContext(std::span<const std::string_view> arguments);
int runFormats(std::span<const std::string_view> arguments);
int runCreate(std::span<const std::string_view> arguments, bool update = false);
int runConvert(std::span<const std::string_view> arguments);
int runCompact(std::span<const std::string_view> arguments);
int runExtract(std::span<const std::string_view> arguments);

}
