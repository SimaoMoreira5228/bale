#pragma once

#include "base/error.hpp"
#include "cli/archives/output.hpp"
#include "io/file.hpp"

#include <string_view>

namespace bale::cli {

[[nodiscard]] bool isStandardStream(std::string_view path);

[[nodiscard]] bool supportsStreamingOutput(OutputFormat format);

[[nodiscard]] Result<File> openInputFile(std::string_view path);
[[nodiscard]] Result<File> openOutputFile(std::string_view path);

}
