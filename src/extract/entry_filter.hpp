#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace bale {

[[nodiscard]] bool matchesArchiveGlob(std::string_view pattern, std::string_view path);

class EntryFilter {
  public:
    EntryFilter(std::vector<std::string> includes, std::vector<std::string> excludes);

    [[nodiscard]] bool selected(std::string_view path) const;

  private:
    [[nodiscard]] bool
    matchesAny(const std::vector<std::string>& patterns, std::string_view path) const;

    std::vector<std::string> includes_;
    std::vector<std::string> excludes_;
    mutable std::vector<std::uint8_t> previous_;
    mutable std::vector<std::uint8_t> current_;
};

}
