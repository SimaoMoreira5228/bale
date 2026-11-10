#include "extract/entry_filter.hpp"

#include <algorithm>
#include <utility>

namespace bale {

namespace {

bool globMatch(
    std::string_view pattern,
    std::string_view path,
    std::vector<std::uint8_t>& previous,
    std::vector<std::uint8_t>& current
) {
    previous.assign(path.size() + 1, 0);
    previous[0] = 1;
    current.resize(path.size() + 1);

    std::size_t patternIndex = 0;
    while (patternIndex < pattern.size()) {
        if (pattern[patternIndex] == '*') {
            const bool doubleStar =
                patternIndex + 1 < pattern.size() && pattern[patternIndex + 1] == '*';
            patternIndex += doubleStar ? 2 : 1;

            current[0] = previous[0];
            for (std::size_t pathIndex = 1; pathIndex <= path.size(); ++pathIndex) {
                const bool zero = previous[pathIndex] != 0;
                const bool more =
                    current[pathIndex - 1] != 0 && (doubleStar || path[pathIndex - 1] != '/');
                current[pathIndex] = static_cast<std::uint8_t>(zero || more);
            }
        } else {
            const char token = pattern[patternIndex++];
            current[0] = 0;
            for (std::size_t pathIndex = 1; pathIndex <= path.size(); ++pathIndex) {
                const bool match =
                    token == '?' ? path[pathIndex - 1] != '/' : path[pathIndex - 1] == token;
                current[pathIndex] =
                    static_cast<std::uint8_t>(previous[pathIndex - 1] != 0 && match);
            }
        }
        previous.swap(current);
    }
    return previous[path.size()] != 0;
}

std::string normalizePattern(std::string pattern) {
    std::ranges::replace(pattern, '\\', '/');
    while (pattern.starts_with("./")) {
        pattern.erase(0, 2);
    }
    while (!pattern.empty() && pattern.front() == '/') {
        pattern.erase(0, 1);
    }
    while (!pattern.empty() && pattern.back() == '/') {
        pattern.pop_back();
    }
    return pattern;
}

bool hasWildcard(std::string_view pattern) {
    return pattern.find_first_of("*?") != std::string_view::npos;
}

}

bool matchesArchiveGlob(std::string_view pattern, std::string_view path) {
    std::vector<std::uint8_t> previous;
    std::vector<std::uint8_t> current;
    return globMatch(pattern, path, previous, current);
}

EntryFilter::EntryFilter(std::vector<std::string> includes, std::vector<std::string> excludes) {
    includes_.reserve(includes.size());
    for (auto& pattern : includes) {
        includes_.push_back(normalizePattern(std::move(pattern)));
    }
    excludes_.reserve(excludes.size());
    for (auto& pattern : excludes) {
        excludes_.push_back(normalizePattern(std::move(pattern)));
    }
}

bool EntryFilter::selected(std::string_view path) const {
    if (matchesAny(excludes_, path)) {
        return false;
    }
    if (includes_.empty()) {
        return true;
    }
    return matchesAny(includes_, path);
}

bool EntryFilter::matchesAny(
    const std::vector<std::string>& patterns,
    std::string_view path
) const {
    for (const std::string& pattern : patterns) {
        if (pattern.empty()) {
            continue;
        }
        if (!hasWildcard(pattern)) {
            if (path == pattern) {
                return true;
            }
            if (path.size() > pattern.size() && path.starts_with(pattern) &&
                path[pattern.size()] == '/') {
                return true;
            }
            continue;
        }
        if (globMatch(pattern, path, previous_, current_)) {
            return true;
        }
    }
    return false;
}

}
