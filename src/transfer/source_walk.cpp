#include "transfer/source_walk.hpp"

#include <algorithm>
#include <string_view>
#include <utility>

namespace bale::transfer {

namespace {

namespace fs = std::filesystem;

fs::path joined(const fs::path& root, std::string_view relative) {
    return root / fs::path(std::u8string(relative.begin(), relative.end()));
}

SourceEntry entryFrom(const WalkEntry& walked, std::string path, fs::path source) {
    SourceEntry entry{
        .path = std::move(path),
        .target = std::string(walked.target),
        .source = std::move(source),
        .size = walked.kind == WalkKind::Regular ? walked.size : 0,
        .mtimeNanoseconds = walked.mtimeNanoseconds,
        .mode = walked.mode,
    };
    if (walked.kind == WalkKind::Directory) {
        entry.kind = EntryKind::Directory;
    } else if (walked.kind == WalkKind::Symlink) {
        entry.kind = EntryKind::Symlink;
    }
    return entry;
}

Result<void> walkInput(const SourceInput& input, const Limits& limits, SourceList& out) {
    WalkOptions options;
    options.limits = limits;
    options.hardLinks = false;
    auto walker = TreeWalker::open(input.path, options);
    if (!walker) {
        return tl::unexpected<Error>(walker.error());
    }

    std::string prefix = input.name.empty() ? std::string() : input.name + '/';
    while (true) {
        auto next = walker->next();
        if (!next) {
            return tl::unexpected<Error>(next.error());
        }
        if (*next == nullptr) {
            break;
        }
        if (out.entries.size() >= limits.maxEntries) {
            return fail(ErrorKind::LimitExceeded, "entry count limit exceeded");
        }

        const WalkEntry& entry = **next;
        out.entries.push_back(entryFrom(entry, prefix + std::string(entry.path), {}));
        if (entry.kind == WalkKind::Regular) {
            out.entries.back().source = joined(input.path, entry.path);
        }
    }

    for (const auto& item : walker->skipped()) {
        out.skipped.push_back(SkippedPath{.path = prefix + item.path, .reason = item.reason});
    }
    return {};
}

Result<void> collect(const SourceInput& input, const Limits& limits, SourceList& out) {
    if (input.name.find('/') != std::string::npos) {
        return fail(ErrorKind::UnsafePath, "input name must be a single path component");
    }

    auto status = statPath(input.path, limits);
    if (!status) {
        return tl::unexpected<Error>(status.error());
    }
    bool directory = status->kind == WalkKind::Directory;
    if (input.name.empty() && !directory) {
        return fail(ErrorKind::UnsafePath, "only a directory input may omit its name");
    }

    if (!input.name.empty()) {
        WalkEntry root{
            .target = status->target,
            .size = status->size,
            .mtimeNanoseconds = status->mtimeNanoseconds,
            .mode = status->mode,
            .kind = status->kind,
        };
        out.entries.push_back(entryFrom(root, input.name, input.path));
    }
    if (!directory) {
        return {};
    }
    return walkInput(input, limits, out);
}

Result<void> checkTotals(const std::vector<SourceEntry>& entries, const Limits& limits) {
    auto duplicate = std::ranges::adjacent_find(entries, {}, &SourceEntry::path);
    if (duplicate != entries.end()) {
        return fail(ErrorKind::Malformed, "two inputs produce the same path");
    }

    Budget budget(limits);
    for (const auto& entry : entries) {
        auto charged = budget.chargeEntry();
        if (charged && entry.kind == EntryKind::Regular) {
            charged = budget.chargeBytes(entry.size);
        }
        if (!charged) {
            return charged;
        }
    }
    return {};
}

}

Result<SourceList> collectSources(std::span<const SourceInput> inputs, const Limits& limits) {
    SourceList list;
    for (const auto& input : inputs) {
        auto collected = collect(input, limits, list);
        if (!collected) {
            return tl::unexpected<Error>(collected.error());
        }
    }

    std::ranges::sort(list.entries, {}, &SourceEntry::path);
    auto totals = checkTotals(list.entries, limits);
    if (!totals) {
        return tl::unexpected<Error>(totals.error());
    }
    return list;
}

}
