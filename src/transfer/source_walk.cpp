#include "transfer/source_walk.hpp"

#include <algorithm>
#include <string_view>
#include <utility>

namespace bale::transfer {

namespace {

namespace fs = std::filesystem;

constexpr std::size_t stepEntries = 512;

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

SourceWalk::SourceWalk(
    std::span<const SourceInput> inputs,
    const Limits& limits,
    fs::path exclude
) : inputs_(inputs.begin(), inputs.end()), limits_(limits), exclude_(std::move(exclude)) {
}

void SourceWalk::add(SourceEntry entry) {
    if (entry.kind == EntryKind::Regular) {
        ++files_;
        bytes_ += entry.size;
    }
    list_.entries.push_back(std::move(entry));
}

Result<void> SourceWalk::openInput(const SourceInput& input) {
    if (input.name.find('/') != std::string::npos) {
        return fail(ErrorKind::UnsafePath, "input name must be a single path component");
    }

    auto status = statPath(input.path, limits_);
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
        add(entryFrom(root, input.name, input.path));
    }
    if (!directory) {
        return {};
    }

    WalkOptions options;
    options.limits = limits_;
    options.exclude = exclude_;
    options.hardLinks = false;
    auto walker = TreeWalker::open(input.path, options);
    if (!walker) {
        return tl::unexpected<Error>(walker.error());
    }
    walker_.emplace(std::move(*walker));
    prefix_ = input.name.empty() ? std::string() : input.name + '/';
    return {};
}

Result<void> SourceWalk::advance() {
    auto next = walker_->next();
    if (!next) {
        return tl::unexpected<Error>(next.error());
    }
    if (*next == nullptr) {
        for (const auto& item : walker_->skipped()) {
            list_.skipped.push_back(
                SkippedPath{.path = prefix_ + item.path, .reason = item.reason}
            );
        }
        walker_.reset();
        return {};
    }
    if (list_.entries.size() >= limits_.maxEntries) {
        return fail(ErrorKind::LimitExceeded, "entry count limit exceeded");
    }

    const WalkEntry& entry = **next;
    fs::path source;
    if (entry.kind == WalkKind::Regular) {
        source = joined(inputs_[next_ - 1].path, entry.path);
    }
    add(entryFrom(entry, prefix_ + std::string(entry.path), std::move(source)));
    return {};
}

Result<bool> SourceWalk::step() {
    for (std::size_t visited = 0; visited < stepEntries; ++visited) {
        if (walker_) {
            auto advanced = advance();
            if (!advanced) {
                return tl::unexpected<Error>(advanced.error());
            }
            continue;
        }
        if (next_ == inputs_.size()) {
            break;
        }
        auto opened = openInput(inputs_[next_++]);
        if (!opened) {
            return tl::unexpected<Error>(opened.error());
        }
    }
    if (walker_ || next_ != inputs_.size()) {
        return false;
    }

    std::ranges::sort(list_.entries, {}, &SourceEntry::path);
    auto totals = checkTotals(list_.entries, limits_);
    if (!totals) {
        return tl::unexpected<Error>(totals.error());
    }
    return true;
}

}
