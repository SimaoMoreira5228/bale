#include "transfer/source/walk.hpp"

#include <algorithm>
#include <string_view>
#include <system_error>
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
    fs::path exclude,
    SourceLinks links
) :
    inputs_(inputs.begin(), inputs.end()), limits_(limits), exclude_(std::move(exclude)),
    links_(links) {
}

void SourceWalk::resolveRoots() {
    for (const auto& input : inputs_) {
        std::error_code error;
        fs::path root = fs::canonical(input.path, error);
        if (!error) {
            roots_.push_back(std::move(root));
        }
    }
}

std::optional<fs::path> SourceWalk::containedFile(const fs::path& link) const {
    std::error_code error;
    fs::path target = fs::canonical(link, error);
    if (error || !fs::is_regular_file(target, error)) {
        return std::nullopt;
    }
    // NOTE: the excluded file is the archive being written, which must not be packed into itself.
    if (!exclude_.empty() && fs::equivalent(target, exclude_, error)) {
        return std::nullopt;
    }

    const bool contained = std::ranges::any_of(roots_, [&target](const fs::path& root) {
        return std::ranges::mismatch(root, target).in1 == root.end();
    });
    if (!contained) {
        return std::nullopt;
    }
    return target;
}

Result<bool> SourceWalk::follow(SourceEntry& entry) {
    auto target = containedFile(entry.source);
    if (!target) {
        list_.skipped.push_back(
            SkippedPath{.path = entry.path, .reason = "symlink does not point at a packed file"}
        );
        return false;
    }

    auto status = statPath(*target, limits_);
    if (!status) {
        return tl::unexpected<Error>(status.error());
    }
    // WORKAROUND: MinGW's canonical does not resolve symlinks.
    if (status->kind != WalkKind::Regular) {
        list_.skipped.push_back(
            SkippedPath{.path = entry.path, .reason = "symlink does not point at a packed file"}
        );
        return false;
    }

    entry.kind = EntryKind::Regular;
    entry.source = std::move(*target);
    entry.target.clear();
    entry.size = status->size;
    entry.mode = status->mode;
    entry.mtimeNanoseconds = status->mtimeNanoseconds;
    return true;
}

Result<void> SourceWalk::add(SourceEntry entry) {
    if (entry.kind == EntryKind::Symlink && links_ == SourceLinks::FollowContained) {
        auto followed = follow(entry);
        if (!followed) {
            return tl::unexpected<Error>(followed.error());
        }
        if (!*followed) {
            return {};
        }
    }

    if (entry.kind == EntryKind::Regular) {
        ++files_;
        bytes_ += entry.size;
    }
    list_.entries.push_back(std::move(entry));
    return {};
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
        auto added = add(entryFrom(root, input.name, input.path));
        if (!added) {
            return added;
        }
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

Result<void> SourceWalk::advance(TreeWalker& walker) {
    auto next = walker.next();
    if (!next) {
        return tl::unexpected<Error>(next.error());
    }
    if (*next == nullptr) {
        for (const auto& item : walker.skipped()) {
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
    if (entry.kind != WalkKind::Directory) {
        source = joined(inputs_[next_ - 1].path, entry.path);
    }
    return add(entryFrom(entry, prefix_ + std::string(entry.path), std::move(source)));
}

Result<bool> SourceWalk::step() {
    if (links_ == SourceLinks::FollowContained && next_ == 0) {
        resolveRoots();
    }

    for (std::size_t visited = 0; visited < stepEntries; ++visited) {
        if (walker_) {
            auto advanced = advance(*walker_);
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
