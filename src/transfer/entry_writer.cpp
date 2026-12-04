#include "transfer/entry_writer.hpp"

#include "fswalk/tree_walker.hpp"

#include <algorithm>
#include <system_error>
#include <utility>

namespace bale::transfer {

namespace {

std::filesystem::path joined(const std::filesystem::path& root, std::string_view relative) {
    return root / std::filesystem::path(std::u8string(relative.begin(), relative.end()));
}

}

EntryWriter::EntryWriter(
    Extractor extractor,
    std::filesystem::path destination,
    const ExtractPolicy& policy
) :
    extractor_(std::make_unique<Extractor>(std::move(extractor))),
    filter_(policy.includes, policy.excludes), limits_(policy.limits),
    destination_(std::move(destination)), overwrite_(policy.overwrite), symlinks_(policy.symlinks) {
}

Result<EntryWriter>
EntryWriter::open(const std::filesystem::path& destination, const ExtractPolicy& policy) {
    std::error_code ignored;
    std::filesystem::create_directories(destination, ignored);

    auto extractor = Extractor::open(destination, policy);
    if (!extractor) {
        return tl::unexpected<Error>(extractor.error());
    }
    return EntryWriter(std::move(*extractor), destination, policy);
}

void EntryWriter::count(const EntryResult& result) {
    if (result.outcome == EntryOutcome::Extracted) {
        ++progress_.extracted;
    } else if (result.outcome == EntryOutcome::Skipped) {
        ++progress_.skipped;
    } else {
        ++progress_.filtered;
    }
}

Result<ArchivePath> EntryWriter::normalize(const ManifestEntry& entry) {
    auto raw = std::as_bytes(std::span(entry.path));
    return normalizeArchivePath(raw, PathPolicy{}, limits_, path_);
}

Result<std::optional<File>> EntryWriter::openExisting(const ManifestEntry& entry) {
    if (overwrite_ != OverwritePolicy::Never || entry.kind != EntryKind::Regular) {
        return std::nullopt;
    }
    auto path = normalize(entry);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!filter_.selected(path->path)) {
        return std::nullopt;
    }

    auto file = File::openRegularBeneath(destination_, joined({}, path->path));
    if (!file) {
        return std::nullopt;
    }
    auto size = file->size();
    if (!size) {
        return tl::unexpected<Error>(size.error());
    }
    if (*size != entry.size) {
        return std::nullopt;
    }
    return std::move(*file);
}

Result<bool> EntryWriter::keepExistingLink(const ManifestEntry& entry) {
    if (overwrite_ != OverwritePolicy::Never || symlinks_ != SymlinkPolicy::AllowContained ||
        entry.kind != EntryKind::Symlink) {
        return false;
    }
    auto path = normalize(entry);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!filter_.selected(path->path)) {
        return false;
    }

    auto existing = statPath(joined(destination_, path->path), limits_);
    if (!existing || existing->kind != WalkKind::Symlink) {
        return false;
    }
    auto depth = static_cast<std::uint32_t>(std::ranges::count(path->path, '/'));
    auto target = extractor_->normalizeLinkTarget(entry.target, depth);
    if (!target) {
        return tl::unexpected<Error>(target.error());
    }
    if (existing->target != *target) {
        return false;
    }
    countUnchanged();
    return true;
}

Result<void> EntryWriter::begin(const ManifestEntry& entry) {
    auto path = normalize(entry);
    if (!path) {
        return tl::unexpected<Error>(path.error());
    }
    if (!filter_.selected(path->path)) {
        ++progress_.filtered;
        return {};
    }

    EntryMetadata metadata{.mode = entry.mode, .mtimeNanoseconds = entry.mtimeNanoseconds};
    if (entry.kind == EntryKind::Regular) {
        auto file = extractor_->beginFile(*path, metadata);
        if (!file) {
            return tl::unexpected<Error>(file.error());
        }
        file_.emplace(std::move(*file));
        return {};
    }

    auto created = entry.kind == EntryKind::Directory
        ? extractor_->createDirectory(*path, metadata)
        : extractor_->createSymlink(*path, entry.target, metadata);
    if (!created) {
        return tl::unexpected<Error>(created.error());
    }
    count(*created);
    return {};
}

Result<void> EntryWriter::write(std::span<const std::byte> data) {
    if (!file_) {
        return {};
    }
    auto written = file_->write(data);
    if (written && !file_->skipping()) {
        progress_.bytes += data.size();
    }
    return written;
}

Result<void> EntryWriter::end() {
    if (!file_) {
        return {};
    }
    auto committed = file_->commit();
    file_.reset();
    if (!committed) {
        return tl::unexpected<Error>(committed.error());
    }
    count(*committed);
    return {};
}

}
