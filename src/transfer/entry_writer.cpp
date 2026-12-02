#include "transfer/entry_writer.hpp"

#include "security/archive_path.hpp"

#include <system_error>
#include <utility>

namespace bale::transfer {

EntryWriter::EntryWriter(Extractor extractor, const ExtractPolicy& policy) :
    extractor_(std::make_unique<Extractor>(std::move(extractor))),
    filter_(policy.includes, policy.excludes), limits_(policy.limits) {
}

Result<EntryWriter>
EntryWriter::open(const std::filesystem::path& destination, const ExtractPolicy& policy) {
    std::error_code ignored;
    std::filesystem::create_directories(destination, ignored);

    auto extractor = Extractor::open(destination, policy);
    if (!extractor) {
        return tl::unexpected<Error>(extractor.error());
    }
    return EntryWriter(std::move(*extractor), policy);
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

Result<void> EntryWriter::begin(const ManifestEntry& entry) {
    auto raw = std::as_bytes(std::span(entry.path));
    auto path = normalizeArchivePath(raw, PathPolicy{}, limits_, path_);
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
