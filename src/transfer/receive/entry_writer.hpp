#pragma once

#include "base/error.hpp"
#include "extract/entry_filter.hpp"
#include "extract/extractor.hpp"
#include "security/archive_path.hpp"
#include "transfer/chunks/manifest.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>

namespace bale::transfer {

struct WriteProgress {
    std::uint64_t extracted = 0;
    std::uint64_t skipped = 0;
    std::uint64_t filtered = 0;
    std::uint64_t unchanged = 0;
    std::uint64_t bytes = 0;
};

class EntryWriter {
  public:
    [[nodiscard]] static Result<EntryWriter>
    open(const std::filesystem::path& destination, const ExtractPolicy& policy);

    EntryWriter(const EntryWriter&) = delete;
    EntryWriter& operator=(const EntryWriter&) = delete;
    EntryWriter(EntryWriter&&) noexcept = default;
    EntryWriter& operator=(EntryWriter&&) = delete;
    ~EntryWriter() = default;

    // NOTE: size is the content length when the sender states it before the data.
    [[nodiscard]] Result<void>
    begin(const ManifestEntry& entry, std::optional<std::uint64_t> size = std::nullopt);

    [[nodiscard]] bool needsData() const {
        return file_ && !file_->skipping();
    }

    [[nodiscard]] Result<void> write(std::span<const std::byte> data);

    [[nodiscard]] Result<void> end();

    void abort() {
        file_.reset();
    }

    void skip() {
        ++progress_.skipped;
    }

    [[nodiscard]] Result<void> finish() {
        return extractor_->finish();
    }

    [[nodiscard]] const WriteProgress& progress() const {
        return progress_;
    }

  private:
    EntryWriter(
        Extractor extractor,
        std::filesystem::path destination,
        const ExtractPolicy& policy
    );

    [[nodiscard]] Result<ArchivePath> normalize(const ManifestEntry& entry);
    [[nodiscard]] Result<bool>
    matchesExistingLink(const ArchivePath& path, const ManifestEntry& entry);
    void count(const EntryResult& result);

    // NOTE: a pending file points into its extractor, which must not move and must outlive it.
    std::unique_ptr<Extractor> extractor_;
    std::optional<PendingFile> file_;
    EntryFilter filter_;
    Limits limits_;
    std::filesystem::path destination_;
    OverwritePolicy overwrite_;
    SymlinkPolicy symlinks_;
    bool windowsNames_;
    std::string path_;
    WriteProgress progress_;
};

}
