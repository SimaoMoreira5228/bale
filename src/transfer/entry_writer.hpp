#pragma once

#include "base/error.hpp"
#include "extract/entry_filter.hpp"
#include "extract/extractor.hpp"
#include "transfer/manifest.hpp"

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

    [[nodiscard]] Result<void> begin(const ManifestEntry& entry);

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
    EntryWriter(Extractor extractor, const ExtractPolicy& policy);

    void count(const EntryResult& result);

    // NOTE: a pending file points into its extractor, which must not move and must outlive it.
    std::unique_ptr<Extractor> extractor_;
    std::optional<PendingFile> file_;
    EntryFilter filter_;
    Limits limits_;
    std::string path_;
    WriteProgress progress_;
};

}
