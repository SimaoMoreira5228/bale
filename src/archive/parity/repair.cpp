#include "archive/parity/repair.hpp"

#include "archive/parity/generation_repairer.hpp"
#include "base/checked.hpp"

#include <algorithm>

namespace bale::archive {

namespace {

constexpr std::uint64_t footerScanWindow = std::uint64_t{1} << 20;
constexpr std::size_t maxFooterCandidates = 64;
// NOTE: repaired bytes accumulate in a bounded journal and reach the file only
// NOTE: after every touched payload validates; a refusal discards the journal
// NOTE: so the archive is untouched, and re-running repair resumes from disk.
constexpr std::uint64_t maxRepairJournalBytes = std::uint64_t{64} << 20;

Result<std::vector<std::pair<Footer, std::uint64_t>>>
collectFooters(File& file, std::uint64_t fileSize) {
    std::vector<std::pair<Footer, std::uint64_t>> footers;
    if (fileSize < superblockSize + footerSize) {
        return footers;
    }
    std::uint64_t window = std::min(footerScanWindow, fileSize - superblockSize);
    std::uint64_t end = fileSize;
    std::uint64_t previousStart = fileSize;
    std::vector<std::byte> block;
    std::size_t attempts = 0;
    while (end > superblockSize) {
        std::uint64_t start = superblockSize;
        if (end - superblockSize > window) {
            start = end - window;
        }
        block.resize(static_cast<std::size_t>(end - start));
        if (auto read = file.readExactAt(start, block); !read) {
            return tl::unexpected<Error>(read.error());
        }
        if (block.size() >= footerSize) {
            for (std::size_t at = block.size() - footerSize;; --at) {
                std::uint64_t candidateOffset = start + at;
                if (candidateOffset < previousStart) {
                    auto candidate = std::span(block).subspan(at, footerSize);
                    if (std::ranges::equal(candidate.first(footerMagic.size()), footerMagic)) {
                        if (auto decoded = decodeFooter(candidate, candidateOffset); decoded) {
                            footers.emplace_back(*decoded, candidateOffset);
                        }
                        ++attempts;
                        if (attempts == maxFooterCandidates) {
                            break;
                        }
                    }
                }
                if (at == 0 || attempts == maxFooterCandidates) {
                    break;
                }
            }
        }
        if (start == superblockSize || attempts == maxFooterCandidates) {
            break;
        }
        previousStart = start;
        end = start + footerSize - 1;
    }
    std::ranges::sort(footers, {}, [](const auto& entry) {
        return entry.second;
    });
    return footers;
}

Result<std::uint64_t>
findGenerationStart(File& file, const Footer& footer, std::uint64_t footerOffset) {
    if (footer.generation == 1) {
        return superblockSize;
    }
    if (footer.commitOffset <= superblockSize) {
        return fail(ErrorKind::Integrity, "generation has no room for a parent", footerOffset);
    }
    std::uint64_t window = std::min(footerScanWindow, footer.commitOffset - superblockSize);
    std::uint64_t end = footer.commitOffset;
    std::vector<std::byte> block;
    std::size_t attempts = 0;
    while (end > superblockSize) {
        std::uint64_t start = superblockSize;
        if (end - superblockSize > window) {
            start = end - window;
        }
        block.resize(static_cast<std::size_t>(end - start));
        if (auto read = file.readExactAt(start, block); !read) {
            return tl::unexpected<Error>(read.error());
        }
        if (block.size() >= footerSize) {
            for (std::size_t at = block.size() - footerSize;; --at) {
                std::uint64_t candidateOffset = start + at;
                auto candidate = std::span(block).subspan(at, footerSize);
                if (std::ranges::equal(candidate.first(footerMagic.size()), footerMagic)) {
                    if (auto decoded = decodeFooter(candidate, candidateOffset);
                        decoded && decoded->generation + 1 == footer.generation) {
                        return candidateOffset + footerSize;
                    }
                    ++attempts;
                    if (attempts == maxFooterCandidates) {
                        return fail(
                            ErrorKind::Integrity,
                            "previous generation footer not found",
                            footerOffset
                        );
                    }
                }
                if (at == 0 || attempts == maxFooterCandidates) {
                    break;
                }
            }
        }
        if (start == superblockSize) {
            break;
        }
        end = start + footerSize - 1;
    }
    return fail(ErrorKind::Integrity, "previous generation footer not found", footerOffset);
}

bool sameLayout(const std::vector<Segment>& left, const std::vector<Segment>& right) {
    if (left.size() != right.size()) {
        return false;
    }
    for (std::size_t index = 0; index < left.size(); ++index) {
        bool same = left[index].fileOffset == right[index].fileOffset &&
            left[index].length == right[index].length && left[index].kind == right[index].kind &&
            left[index].recordOffset == right[index].recordOffset;
        if (!same) {
            return false;
        }
    }
    return true;
}

}

Result<GenerationRepair> GenerationRepairer::run() {
    report_.attempted = true;
    auto validated = validateDescriptor();
    if (!validated) {
        return note(validated.error());
    }
    auto start = findGenerationStart(file_, footer_, footerOffset_);
    if (!start) {
        return note(start.error());
    }
    genStart_ = *start;
    if (auto mapped = buildMap(); !mapped) {
        return note(mapped.error());
    }
    scannedLayout_ = !commitTrusted_ && commitSpan_.has_value();
    for (int pass = 0; pass < 2; ++pass) {
        buildSegments();
        if (pass == 1 && !scannedSegments_.empty() && !sameLayout(scannedSegments_, segments_)) {
            report_.note = "recovered commit disagrees with the scanned stream layout";
            stopped_ = true;
            break;
        }
        if (auto checked = checkTotalLength(); !checked) {
            return note(checked.error());
        }
        if (auto repaired = repairStripes(); !repaired) {
            return tl::unexpected<Error>(repaired.error());
        }
        if (commitTrusted_ || stopped_) {
            break;
        }
        if (auto overlaid = adoptRecoveredCommit(); !overlaid) {
            return note(overlaid.error());
        }
        if (!commitTrusted_) {
            break;
        }
    }
    if (!stopped_ && !commitTrusted_ && !scannedSegments_.empty() && !journal_.empty()) {
        report_.note = "repaired metadata could not be authenticated";
        stopped_ = true;
    }
    if (!stopped_) {
        if (auto applied = applyJournal(); !applied) {
            return tl::unexpected<Error>(applied.error());
        }
    }
    if (auto synced = file_.sync(); !synced) {
        return tl::unexpected<Error>(synced.error());
    }
    return report_;
}

Result<GenerationRepair> GenerationRepairer::note(const Error& error) {
    if (report_.note.empty()) {
        report_.note = std::string(error.what);
    }
    return report_;
}

Result<void> GenerationRepairer::stop(const Error& error) {
    if (error.kind == ErrorKind::Io) {
        return tl::unexpected<Error>(error);
    }
    if (report_.note.empty()) {
        report_.note = std::string(error.what);
    }
    stopped_ = true;
    return {};
}

Result<void>
GenerationRepairer::journalWrite(std::uint64_t offset, std::span<const std::byte> bytes) {
    auto end = checkedAdd(offset, static_cast<std::uint64_t>(bytes.size()));
    if (!end) {
        return fail(ErrorKind::LimitExceeded, "repair write offset overflows");
    }
    if (journalBytes_ + bytes.size() > maxRepairJournalBytes) {
        if (auto applied = applyJournal(); !applied) {
            return tl::unexpected<Error>(applied.error());
        }
    }
    journal_.push_back(
        JournalOp{
            .offset = offset,
            .bytes = std::vector<std::byte>(bytes.begin(), bytes.end()),
        }
    );
    journalBytes_ += bytes.size();
    return {};
}

Result<bool> GenerationRepairer::readThrough(std::uint64_t offset, std::span<std::byte> out) {
    if (auto read = file_.readExactAt(offset, out); !read) {
        if (read.error().kind == ErrorKind::Io) {
            return tl::unexpected<Error>(read.error());
        }
        return false;
    }
    for (const auto& op : journal_) {
        std::uint64_t low = std::max(offset, op.offset);
        std::uint64_t high = std::min(offset + out.size(), op.offset + op.bytes.size());
        if (high > low) {
            std::ranges::copy(
                std::span(op.bytes).subspan(
                    static_cast<std::size_t>(low - op.offset),
                    static_cast<std::size_t>(high - low)
                ),
                out.subspan(static_cast<std::size_t>(low - offset)).begin()
            );
        }
    }
    return true;
}

Result<void> GenerationRepairer::applyJournal() {
    for (const auto& op : journal_) {
        if (auto wrote = file_.writeAt(op.offset, op.bytes); !wrote) {
            journal_.clear();
            journalBytes_ = 0;
            return tl::unexpected<Error>(wrote.error());
        }
        report_.repaired = true;
    }
    report_.repairedBytes = stagedBytes_;
    report_.repairedRecords = stagedRecords_;
    journal_.clear();
    journalBytes_ = 0;
    return {};
}

Result<void> GenerationRepairer::validateDescriptor() {
    const auto& descriptor = footer_.parity;
    if (descriptor.shardBytes > bale::parity::maxShardBytes) {
        return fail(ErrorKind::LimitExceeded, "parity shard size exceeds the supported range");
    }
    auto stripe = checkedMul(
        static_cast<std::uint64_t>(descriptor.dataShards) +
            static_cast<std::uint64_t>(descriptor.parityShards),
        static_cast<std::uint64_t>(descriptor.shardBytes)
    );
    if (!stripe || *stripe > maxParityStripeBytes) {
        return fail(ErrorKind::LimitExceeded, "parity stripe working set exceeds the budget");
    }
    auto size = fileSize();
    if (!size) {
        return tl::unexpected<Error>(size.error());
    }
    if (descriptor.stripeCount > *size) {
        return fail(ErrorKind::Integrity, "parity stripe count exceeds the file size");
    }
    stripeBytes_ = static_cast<std::uint64_t>(descriptor.dataShards) * descriptor.shardBytes;
    return {};
}

Result<std::uint64_t> GenerationRepairer::fileSize() {
    if (!cachedSize_) {
        auto size = file_.size();
        if (!size) {
            return tl::unexpected<Error>(size.error());
        }
        cachedSize_ = *size;
    }
    return *cachedSize_;
}

Result<RepairOutcome> repairParityGenerations(
    File& file,
    std::uint64_t fileSize,
    const Superblock& superblock,
    const Limits& limits,
    const RepairKeys* keys
) {
    RepairOutcome outcome;
    if ((superblock.requiredFeatures & parityRequiredFeature) == 0) {
        return outcome;
    }
    auto footers = collectFooters(file, fileSize);
    if (!footers) {
        return tl::unexpected<Error>(footers.error());
    }
    for (auto iterator = footers->rbegin(); iterator != footers->rend(); ++iterator) {
        const auto& [footer, footerOffset] = *iterator;
        if (!footer.parity.present) {
            continue;
        }
        GenerationRepairer repairer(file, superblock, limits, keys, footer, footerOffset);
        auto report = repairer.run();
        if (!report) {
            return tl::unexpected<Error>(report.error());
        }
        outcome.changed = outcome.changed || report->repaired;
        outcome.generations.push_back(*report);
    }
    return outcome;
}

}
