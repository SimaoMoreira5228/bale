#include "capi/boundary.hpp"

#include <string>
#include <string_view>

namespace bale::capi {

namespace {

bale_status statusOf(ErrorKind kind) {
    switch (kind) {
    case ErrorKind::Truncated:
        return BALE_ERROR_TRUNCATED;
    case ErrorKind::Malformed:
        return BALE_ERROR_MALFORMED;
    case ErrorKind::Unsupported:
        return BALE_ERROR_UNSUPPORTED;
    case ErrorKind::Integrity:
        return BALE_ERROR_INTEGRITY;
    case ErrorKind::LimitExceeded:
        return BALE_ERROR_LIMIT_EXCEEDED;
    case ErrorKind::UnsafePath:
        return BALE_ERROR_UNSAFE_PATH;
    case ErrorKind::AlreadyExists:
        return BALE_ERROR_ALREADY_EXISTS;
    case ErrorKind::PasswordRequired:
        return BALE_ERROR_PASSWORD_REQUIRED;
    case ErrorKind::Io:
        return BALE_ERROR_IO;
    }
    return BALE_ERROR_INTERNAL;
}

}

bale_status report(bale_error* out, bale_status status, const char* message) {
    if (out != nullptr) {
        *out = bale_error{status, 0, BALE_NO_OFFSET, message};
    }
    return status;
}

bale_status report(bale_error* out, const Error& error) {
    // NOTE: every Error::what is a string literal, so it is NUL terminated and static.
    auto status = report(out, statusOf(error.kind), error.what.data());
    if (out != nullptr) {
        out->system_code = error.systemCode;
        out->offset = error.offset;
    }
    return status;
}

bale_status invalidArgument(bale_error* out, const char* message) {
    return report(out, BALE_ERROR_INVALID_ARGUMENT, message);
}

Result<std::filesystem::path> pathFrom(const char* text) {
    if (text == nullptr || *text == '\0') {
        return fail(ErrorKind::UnsafePath, "path is null or empty");
    }
    std::string_view view(text);
    return std::filesystem::path(std::u8string(view.begin(), view.end()));
}

Limits limitsFrom(const bale_limits* limits) {
    Limits result;
    if (limits == nullptr) {
        return result;
    }

    auto apply = [](auto& target, auto value) {
        if (value != 0) {
            target = value;
        }
    };
    apply(result.maxEntries, limits->max_entries);
    apply(result.maxTotalBytes, limits->max_total_bytes);
    apply(result.maxEntryBytes, limits->max_entry_bytes);
    apply(result.maxPathBytes, limits->max_path_bytes);
    apply(result.maxDepth, limits->max_depth);
    return result;
}

Result<transfer::SourceOptions> optionsFrom(const bale_transfer_options* options) {
    transfer::SourceOptions result;
    if (options == nullptr) {
        return result;
    }

    result.limits = limitsFrom(&options->limits);
    switch (options->codec) {
    case BALE_CODEC_ZSTD:
        result.compression.codec = CodecId::Zstd;
        break;
    case BALE_CODEC_LZ4:
        result.compression.codec = CodecId::Lz4;
        break;
    case BALE_CODEC_NONE:
        result.compression.codec = CodecId::Raw;
        break;
    default:
        return fail(ErrorKind::Unsupported, "unknown codec");
    }
    switch (options->chunking) {
    case BALE_CHUNKING_FIXED:
        break;
    case BALE_CHUNKING_CONTENT_DEFINED:
        result.chunking.policy = archive::ChunkPolicy::Cdc;
        break;
    default:
        return fail(ErrorKind::Unsupported, "unknown chunking policy");
    }
    if (options->level != 0) {
        result.compression.level = options->level;
    }
    if (options->workers != 0) {
        result.workers = options->workers;
    }
    return result;
}

Result<ExtractPolicy> policyFrom(const bale_extract_policy* policy) {
    ExtractPolicy result;
    if (policy == nullptr) {
        return result;
    }

    result.limits = limitsFrom(&policy->limits);
    if (policy->portable_names) {
        result.windowsNames = true;
    }
    switch (policy->overwrite) {
    case BALE_OVERWRITE_NEVER:
        result.overwrite = OverwritePolicy::Never;
        break;
    case BALE_OVERWRITE_REPLACE:
        result.overwrite = OverwritePolicy::Replace;
        break;
    case BALE_OVERWRITE_SKIP:
        result.overwrite = OverwritePolicy::Skip;
        break;
    default:
        return fail(ErrorKind::Unsupported, "unknown overwrite policy");
    }
    switch (policy->symlinks) {
    case BALE_SYMLINKS_REFUSE:
        result.symlinks = SymlinkPolicy::Refuse;
        break;
    case BALE_SYMLINKS_SKIP:
        result.symlinks = SymlinkPolicy::Skip;
        break;
    case BALE_SYMLINKS_ALLOW_CONTAINED:
        result.symlinks = SymlinkPolicy::AllowContained;
        break;
    default:
        return fail(ErrorKind::Unsupported, "unknown symlink policy");
    }
    return result;
}

Result<transfer::ManifestEntry> entryFrom(const bale_entry& entry) {
    if (entry.path == nullptr) {
        return fail(ErrorKind::UnsafePath, "entry path is null");
    }
    if (entry.kind < BALE_ENTRY_FILE || entry.kind > BALE_ENTRY_SYMLINK) {
        return fail(ErrorKind::Unsupported, "unknown entry kind");
    }

    transfer::ManifestEntry result;
    result.path = entry.path;
    if (entry.target != nullptr) {
        result.target = entry.target;
    }
    if (entry.has_mtime) {
        result.mtimeNanoseconds = entry.mtime_nanoseconds;
    }
    if (entry.has_mode) {
        result.mode = entry.mode;
    }
    result.kind = static_cast<transfer::EntryKind>(entry.kind);
    return result;
}

Result<std::vector<transfer::SourceInput>> inputsFrom(const bale_input* inputs, std::size_t count) {
    if (inputs == nullptr && count != 0) {
        return fail(ErrorKind::UnsafePath, "inputs are null");
    }

    std::vector<transfer::SourceInput> result;
    result.reserve(count);
    for (const auto& input : std::span(inputs, count)) {
        auto path = pathFrom(input.path);
        if (!path) {
            return tl::unexpected<Error>(path.error());
        }
        result.push_back({std::move(*path), input.name == nullptr ? "" : input.name});
    }
    return result;
}

}
