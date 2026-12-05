#pragma once

#include "bale.h"
#include "base/error.hpp"
#include "extract/extractor.hpp"
#include "security/budget.hpp"
#include "transfer/chunks/manifest.hpp"
#include "transfer/chunks/source.hpp"
#include "transfer/receive/entry_writer.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <new>
#include <span>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace bale::capi {

// NOTE: Error::what and skip reasons are always string literals, so their data is NUL terminated.
inline const char* literalText(std::string_view literal) {
    return literal.data();
}

bale_status report(bale_error* out, bale_status status, const char* message);

bale_status report(bale_error* out, const Error& error);

bale_status invalidArgument(bale_error* out, const char* message);

template <typename Body> bale_status guard(bale_error* out, Body&& body) noexcept {
    try {
        return std::forward<Body>(body)();
    } catch (const std::bad_alloc&) {
        return report(out, BALE_ERROR_OUT_OF_MEMORY, "out of memory");
    } catch (const std::system_error& failure) {
        auto status = report(out, BALE_ERROR_IO, "system operation failed");
        if (out != nullptr) {
            out->system_code = failure.code().value();
        }
        return status;
    } catch (...) {
        return report(out, BALE_ERROR_INTERNAL, "unexpected internal failure");
    }
}

// NOTE: an exception can leave a handle half updated, so every later call on it is refused.
template <typename Handle, typename Body>
bale_status guardHandle(Handle* handle, bale_error* out, Body&& body) noexcept {
    if (handle == nullptr) {
        return invalidArgument(out, "handle is null");
    }
    if (handle->broken) {
        return report(out, BALE_ERROR_INTERNAL, "handle is unusable after an earlier failure");
    }

    bool threw = true;
    auto status = guard(out, [&] {
        auto result = std::forward<Body>(body)();
        threw = false;
        return result;
    });
    handle->broken = threw;
    return status;
}

[[nodiscard]] inline bale_bytes bytesOf(std::span<const std::byte> data) {
    return {reinterpret_cast<const std::uint8_t*>(data.data()), data.size()};
}

[[nodiscard]] inline std::span<const std::byte> spanOf(const std::uint8_t* data, std::size_t size) {
    return {reinterpret_cast<const std::byte*>(data), size};
}

[[nodiscard]] inline bale_write_progress writeProgressOf(const transfer::WriteProgress& progress) {
    return {
        progress.extracted,
        progress.skipped,
        progress.unchanged,
        progress.bytes,
    };
}

[[nodiscard]] Result<std::filesystem::path> pathFrom(const char* text);

[[nodiscard]] Limits limitsFrom(const bale_limits* limits);

[[nodiscard]] Result<transfer::SourceOptions> optionsFrom(const bale_transfer_options* options);

[[nodiscard]] Result<ExtractPolicy> policyFrom(const bale_extract_policy* policy);

[[nodiscard]] Result<transfer::ManifestEntry> entryFrom(const bale_entry& entry);

[[nodiscard]] Result<std::vector<transfer::SourceInput>>
inputsFrom(const bale_input* inputs, std::size_t count);

}
