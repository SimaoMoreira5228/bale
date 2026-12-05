#pragma once

#include "base/error.hpp"

#include <system_error>

namespace bale::transfer {

[[nodiscard]] inline tl::unexpected<Error> sourceChanged(int systemCode = 0) {
    return tl::unexpected<Error>(Error{
        .kind = ErrorKind::Integrity,
        .what = "source file changed since hashing",
        .systemCode = systemCode,
    });
}

[[nodiscard]] inline bool meansSourceChanged(const Error& error) {
    if (error.kind == ErrorKind::Unsupported || error.kind == ErrorKind::Truncated) {
        return true;
    }
    std::error_code code(error.systemCode, std::system_category());
    return code == std::errc::no_such_file_or_directory || code == std::errc::not_a_directory ||
        code == std::errc::too_many_symbolic_link_levels || code == std::errc::too_many_links;
}

}
