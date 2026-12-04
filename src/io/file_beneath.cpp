#include "io/file.hpp"

#ifdef _WIN32
#include <string>
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace bale {

namespace {

tl::unexpected<Error> openFailure() {
    auto failure = fail(ErrorKind::Io, "cannot open file beneath its root");
#ifdef _WIN32
    failure.value().systemCode = static_cast<int>(GetLastError());
#else
    failure.value().systemCode = errno;
#endif
    return failure;
}

[[nodiscard]] bool staysBeneath(const std::filesystem::path& relative) {
    if (relative.empty() || relative.has_root_path()) {
        return false;
    }
    for (const auto& component : relative) {
        if (component == "..") {
            return false;
        }
    }
    return true;
}

#ifdef _WIN32

std::wstring finalPathOf(HANDLE handle) {
    std::wstring path(MAX_PATH, L'\0');
    while (true) {
        auto capacity = static_cast<DWORD>(path.size());
        DWORD length = GetFinalPathNameByHandleW(handle, path.data(), capacity, 0);
        bool fits = length < capacity;
        path.resize(length);
        if (fits) {
            return path;
        }
    }
}

#endif

}

#ifdef _WIN32

Result<File>
File::openRegularBeneath(const std::filesystem::path& root, const std::filesystem::path& relative) {
    if (!staysBeneath(relative)) {
        return fail(ErrorKind::UnsafePath, "path leaves its root");
    }

    HANDLE directory = CreateFileW(
        root.c_str(),
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        nullptr
    );
    if (directory == INVALID_HANDLE_VALUE) {
        return openFailure();
    }
    File rootHandle(directory);

    auto file = openRegularNoFollow(root / relative);
    if (!file) {
        return file;
    }

    // SECURITY: a junction or symlink on the way resolves silently, so check where we ended up.
    std::wstring prefix = finalPathOf(rootHandle.handle_);
    if (prefix.empty()) {
        return openFailure();
    }
    if (!prefix.ends_with(L'\\')) {
        prefix.push_back(L'\\');
    }
    if (!finalPathOf(file->handle_).starts_with(prefix)) {
        return fail(ErrorKind::UnsafePath, "path leaves its root");
    }
    return file;
}

#else

Result<File>
File::openRegularBeneath(const std::filesystem::path& root, const std::filesystem::path& relative) {
    if (!staysBeneath(relative)) {
        return fail(ErrorKind::UnsafePath, "path leaves its root");
    }

    int fd = ::open(root.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        return openFailure();
    }
    File current(fd);

    for (auto component = relative.begin(); component != relative.end();) {
        const std::filesystem::path name = *component;
        bool last = ++component == relative.end();
        int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | (last ? O_NONBLOCK : O_DIRECTORY);
        do {
            fd = ::openat(current.handle_, name.c_str(), flags);
        } while (fd < 0 && errno == EINTR);

        if (fd < 0) {
            return openFailure();
        }
        current = File(fd);
    }

    struct stat status{};
    if (::fstat(current.handle_, &status) != 0) {
        return openFailure();
    }
    if (!S_ISREG(status.st_mode)) {
        return fail(ErrorKind::Unsupported, "not a regular file");
    }
    return current;
}

#endif

}
