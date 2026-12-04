#include "io/file.hpp"

#ifdef _WIN32
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace bale {

namespace {

tl::unexpected<Error> lockFailure(std::string_view what) {
    auto failure = fail(ErrorKind::Io, what);
#ifdef _WIN32
    failure.value().systemCode = static_cast<int>(GetLastError());
#else
    failure.value().systemCode = errno;
#endif
    return failure;
}

}

#ifdef _WIN32

Result<File> File::lockExclusive(const std::filesystem::path& path, bool create) {
    HANDLE handle = CreateFileW(
        path.c_str(),
        GENERIC_READ | GENERIC_WRITE | DELETE,
        0,
        nullptr,
        create ? OPEN_ALWAYS : OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr
    );
    if (handle == INVALID_HANDLE_VALUE) {
        auto failure = lockFailure("cannot open file exclusively");
        if (failure.value().systemCode == ERROR_SHARING_VIOLATION) {
            failure.value().kind = ErrorKind::AlreadyExists;
        }
        return failure;
    }
    File file(handle);

    BY_HANDLE_FILE_INFORMATION information{};
    if (!GetFileInformationByHandle(handle, &information)) {
        return lockFailure("cannot query file information");
    }
    constexpr DWORD notRegular = FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT;
    if ((information.dwFileAttributes & notRegular) != 0 || GetFileType(handle) != FILE_TYPE_DISK) {
        return fail(ErrorKind::Unsupported, "not a regular file");
    }
    if (information.nNumberOfLinks > 1) {
        return fail(ErrorKind::UnsafePath, "file has more than one hard link");
    }
    return file;
}

Result<void> File::touch() {
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    if (!SetFileTime(handle_, nullptr, nullptr, &now)) {
        return lockFailure("cannot set modification time");
    }
    return {};
}

Result<void> File::removeExclusive(const std::filesystem::path&) {
    FILE_DISPOSITION_INFO info{};
    info.DeleteFile = TRUE;
    if (!SetFileInformationByHandle(handle_, FileDispositionInfo, &info, sizeof(info))) {
        return lockFailure("cannot delete file");
    }
    close();
    return {};
}

#else

Result<File> File::lockExclusive(const std::filesystem::path& path, bool create) {
    const int flags = O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | (create ? O_CREAT : 0);
    while (true) {
        int fd = -1;
        do {
            fd = ::open(path.c_str(), flags, 0600);
        } while (fd < 0 && errno == EINTR);

        if (fd < 0) {
            return lockFailure("cannot open file exclusively");
        }
        File file(fd);

        struct stat opened{};
        if (::fstat(fd, &opened) != 0) {
            return lockFailure("cannot query file status");
        }
        if (!S_ISREG(opened.st_mode)) {
            return fail(ErrorKind::Unsupported, "not a regular file");
        }
        if (opened.st_nlink > 1) {
            return fail(ErrorKind::UnsafePath, "file has more than one hard link");
        }
        if (::flock(fd, LOCK_EX | LOCK_NB) != 0) {
            auto failure = lockFailure("cannot lock file");
            if (failure.value().systemCode == EWOULDBLOCK) {
                failure.value().kind = ErrorKind::AlreadyExists;
            }
            return failure;
        }

        // SECURITY: the previous owner may have unlinked the file between open and lock.
        struct stat named{};
        if (::lstat(path.c_str(), &named) == 0 && named.st_dev == opened.st_dev &&
            named.st_ino == opened.st_ino) {
            return file;
        }
    }
}

Result<void> File::touch() {
    if (::futimens(handle_, nullptr) != 0) {
        return lockFailure("cannot set modification time");
    }
    return {};
}

Result<void> File::removeExclusive(const std::filesystem::path& path) {
    if (::unlink(path.c_str()) != 0) {
        return lockFailure("cannot delete file");
    }
    close();
    return {};
}

#endif

Result<File> File::openExclusive(const std::filesystem::path& path) {
    return lockExclusive(path, true);
}

Result<File> File::openExistingExclusive(const std::filesystem::path& path) {
    return lockExclusive(path, false);
}

}
