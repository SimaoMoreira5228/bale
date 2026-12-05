#include "capi/boundary.hpp"

#include "transfer/receive/cpio_receive.hpp"
#include "transfer/receive/entry_writer.hpp"
#include "transfer/receive/zip_receive.hpp"

#include <utility>

using namespace bale;
using namespace bale::capi;

struct bale_zip {
    explicit bale_zip(transfer::ZipReceive opened) : receive(std::move(opened)) {
    }

    transfer::ZipReceive receive;
    bool extracting = false;
    bool broken = false;
};

struct bale_upload {
    explicit bale_upload(transfer::CpioReceive opened) : receive(std::move(opened)) {
    }

    transfer::CpioReceive receive;
    bool broken = false;
};

struct bale_destination {
    explicit bale_destination(transfer::EntryWriter opened) : writer(std::move(opened)) {
    }

    transfer::EntryWriter writer;
    bool entryOpen = false;
    bool broken = false;
};

namespace {

template <typename Handle, typename Open>
bale_status openIn(
    const char* directory,
    const bale_extract_policy* policy,
    Handle** handle,
    bale_error* error,
    Open&& open
) {
    return guard(error, [&] {
        if (handle == nullptr) {
            return invalidArgument(error, "handle output is null");
        }
        auto path = pathFrom(directory);
        if (!path) {
            return report(error, path.error());
        }
        auto chosen = policyFrom(policy);
        if (!chosen) {
            return report(error, chosen.error());
        }
        auto opened = open(*path, *chosen);
        if (!opened) {
            return report(error, opened.error());
        }
        *handle = new Handle(std::move(*opened));
        return BALE_OK;
    });
}

bale_status statusFrom(const Result<void>& result, bale_error* error) {
    return result ? BALE_OK : report(error, result.error());
}

}

bale_status
bale_zip_open(const char* path, const bale_limits* limits, bale_zip** zip, bale_error* error) {
    return guard(error, [&] {
        if (zip == nullptr) {
            return invalidArgument(error, "zip output is null");
        }
        auto archive = pathFrom(path);
        if (!archive) {
            return report(error, archive.error());
        }
        auto opened = transfer::ZipReceive::open(*archive, limitsFrom(limits));
        if (!opened) {
            return report(error, opened.error());
        }
        *zip = new bale_zip(std::move(*opened));
        return BALE_OK;
    });
}

bale_zip_totals bale_zip_get_totals(const bale_zip* zip) {
    if (zip == nullptr) {
        return {};
    }
    const auto& totals = zip->receive.totals();
    return {totals.entries, totals.files, totals.bytes};
}

bale_status bale_zip_extract_start(
    bale_zip* zip,
    const char* destination,
    const bale_extract_policy* policy,
    bale_error* error
) {
    return guardHandle(zip, error, [&] {
        if (zip->extracting) {
            return invalidArgument(error, "extraction already started");
        }
        auto path = pathFrom(destination);
        if (!path) {
            return report(error, path.error());
        }
        auto chosen = policyFrom(policy);
        if (!chosen) {
            return report(error, chosen.error());
        }
        auto started = zip->receive.start(*path, *chosen);
        zip->extracting = started.has_value();
        return statusFrom(started, error);
    });
}

bale_status bale_zip_extract_step(bale_zip* zip, bool* done, bale_error* error) {
    return guardHandle(zip, error, [&] {
        if (done == nullptr || !zip->extracting) {
            return invalidArgument(error, "done is null or extraction has not been started");
        }
        auto stepped = zip->receive.step();
        if (!stepped) {
            return report(error, stepped.error());
        }
        *done = *stepped;
        return BALE_OK;
    });
}

bale_write_progress bale_zip_get_progress(const bale_zip* zip) {
    return zip == nullptr ? bale_write_progress{} : writeProgressOf(zip->receive.progress());
}

void bale_zip_destroy(bale_zip* zip) {
    delete zip;
}

bale_status bale_upload_open(
    const char* destination,
    const bale_extract_policy* policy,
    bale_upload** upload,
    bale_error* error
) {
    return openIn(destination, policy, upload, error, [](const auto& path, const auto& chosen) {
        return transfer::CpioReceive::open(path, chosen);
    });
}

bale_status
bale_upload_write(bale_upload* upload, const uint8_t* data, size_t size, bale_error* error) {
    return guardHandle(upload, error, [&] {
        if (data == nullptr && size != 0) {
            return invalidArgument(error, "data is null");
        }
        return statusFrom(upload->receive.write(spanOf(data, size)), error);
    });
}

bale_status bale_upload_finish(bale_upload* upload, bale_error* error) {
    return guardHandle(upload, error, [&] {
        return statusFrom(upload->receive.finish(), error);
    });
}

bale_write_progress bale_upload_get_progress(const bale_upload* upload) {
    return upload == nullptr ? bale_write_progress{} : writeProgressOf(upload->receive.progress());
}

void bale_upload_destroy(bale_upload* upload) {
    delete upload;
}

bale_status bale_destination_open(
    const char* directory,
    const bale_extract_policy* policy,
    bale_destination** destination,
    bale_error* error
) {
    return openIn(directory, policy, destination, error, [](const auto& path, const auto& chosen) {
        return transfer::EntryWriter::open(path, chosen);
    });
}

bale_status
bale_destination_begin(bale_destination* destination, const bale_entry* entry, bale_error* error) {
    return guardHandle(destination, error, [&] {
        if (entry == nullptr) {
            return invalidArgument(error, "entry is null");
        }
        if (destination->entryOpen) {
            return invalidArgument(error, "an entry is already open");
        }
        auto converted = entryFrom(*entry);
        if (!converted) {
            return report(error, converted.error());
        }
        auto begun = destination->writer.begin(*converted);
        destination->entryOpen = begun.has_value();
        return statusFrom(begun, error);
    });
}

bale_status bale_destination_write(
    bale_destination* destination,
    const uint8_t* data,
    size_t size,
    bale_error* error
) {
    return guardHandle(destination, error, [&] {
        if (data == nullptr && size != 0) {
            return invalidArgument(error, "data is null");
        }
        if (!destination->entryOpen) {
            return invalidArgument(error, "no entry is open");
        }
        return statusFrom(destination->writer.write(spanOf(data, size)), error);
    });
}

bale_status bale_destination_commit(bale_destination* destination, bale_error* error) {
    return guardHandle(destination, error, [&] {
        if (!destination->entryOpen) {
            return invalidArgument(error, "no entry is open");
        }
        destination->entryOpen = false;
        return statusFrom(destination->writer.end(), error);
    });
}

bale_status bale_destination_abort(bale_destination* destination, bale_error* error) {
    return guardHandle(destination, error, [&] {
        destination->entryOpen = false;
        destination->writer.abort();
        return BALE_OK;
    });
}

bale_status bale_destination_finish(bale_destination* destination, bale_error* error) {
    return guardHandle(destination, error, [&] {
        if (destination->entryOpen) {
            return invalidArgument(error, "an entry is still open");
        }
        return statusFrom(destination->writer.finish(), error);
    });
}

bale_write_progress bale_destination_get_progress(const bale_destination* destination) {
    return destination == nullptr ? bale_write_progress{}
                                  : writeProgressOf(destination->writer.progress());
}

void bale_destination_destroy(bale_destination* destination) {
    delete destination;
}
