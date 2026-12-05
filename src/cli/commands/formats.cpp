#include "cli/commands/formats.hpp"

#include "cli/terminal/json.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <print>
#include <string_view>

namespace bale::cli {

namespace {

struct Capability {
    std::string_view format;
    bool list;
    bool test;
    bool extract;
    bool create;
    bool append;
    bool encryptRead;
    bool encryptWrite;
    bool splitVolumes;
    bool solid;
    std::string_view notes;
};

constexpr std::array capabilities{
    Capability{
        .format = "zip",
        .list = true,
        .test = true,
        .extract = true,
        .create = true,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "stored and deflate, ZIP64, no encryption",
    },
    Capability{
        .format = "7z",
        .list = true,
        .test = true,
        .extract = true,
        .create = true,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = true,
        .notes = "copy, lzma1, lzma2, deflate, bzip2; standalone BCJ and one main-codec+BCJ chain; "
                 "solid blocks decode from the block start; no encryption or other filters",
    },
    Capability{
        .format = "tar",
        .list = true,
        .test = true,
        .extract = true,
        .create = true,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "ustar, pax, GNU long names; no sparse files",
    },
    Capability{
        .format = "tar.gz",
        .list = true,
        .test = true,
        .extract = true,
        .create = true,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "tar inside gzip, recognized by content; read as one stream",
    },
    Capability{
        .format = "tar.zst",
        .list = true,
        .test = true,
        .extract = true,
        .create = true,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "tar inside zstd, recognized by content; read as one stream",
    },
    Capability{
        .format = "tar.xz",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "tar inside xz, recognized by content; read as one stream",
    },
    Capability{
        .format = "tar.bz2",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "tar inside bzip2, recognized by content; read as one stream",
    },
    Capability{
        .format = "ar",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "read-only; System V, GNU and BSD members, skips symbol tables",
    },
    Capability{
        .format = "cpio",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "read-only; SVR4 newc, crc and POSIX odc headers, no binary headers",
    },
    Capability{
        .format = "rpm",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "read-only; v3/v4 lead, gzip/xz/zstd/bzip2 cpio payloads; signatures listed, "
                 "never verified",
    },
    Capability{
        .format = "cab",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "read-only; stored, MSZIP and LZX folders; no multi-cabinet sets",
    },
    Capability{
        .format = "wim",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "read-only; stored and lzx resources, multi-image via --image; no xpress or lzms",
    },
    Capability{
        .format = "udf",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "read-only; UDF 1.02/2.01 with type 1 partitions and 2048-byte blocks; no VAT, "
                 "sparable or metadata partitions",
    },
    Capability{
        .format = "iso",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "read-only; ISO9660 with Rock Ridge, Joliet and El Torito",
    },
    Capability{
        .format = "gzip",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "one compressed file, multi-member; named by FNAME or archive name",
    },
    Capability{
        .format = "zstd",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "one compressed file, multi-frame, window up to 128 MiB",
    },
    Capability{
        .format = "xz",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "one compressed file, multi-stream; memory capped at 256 MiB",
    },
    Capability{
        .format = "bzip2",
        .list = true,
        .test = true,
        .extract = true,
        .create = false,
        .append = false,
        .encryptRead = false,
        .encryptWrite = false,
        .splitVolumes = false,
        .solid = false,
        .notes = "one compressed file, multi-stream; read as one stream",
    },
    Capability{
        .format = "bale",
        .list = true,
        .test = true,
        .extract = true,
        .create = true,
        .append = true,
        .encryptRead = true,
        .encryptWrite = true,
        .splitVolumes = false,
        .solid = false,
        .notes = "native format, raw, zstd, lz4, lzma2 and brotli chunks, presets; experimental "
                 "encryption, signatures and parity; not frozen",
    },
};

void printText() {
    std::println(
        "{:<8} {:<5} {:<5} {:<8} {:<7} {}",
        "format",
        "list",
        "test",
        "extract",
        "create",
        "notes"
    );
    for (const Capability& capability : capabilities) {
        std::println(
            "{:<8} {:<5} {:<5} {:<8} {:<7} {}",
            capability.format,
            capability.list ? "yes" : "no",
            capability.test ? "yes" : "no",
            capability.extract ? "yes" : "no",
            capability.create ? "yes" : "no",
            capability.notes
        );
    }
}

void printJson() {
    JsonWriter json(stdout);
    json.beginArray();
    for (const Capability& capability : capabilities) {
        json.beginObject();
        json.key("format");
        json.string(capability.format);
        json.key("list");
        json.boolean(capability.list);
        json.key("test");
        json.boolean(capability.test);
        json.key("extract");
        json.boolean(capability.extract);
        json.key("create");
        json.boolean(capability.create);
        json.key("append");
        json.boolean(capability.append);
        json.key("encryptRead");
        json.boolean(capability.encryptRead);
        json.key("encryptWrite");
        json.boolean(capability.encryptWrite);
        json.key("splitVolumes");
        json.boolean(capability.splitVolumes);
        json.key("solid");
        json.boolean(capability.solid);
        json.key("notes");
        json.string(capability.notes);
        json.endObject();
    }
    json.endArray();
    std::fputc('\n', stdout);
}

}

ExitCode formatsCommand(bool json) {
    if (json) {
        printJson();
    } else {
        printText();
    }
    return ExitCode::Ok;
}

}
