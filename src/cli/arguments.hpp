#pragma once

#include "base/error.hpp"
#include "cli/archives/commands.hpp"
#include "format/record.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace bale::cli {

inline constexpr std::string_view usage = R"(usage: bale <command> [arguments]

  An archive named - is standard input when reading (spooled to a private
  temporary file) and standard output for create, convert and compact.
  Options take values as --name value or --name=value.

commands:
  create <archive> <dir> [options]
      --format <name>         bale, zip, 7z, tar, tar.gz or tar.zst (default: from the extension)
      --level <n>             zip 0-9 (0 stores), tar.gz 1-9, tar.zst 1-22, 7z depends on --codec,
                              bale: see --codec
      --codec <name>          bale: raw, zstd, lz4, lzma2 or brotli; 7z: copy, lzma1, lzma2,
                              deflate or bzip2
      --solid, --no-solid     7z only: one solid block (default) or one folder per file
      --sync                  flush the archive to disk before finishing
    native .bale only:
      --chunk-size <n>        chunk size in bytes, K or M suffix allowed (default 1M, fixed only)
      --chunking <name>       fixed (default) or cdc content-defined chunking
      --chunk-min <n>         cdc smallest chunk (default 256K)
      --chunk-target <n>      cdc average chunk size (default 1M)
      --chunk-max <n>         cdc largest chunk (default 4M)
      --preset <name>         fast, balanced (default), small, restore-fast or portable
      --codec <raw|zstd|lz4|lzma2|brotli>  explicit chunk codec instead of a preset
      --codec <...> --level   zstd levels 1-22, lz4 levels 0-12, lzma2 levels 0-9,
                              brotli levels 0-11
      --threads <1-64>        compression worker threads (default: CPU count, at most 8)
      --parity <spec>         emit stripe parity for the new generation: small (10+4),
                              capacity (17+3) or explicit <k>+<m> (bale only, off by default)
      --parity-shard-size <n> parity shard bytes, K or M suffix allowed (default 64K, needs --parity)
      --experimental-encryption  emit experimental encrypted records (bale only)
      --recipient <hex>       recipient X25519 public key, 64 hex chars (repeatable)
      --key-file <path>       recipient secret keys for update/unlock (one hex key per line)
      --sign <path>           sign the commit with Ed25519 seeds (one 64-hex-char seed per line)
      --verify-key <hex>      require a commit signature from this Ed25519 public key (repeatable)
  update <archive> <dir> [options]
      update a .bale snapshot or rewrite a .7z archive with a merged, sorted entry
      list; takes create's options, where --codec and --level follow the archive kind
  convert <input> <output> [--format <name>] [--codec <name>] [--level <n>]
      [--solid | --no-solid] [--image <n>] [--generation <n>]
      rewrite a bale, zip, 7z, tar, ar, cpio, cab, iso, wim or rpm archive entry by entry in another format
  compact <archive.bale> <output.bale> [--sync] [--experimental-encryption] [--key-file <path>]
      [--sign <path>] [--verify-key <hex>]
      write the current snapshot to a new archive and keep the source
  list <archive> [--long] [--json] [--image <n>] [--generation <n>] [--key-file <path>] [--verify-key <hex>]   list entries, --long adds type, size and modification time
  test <archive> [--image <n>] [--generation <n>] [--key-file <path>] [--verify-key <hex>]            check archive structure and entry checksums
  repair <archive> [--key-file <path>] [--verify-key <hex>]          repair stripe damage with parity, then check like test
  info <archive> [--json] [--generation <n>] [--key-file <path>] [--verify-key <hex>]   show the format and, for .bale, the recorded compression profile
  history <archive.bale> [--json] [--key-file <path>] [--verify-key <hex>]  list committed snapshots in a native archive
  inspect <archive.bale> [--records]                                 dump native record framing; --records lists every record
  extract <archive> [options]
      -o, --output <dir>      extract into dir (default: current directory)
      --image <n>             wim image index (default: bootable image, else image 1)
      --generation <n>        native snapshot to use (default: latest)
      --replace               replace existing regular files
      --skip-existing         keep existing files and skip those entries
      --include <glob>        only extract matching paths; a plain directory also takes its subtree
      --exclude <glob>        skip matching paths, wins over --include; * and ? stop at /, ** crosses
      --allow-symlinks        create symlinks whose target stays inside the output
      --same-owner            restore the stored owner and group (needs the right privileges)
      --special-mode-bits     restore setuid, setgid and sticky bits
      --portable-names        refuse names Windows cannot hold (always done on Windows)
      --sync                  flush every file to disk before moving it into place
      --max-total <size>      refuse archives that expand past this many bytes (default 1T)
      --max-entry <size>      refuse any single file larger than this (default 256G)
      --max-entries <n>       refuse archives with more entries than this (default 10000000)
      --key-file <path>       recipient secret keys for encrypted archives
      --verify-key <hex>      require a commit signature from this Ed25519 public key (repeatable)
  context add <path>         create <path>.bale from a file or directory
  context extract-here <archive.bale>
  context extract-folder <archive.bale>
  formats [--json]          show which formats bale can read and create, and their capabilities
  help                      show this message

signatures: no PKI, no key servers, no web of trust. A signer holds an Ed25519 secret key
and a verifier holds the matching public key obtained out of band. --verify-key checks
only that the archive's latest commit was signed by that key, nothing more.
)";

[[nodiscard]] bool isOption(std::string_view argument);
[[nodiscard]] std::vector<std::string_view>
expandOptionValues(std::span<const std::string_view> arguments);
[[nodiscard]] int exitWith(ExitCode code);
[[nodiscard]] std::optional<std::uint32_t> parseImageIndex(std::string_view text);
[[nodiscard]] std::optional<std::uint64_t> parseGeneration(std::string_view text);
[[nodiscard]] std::optional<std::uint32_t> parseSize(std::string_view text);
[[nodiscard]] std::optional<std::uint64_t> parseByteCount(std::string_view text);
[[nodiscard]] std::optional<std::uint32_t> parseThreads(std::string_view text);
[[nodiscard]] std::optional<std::int32_t> parseLevel(std::string_view text);
[[nodiscard]] std::optional<std::string_view> checkLevel(CodecId codec, std::int32_t level);
int usageError(std::string_view message);

}
