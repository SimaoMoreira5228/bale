# bale

bale is an archive format and an archiver that share one engine.

The format is its own thing: content-addressed chunks, append-only snapshots, strict framing. The archiver also handles the formats you already have. It reads and writes ZIP, 7z and TAR (plain, gzip or zstd), and it reads a longer list without writing it: xz, bzip2, gzip and zstd streams, AR, CPIO, RPM, CAB, WIM, ISO9660 and UDF.

It's early. The `.bale` format isn't frozen, so a later build may not read files made by an older one. Treat it as something to try, not something to keep your only copy in.

## Quick tour

```sh
bale create backup.bale ./project
bale create backup.zip ./project
bale create backup.tar.zst ./project --level 19
bale list backup.bale
bale extract backup.bale -o restored
bale extract backup.bale -o docs-only --include docs
bale test backup.bale
bale info backup.bale
bale convert backup.tar.gz backup.bale
bale update backup.bale ./project
bale history backup.bale
bale extract backup.bale -o old-snapshot --generation 1
bale compact backup.bale compacted.bale
bale repair backup.bale
bale inspect backup.bale --records
bale formats
```

`create` picks the format from the file name (`.bale`, `.zip`, `.7z`, `.tar`, `.tar.gz`/`.tgz`, `.tar.zst`/`.tzst`). Use `--format` if you want to say it yourself. Output for the same tree is byte-identical from run to run.

Most commands take `--json` if you'd rather parse the output. It prints one JSON document to stdout. Missing values are `null`.

## Extracting safely

`extract` never writes outside the output directory. It refuses `..`, absolute paths, drive letters and Windows device names. Symlinks are refused too, unless you pass `--allow-symlinks`, and even then only links that stay inside the output get created.

By default `extract` drops setuid, setgid and sticky bits and leaves files owned by you. `--special-mode-bits` keeps the bits, and `--same-owner` restores the stored owner and group, which usually needs root. Bale archives and tar record both. Your umask applies to what gets created, new folders keep an inherited setgid bit, and on filesystems that refuse permissions (FAT, some network shares) files are extracted without them.

Existing files are left alone unless you pass `--replace` or `--skip-existing`. Each file is written under a temporary name and moved into place only when it's complete and its checksum matches. You never end up with a half-written file under its real name.

`--include` and `--exclude` take globs and can be repeated. `*` and `?` stop at `/`, `**` crosses it, and a plain name like `docs` covers everything under it. Excludes win.

Extraction also stops when an archive grows past a limit (exit 9). The defaults are generous, 1 TiB in total, 256 GiB per file and 10 million entries, so tighten them for archives you don't trust with `--max-total`, `--max-entry` and `--max-entries`. Sizes take a K, M, G or T suffix.

Names from the archive are escaped before they reach your terminal, so a file called `\x1b[31m...` can't recolor your shell or hide behind a bidi override.

## Presets and codecs

`update` leaves a bale archive alone when nothing changed, so it never adds an empty generation. When something did change, it writes only the changed entries and the new chunks, so updating a huge tree costs a few hundred bytes of metadata, not a fresh copy of the whole file list. Every 16 updates in a row it writes a full list again to keep opening fast.

`create` and `update` take a preset:

- `balanced` is the default (zstd).
- `fast` and `restore-fast` use LZ4. They were quicker to create and extract than zstd in every group I measured, but the archives come out 20% to over 50% bigger.
- `small` is zstd at level 19.
- `portable` is zstd level 3, the same settings as `balanced`.

Why not LZMA2 or Brotli for `small`? I measured both. LZMA2 saved under 2% on mixed data and extracted several times slower. Brotli saved 0.2 of 14.5 MiB on mixed data and took 8 to 9 times longer to create. They're still there if you want them (`bench/results/` has the numbers).

To pick things yourself: `--codec raw|zstd|lz4|lzma2|brotli` and `--level N`. Whatever you choose is written into the snapshot, and `bale info` shows it. Chunks are hashed and compressed on `--threads N` workers (default one per CPU, at most 8), and the archive is the same whatever the thread count.

Chunks are a fixed 1 MiB by default. `--chunking cdc` cuts them from the file contents instead, so inserting a byte near the start doesn't shift every chunk after it. It costs about half the create speed and twice the memory, and it only helps with big shifted repeats (56% smaller on the benchmark's repeated group, no change elsewhere). `--chunk-min`, `--chunk-target` and `--chunk-max` tune the sizes.

## Other formats

- **ZIP:** entries are deflated unless that doesn't shrink them. ZIP64 only appears when sizes, offsets or the entry count need it.
- **TAR:** POSIX ustar, with pax headers only for long or non-ASCII names, big sizes and sub-second times.
- **7z:** one solid LZMA2 block by default. Take `--codec copy|lzma1|lzma2|deflate|bzip2`, plus `--solid` or `--no-solid`. `update` rewrites the whole archive, since 7z can't be appended to.
- **UDF:** versions 1.02 and 2.01 with 2048-byte blocks. VAT, sparable and metadata partitions are refused instead of guessed at.

`--level` takes 0-9 for zip, 1-9 for tar.gz and 1-22 for tar.zst. Presets, codecs, threads and chunk sizes only apply to `.bale`.

`convert` rewrites a bale, ZIP, 7z or TAR archive into any of those, entry by entry, without unpacking to disk. `bale formats` prints what each format supports.

## Pipes

`-` works as the archive name when the operation can stream:

```sh
bale create - ./project --format bale > backup.bale
bale convert - - --format tar < old.bale > old.tar
bale list - < backup.bale
```

Reading from a pipe copies it to a private temp file first (capped at 32 GiB), because readers need random access. Writing to stdout works for bale and the tar formats. ZIP and 7z need to go back and rewrite bytes, so they refuse. When the archive owns stdout, progress and the summary go to stderr.

## History

Old snapshots stay in the file. `bale history` lists them with their generation numbers and commit digests, and `*` marks the current one. Pass `--generation <n>` to `list`, `test`, `extract`, `info` or `convert` to look at an older one.

`compact` writes the current snapshot and the chunks it uses into a new archive. The source and its history are left alone.

`bale inspect` shows the physical layout: the superblock and every footer. Add `--records` to list each record. It only reads record prefixes, so it's cheap on big archives. `bale test` is the one that checks contents.

## Experimental features

These only work on `.bale` archives. They're all provisional: the wire values aren't frozen, and a later build may not read archives that use them.

### Encryption

Add `--experimental-encryption` to `create` to seal names, contents, sizes and counts with XChaCha20-Poly1305. You can unlock with a password (Argon2id), a `--recipient` key, or both. The other commands take the same flag, plus `--key-file` for recipient keys. The password always comes from the terminal.

Without the password, nothing leaks beyond the format magic and a flag saying a password is needed. Commands stop at the prompt (exit 6) before touching any entry. A hostile file can't force endless key derivation either: slots asking for more than 8 ops or 1 GiB of memory are rejected up front, and an archive holds at most 64 keyslots.

Two behaviors are pinned by tests on purpose:

- Truncating an archive back to an older complete generation opens it cleanly as that generation. No append-only archive can detect that, and old generations are meant to stay readable.
- A wrong password (exit 6) is not the same as a damaged archive (exit 5). Mixing them up would tell you to retry the password when the file is actually corrupt.

### Signatures

`--sign <seed-file>` on `create` or `update` signs the commit with Ed25519. The seed file has one 64-character hex seed per line, and `#` comments and blank lines are fine. Each seed adds one signature.

To check, pass `--verify-key <hex>` to `test`, `list`, `info`, `extract` or `compact`. It requires a signature from that public key on the latest commit.

The trust model is small on purpose. There's no PKI and no key server. You get the public key from the signer yourself, and a pass means one thing: whoever holds that key signed this exact commit. It doesn't say who they are or whether the key is still good. Without `--verify-key`, signatures are ignored.

A signature covers one generation, so a new generation needs a new signature. `info` lists the signers on the latest commit. A failed check is exit 5, while a damaged file is exit 4. `compact` refuses a signed archive unless you pass `--sign`, because rewriting the layout kills the old signatures and dropping them quietly would be misleading.

### Parity

`--parity small`, `--parity capacity` or `--parity <k>+<m>` adds Reed-Solomon recovery data. `small` is 10+4 (about 29% extra space) and `capacity` is 17+3 (about 15%). It's off unless you ask. `--parity-shard-size <n>` sets the stripe width (default 64K).

Each generation gets its own stripes, so appending never rewrites older parity. `bale info` shows the layout, and `bale repair <archive>` fixes damage in place and then checks the archive like `test` does. Older binaries refuse these archives outright.

Parity can rebuild up to `m` bad shards per stripe. That includes damaged index, manifest, commit and keyslot records, and damaged parity records, in plain and encrypted archives. It can't fix a flipped bit that still passes its checksum. If a stripe has more than `m` bad shards you get exit 5, and the reader falls back to the newest generation that's fully intact. Repairs are checked in memory before anything is written, and a refusal leaves the file untouched, so running `repair` again later is always safe.

## Exit codes

| code | meaning |
|---|---|
| 0 | everything worked |
| 2 | bad command line |
| 3 | format or feature not supported |
| 4 | the archive is malformed or truncated |
| 5 | a checksum didn't match |
| 6 | a password is needed |
| 7 | an entry had an unsafe path |
| 8 | I/O error |
| 9 | a size or count limit was hit |
| 10 | the target already exists |

## Building

You need CMake 3.25+, a C++23 compiler (GCC 14+ or Clang 18+), and Ninja if you have it. MSVC isn't supported. On Windows use MinGW-w64 GCC or Clang.

The dependencies (zlib-ng, zstd, LZ4, BLAKE3, xz, bzip2, brotli, libsodium) are downloaded and checked against pinned hashes on the first configure. Pass `-DBALE_USE_SYSTEM_CODECS=ON` to use the ones already on your system.

```sh
./dev build
./dev test
./dev run bale list some.zip
```

`./dev` also has `sanitize` (tests under ASan and UBSan), `cover` (coverage summary), `lint` (clang-tidy), `format` (clang-format) and `check` (all of format, lint and tests). Configuring links `compile_commands.json` into the repo root, so clangd works without any setup.

On Windows you can add a File Explorer submenu for files, folders and `.bale` archives:

```powershell
powershell -ExecutionPolicy Bypass -File tools/install-windows-context-menu.ps1 C:\path\to\bale.exe
```

It creates `<item>.bale`, or extracts a `.bale` next to itself or into a folder. Run the script with `-Uninstall` to remove it. On Windows 11 it shows up under **Show more options**.

## Benchmarks

The presets come from measurements, and the harness is in the repo. Build with `-DBALE_BUILD_BENCHMARKS=ON` in a Release build, make a corpus, then run it:

```sh
python3 tools/bench/make_corpus.py corpus --add source=../some-repo
python3 tools/bench/run_codec_bench.py --bench build/release/bench/bale_bench_codecs \
    --bale build/release/src/cli/bale --corpus corpus --out results --cpu 3
```

The corpus is a mix of generated groups (prose, many small JSON files, shifted repeats, structured records, random bytes) and any real directories you add with `--add`. Add some real ones, because generated data only tells you so much. `--sizes 1M,100M,1G` adds one single-file group per size, and `--no-synthetic` skips the generated groups. Keep large corpora and `--work-dir` on a real disk, not a RAM-backed `/tmp`.

Codecs are compared on identical fixed chunks with dedup off, each in its own process, with medians over repeated runs. A second pass times `bale create` and `bale extract` for every group and preset and records peak memory. `results/summary.md` is the readable version and `results.json` has everything, including the machine description. Don't merge numbers from different machines into one ranking.

## Layout

```text
src/base       errors, checked arithmetic, byte order
src/io         bounded byte reader, positional file I/O
src/fswalk     sorted directory walk shared by every writer
src/checksum   CRC-32, CRC32C and domain-separated BLAKE3
src/codecs     DEFLATE, zstd, LZ4, LZMA2, xz, brotli, bzip2 encoders and decoders
src/format     native wire format: ULEB128, canonical TLV, superblock, records, footer
src/archive    native archive: chunking, snapshot, writer, reader, compactor, parity, encryption, signatures
src/formats    ZIP, 7z, TAR, gzip, zstd, xz, bzip2, AR, CPIO, RPM, CAB, WIM, ISO9660, UDF, plus detection
src/security   archive path rules, case-fold collisions, resource budgets
src/extract    extraction into a directory with atomic staging
src/transfer   chunk transfer, packing and receiving, used by the C API
src/capi       the C API (include/bale.h)
src/cli        the bale command: commands, archives, terminal
tests          fuzzers, reference decoder check, CLI interoperability, C API test
```

Unit tests (`*_test.cpp`) sit next to the code they cover, along with their fixtures and golden data.

## License

Apache-2.0, see [LICENSE](LICENSE). Bundled codecs keep their own licenses: zlib-ng (zlib), zstd and LZ4 (BSD), BLAKE3 (CC0 or Apache-2.0), liblzma (0BSD), bzip2 (BSD-style), brotli (MIT), libsodium (ISC).
