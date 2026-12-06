"""Runs the bale CLI against archives written by Python's own tarfile, zipfile, gzip and zstd."""

import filecmp
import gzip
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import unicodedata
from pathlib import Path

try:
    from compression import zstd
except ImportError:
    zstd = None

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_UNSUPPORTED = 3
EXIT_INVALID = 4
EXIT_INTEGRITY = 5
EXIT_UNSAFE_PATH = 7
EXIT_IO = 8
EXIT_LIMIT = 9
EXIT_ALREADY_EXISTS = 10

BALE = Path(sys.argv[1]).resolve()
REFERENCE = Path(__file__).resolve().parents[2] / "tools" / "reference" / "bale_reference.py"
UDF_BRIDGE = (
    Path(__file__).resolve().parents[2] / "src" / "formats" / "udf" / "data" / "bridge.udf"
)
UDF_EMPTY = (
    Path(__file__).resolve().parents[2] / "src" / "formats" / "udf" / "data" / "empty.udf"
)
failures = []


def run(*args, cwd):
    return subprocess.run(
        [str(BALE), *map(str, args)],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def run_bytes(*args, cwd, input_bytes=None, env=None):
    return subprocess.run(
        [str(BALE), *map(str, args)],
        cwd=cwd,
        input=input_bytes,
        capture_output=True,
        env=env,
        timeout=60,
    )


def check(name, condition, detail=""):
    if not condition:
        failures.append(f"{name}: {detail}")


def expect_exit(name, result, code):
    check(name, result.returncode == code, f"exit {result.returncode}, wanted {code}\n{result.stderr}")


def make_tree(root):
    (root / "docs" / "deep").mkdir(parents=True)
    (root / "empty").mkdir()
    (root / "hello.txt").write_bytes(b"hello\n")
    (root / "docs" / "notes.md").write_bytes(b"# notes\n" * 500)
    (root / "docs" / "deep" / "random.bin").write_bytes(os.urandom(300_000))
    (root / "docs" / "deep" / "copy.bin").write_bytes((root / "docs" / "deep" / "random.bin").read_bytes())
    (root / "zero.dat").write_bytes(b"")


def same_tree(left, right):
    comparison = filecmp.dircmp(left, right)
    if comparison.left_only or comparison.right_only or comparison.funny_files:
        return False
    _, mismatch, errors = filecmp.cmpfiles(left, right, comparison.common_files, shallow=False)
    if mismatch or errors:
        return False
    return all(same_tree(Path(left) / name, Path(right) / name) for name in comparison.common_dirs)


def tar_bytes(source, mode):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode, format=tarfile.PAX_FORMAT) as archive:
        for path in sorted(source.rglob("*")):
            archive.add(path, arcname=path.relative_to(source).as_posix(), recursive=False)
    return buffer.getvalue()


def zip_bytes(source, compression):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=compression) as archive:
        for path in sorted(source.rglob("*")):
            name = path.relative_to(source).as_posix()
            archive.write(path, arcname=name + "/" if path.is_dir() else name)
    return buffer.getvalue()


def round_trip(name, work, source, archive_name, payload):
    archive = work / archive_name
    archive.write_bytes(payload)
    output = work / (archive_name + ".out")

    expect_exit(f"{name} test", run("test", archive, cwd=work), EXIT_OK)
    listed = run("list", archive, cwd=work)
    expect_exit(f"{name} list", listed, EXIT_OK)
    check(f"{name} list", "docs/deep/random.bin" in listed.stdout, listed.stdout)

    converted = work / (archive_name + ".converted")
    expect_exit(
        f"{name} convert to tar",
        run("convert", "--format", "tar", archive, converted, cwd=work),
        EXIT_OK,
    )
    check(f"{name} converted", tar_members(converted, "r:") == expected_members(source))

    expect_exit(f"{name} extract", run("extract", archive, "-o", output, cwd=work), EXIT_OK)
    check(f"{name} contents", same_tree(source, output), "extracted tree differs")


def test_round_trips(work, source):
    round_trip("tar", work, source, "plain.tar", tar_bytes(source, "w"))
    round_trip("tar.gz", work, source, "packed.tgz", tar_bytes(source, "w:gz"))
    round_trip("tar.xz", work, source, "packed.tar.xz", tar_bytes(source, "w:xz"))
    round_trip("tar.bz2", work, source, "packed.tar.bz2", tar_bytes(source, "w:bz2"))
    round_trip("zip stored", work, source, "stored.zip", zip_bytes(source, zipfile.ZIP_STORED))
    round_trip("zip deflate", work, source, "deflate.zip", zip_bytes(source, zipfile.ZIP_DEFLATED))
    if zstd is not None:
        round_trip("tar.zst", work, source, "packed.tar.zst", zstd.compress(tar_bytes(source, "w")))


def test_native(work, source):
    archive = work / "native.bale"
    created = run("create", archive, source, cwd=work)
    expect_exit("bale create", created, EXIT_OK)
    expect_exit("bale create again", run("create", archive, source, cwd=work), EXIT_ALREADY_EXISTS)
    expect_exit("bale test", run("test", archive, cwd=work), EXIT_OK)

    small = work / "small.bale"
    expect_exit("bale create small", run("create", small, source, "--preset", "small", cwd=work), EXIT_OK)
    info = run("info", small, cwd=work)
    expect_exit("bale info", info, EXIT_OK)
    check("bale info preset", "preset: small" in info.stdout and "zstd level 19" in info.stdout, info.stdout)

    output = work / "native.out"
    expect_exit("bale extract", run("extract", archive, "-o", output, cwd=work), EXIT_OK)
    check("bale contents", same_tree(source, output), "extracted tree differs")

    updated_source = work / "updated-source"
    updated_source.mkdir()
    (updated_source / "replacement.txt").write_text("new snapshot\n", encoding="utf-8")
    expect_exit("bale update", run("update", archive, updated_source, cwd=work), EXIT_OK)
    expect_exit("bale updated test", run("test", archive, cwd=work), EXIT_OK)
    listing = run("list", archive, cwd=work)
    expect_exit("bale updated list", listing, EXIT_OK)
    check("updated snapshot entry", "replacement.txt" in listing.stdout, listing.stdout)
    check("old snapshot entry removed", "docs/deep/random.bin" not in listing.stdout, listing.stdout)

    history = run("history", archive, cwd=work)
    expect_exit("bale history", history, EXIT_OK)
    check(
        "history lists both generations and marks the current one",
        "generation 1" in history.stdout and "* generation 2" in history.stdout,
        history.stdout,
    )

    old_listing = run("list", archive, "--generation=1", cwd=work)
    expect_exit("bale old list", old_listing, EXIT_OK)
    check(
        "old snapshot entry",
        "docs/deep/random.bin" in old_listing.stdout,
        old_listing.stdout,
    )
    check(
        "new snapshot absent from old listing",
        "replacement.txt" not in old_listing.stdout,
        old_listing.stdout,
    )
    old_output = work / "native-old.out"
    expect_exit(
        "bale old extract",
        run("extract", archive, "-o", old_output, "--generation", "1", cwd=work),
        EXIT_OK,
    )
    check("old snapshot contents", same_tree(source, old_output), "old snapshot tree differs")
    expect_exit("bale old test", run("test", archive, "--generation", "1", cwd=work), EXIT_OK)
    old_info = run("info", archive, "--generation=1", cwd=work)
    expect_exit("bale old info", old_info, EXIT_OK)
    check("old snapshot info", "generation: 1" in old_info.stdout, old_info.stdout)
    old_tar = work / "native-old.tar"
    expect_exit(
        "bale old convert",
        run("convert", archive, old_tar, "--format", "tar", "--generation", "1", cwd=work),
        EXIT_OK,
    )
    check(
        "old snapshot converted",
        "docs/deep/random.bin" in tar_members(old_tar, "r:")
        and "replacement.txt" not in tar_members(old_tar, "r:"),
        "old snapshot conversion differs",
    )
    expect_exit(
        "missing generation",
        run("list", archive, "--generation", "3", cwd=work),
        EXIT_UNSUPPORTED,
    )

    archive_size = archive.stat().st_size
    compacted = work / "compacted.bale"
    expect_exit("bale compact", run("compact", archive, compacted, cwd=work), EXIT_OK)
    expect_exit("bale compacted test", run("test", compacted, cwd=work), EXIT_OK)
    check("compact preserves source", archive.stat().st_size == archive_size)
    compacted_listing = run("list", compacted, cwd=work)
    expect_exit("bale compacted list", compacted_listing, EXIT_OK)
    check(
        "compacted snapshot entry",
        "replacement.txt" in compacted_listing.stdout,
        compacted_listing.stdout,
    )

    for codec, level, shown in (("zstd", "9", "zstd level 9"), ("lz4", "12", "lz4 level 12")):
        compressed = work / f"{codec}.bale"
        expect_exit(
            f"bale {codec} create",
            run("create", "--level", level, "--codec", codec, compressed, source, cwd=work),
            EXIT_OK,
        )
        expect_exit(f"bale {codec} test", run("test", compressed, cwd=work), EXIT_OK)
        info = run("info", compressed, cwd=work)
        check(f"bale {codec} info", shown in info.stdout, info.stdout)
        compressed_output = work / f"{codec}.out"
        expect_exit(
            f"bale {codec} extract",
            run("extract", compressed, "-o", compressed_output, cwd=work),
            EXIT_OK,
        )
        check(f"bale {codec} contents", same_tree(source, compressed_output), "extracted tree differs")

    rejected = work / "rejected.bale"
    for codec, level in (("zstd", "0"), ("zstd", "23"), ("lz4", "-1"), ("lz4", "13"), ("raw", "1")):
        expect_exit(
            f"bale {codec} level {level}",
            run("create", "--codec", codec, "--level", level, rejected, source, cwd=work),
            EXIT_USAGE,
        )

    corrupt = work / "corrupt.bale"
    data = bytearray(archive.read_bytes())
    data[200] ^= 0x01
    corrupt.write_bytes(bytes(data))
    result = run("test", corrupt, cwd=work)
    check("bale corrupt", result.returncode in (EXIT_INVALID, EXIT_INTEGRITY), result.stderr)


def test_native_unicode_paths(work):
    source = work / "origem-ação-東京"
    source.mkdir()
    (source / "資料.txt").write_text("arquivo com acentos\n", encoding="utf-8")
    archive = work / "arquivo-ação.bale"
    expect_exit("unicode bale create", run("create", archive, source, cwd=work), EXIT_OK)
    expect_exit("unicode bale test", run("test", archive, cwd=work), EXIT_OK)

    output = work / "extração-東京"
    expect_exit("unicode bale extract", run("extract", archive, "-o", output, cwd=work), EXIT_OK)
    check("unicode bale contents", same_tree(source, output), "extracted tree differs")

    context_source = work / "contexto-ação-東京"
    context_source.mkdir()
    (context_source / "arquivo.txt").write_text("context menu\n", encoding="utf-8")
    context_archive = Path(str(context_source) + ".bale")
    expect_exit(
        "context add directory",
        run("context", "add", context_source, cwd=work),
        EXIT_OK,
    )
    original = work / "contexto-original"
    context_source.rename(original)
    expect_exit(
        "context extract folder",
        run("context", "extract-folder", context_archive, cwd=work),
        EXIT_OK,
    )
    check("context directory contents", same_tree(original, context_source), "extracted tree differs")

    single_dir = work / "context-single"
    single_dir.mkdir()
    single_file = single_dir / "nota-東京.txt"
    single_file.write_text("single file\n", encoding="utf-8")
    single_archive = Path(str(single_file) + ".bale")
    expect_exit("context add file", run("context", "add", single_file, cwd=work), EXIT_OK)
    single_file.unlink()
    expect_exit(
        "context extract here",
        run("context", "extract-here", single_archive, cwd=work),
        EXIT_OK,
    )
    check("context file contents", single_file.read_text(encoding="utf-8") == "single file\n")


def load_reference():
    spec = importlib.util.spec_from_file_location("bale_reference", REFERENCE)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_reference_archive(work):
    archive = work / "reference.bale"
    archive.write_bytes(load_reference().golden_archive())

    expect_exit("reference test", run("test", archive, cwd=work), EXIT_OK)
    listed = run("list", archive, cwd=work)
    check("reference list", listed.stdout.split() == ["d", "d/f", "d/g", "e"], listed.stdout)

    output = work / "reference.out"
    expect_exit("reference extract", run("extract", archive, "-o", output, cwd=work), EXIT_OK)
    check("reference contents", (output / "d" / "g").read_bytes() == b"hello")


def test_single_gzip(work):
    archive = work / "note.txt.gz"
    archive.write_bytes(gzip.compress(b"just one file\n" * 100))
    output = work / "gz.out"
    expect_exit("gzip extract", run("extract", archive, "-o", output, cwd=work), EXIT_OK)
    extracted = list(output.iterdir())
    check("gzip extract", len(extracted) == 1, str(extracted))
    if extracted:
        check("gzip contents", extracted[0].read_bytes() == b"just one file\n" * 100)


def test_single_xz(work):
    import lzma

    archive = work / "note.txt.xz"
    archive.write_bytes(lzma.compress(b"just one file\n" * 100, preset=6))
    output = work / "xz.out"
    expect_exit("xz list", run("list", archive, cwd=work), EXIT_OK)
    expect_exit("xz test", run("test", archive, cwd=work), EXIT_OK)
    expect_exit("xz extract", run("extract", archive, "-o", output, cwd=work), EXIT_OK)
    extracted = list(output.iterdir())
    check("xz extract", len(extracted) == 1, str(extracted))
    if extracted:
        check("xz names", extracted[0].name == "note.txt", str(extracted))
        check("xz contents", extracted[0].read_bytes() == b"just one file\n" * 100)


def test_single_bz2(work):
    import bz2

    archive = work / "note.txt.bz2"
    archive.write_bytes(bz2.compress(b"just one file\n" * 100, compresslevel=9))
    output = work / "bz2.out"
    expect_exit("bzip2 list", run("list", archive, cwd=work), EXIT_OK)
    expect_exit("bzip2 test", run("test", archive, cwd=work), EXIT_OK)
    expect_exit("bzip2 extract", run("extract", archive, "-o", output, cwd=work), EXIT_OK)
    extracted = list(output.iterdir())
    check("bzip2 extract", len(extracted) == 1, str(extracted))
    if extracted:
        check("bzip2 names", extracted[0].name == "note.txt", str(extracted))
        check("bzip2 contents", extracted[0].read_bytes() == b"just one file\n" * 100)


def test_hostile_tar(work):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for name, data in [("../escape.txt", b"x"), ("/absolute.txt", b"x"), ("ok/fine.txt", b"fine")]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))

        link = tarfile.TarInfo("ok/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../outside"
        archive.addfile(link)

        through = tarfile.TarInfo("ok/link/pwned.txt")
        through.size = 5
        archive.addfile(through, io.BytesIO(b"pwned"))

    archive = work / "hostile.tar"
    archive.write_bytes(buffer.getvalue())
    output = work / "hostile.out"
    outside = work / "outside"
    outside.mkdir()

    result = run("extract", archive, "-o", output, "--allow-symlinks", cwd=work)
    expect_exit("hostile tar", result, EXIT_UNSAFE_PATH)
    check("hostile tar contained", not any(outside.iterdir()), "wrote outside the output")
    check("hostile tar escape", not (work / "escape.txt").exists(), "escaped the output")
    fine = output / "ok" / "fine.txt"
    check("hostile tar kept good entry", fine.is_file() and fine.read_bytes() == b"fine")


def test_corrupt_zip(work):
    payload = bytearray(zip_bytes_single(b"A" * 1000))
    offset = payload.index(b"A" * 1000)
    payload[offset] = ord("B")
    archive = work / "crc.zip"
    archive.write_bytes(bytes(payload))
    output = work / "crc.out"

    expect_exit("zip crc test", run("test", archive, cwd=work), EXIT_INTEGRITY)
    expect_exit("zip crc extract", run("extract", archive, "-o", output, cwd=work), EXIT_INTEGRITY)
    check("zip crc leftovers", not output.exists() or not any(output.rglob("*")), "partial file left")


def test_cp437_zip_name(work):
    archive = work / "cp437.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("aaaa.txt", b"legacy name\n")

    payload = archive.read_bytes()
    check("cp437 fixture headers", payload.count(b"aaaa.txt") == 2, "unexpected ZIP layout")
    archive.write_bytes(payload.replace(b"aaaa.txt", b"caf\x82.txt"))

    listed = run("list", archive, cwd=work)
    expect_exit("cp437 ZIP list", listed, EXIT_OK)
    check("cp437 ZIP name", "café.txt" in listed.stdout, listed.stdout)

    output = work / "cp437.out"
    expect_exit("cp437 ZIP extract", run("extract", archive, "-o", output, cwd=work), EXIT_OK)
    extracted = output / "café.txt"
    check(
        "cp437 ZIP contents",
        extracted.is_file() and extracted.read_bytes() == b"legacy name\n",
        "decoded path or contents differ",
    )


def zip_bytes_single(data):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("data.bin", data)
    return buffer.getvalue()


def test_truncated_tgz(work, source):
    payload = tar_bytes(source, "w:gz")
    archive = work / "cut.tgz"
    archive.write_bytes(payload[: len(payload) // 2])
    expect_exit("truncated tgz", run("test", archive, cwd=work), EXIT_INVALID)

    for name, mode in (("cut.tar.xz", "w:xz"), ("cut.tar.bz2", "w:bz2")):
        payload = tar_bytes(source, mode)
        archive = work / name
        archive.write_bytes(payload[: len(payload) // 2])
        expect_exit(f"truncated {name}", run("test", archive, cwd=work), EXIT_INVALID)


def test_no_xz_bzip2_output(work, source):
    archive = work / "plain.tar"
    archive.write_bytes(tar_bytes(source, "w"))

    for name in ("out.tar.xz", "out.tar.bz2", "out.txz", "out.tbz2"):
        output = work / name
        expect_exit(
            f"no {name} output",
            run("convert", archive, output, cwd=work),
            EXIT_USAGE,
        )
        check(f"no {name} leftovers", not output.exists())
        expect_exit(
            f"no {name} create",
            run("create", output, source, cwd=work),
            EXIT_USAGE,
        )
        check(f"no {name} created", not output.exists())


def test_errors_and_escaping(work):
    junk = work / "junk.bin"
    junk.write_bytes(b"not an archive at all" * 10)
    expect_exit("unknown format", run("list", junk, cwd=work), EXIT_UNSUPPORTED)
    expect_exit("missing file", run("list", work / "missing.zip", cwd=work), EXIT_IO)
    expect_exit("bad command", run("frobnicate", cwd=work), EXIT_USAGE)
    expect_exit("no archive", run("list", cwd=work), EXIT_USAGE)

    archive = work / "escape.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("red\x1b[31mname", b"x")
    listed = run("list", archive, cwd=work)
    check("terminal escaping", "\x1b" not in listed.stdout and "\\x1b" in listed.stdout, listed.stdout)


def make_rich_tree(root):
    long_dir = root / ("d" * 120)
    long_dir.mkdir(parents=True)
    (long_dir / "inside.txt").write_bytes(b"split between prefix and name\n")
    (root / ("n" * 150 + ".txt")).write_bytes(b"needs a pax path\n")
    (root / "ação-東京").mkdir()
    (root / "ação-東京" / "資料.txt").write_text("unicode\n", encoding="utf-8")
    (root / "empty-dir" / "nested-empty").mkdir(parents=True)
    (root / "empty.txt").write_bytes(b"")
    (root / "text.txt").write_bytes(b"compressible line of text\n" * 20_000)
    (root / "random.bin").write_bytes(os.urandom(1_500_000))
    if os.name != "nt":
        os.symlink("text.txt", root / "link-to-text")
        os.symlink("l" * 120, root / "long-link")
    os.link(root / "text.txt", root / "hard-text")


def expected_members(source):
    members = {}
    for path in sorted(source.rglob("*")):
        name = path.relative_to(source).as_posix()
        if path.is_symlink():
            members[name] = ("symlink", os.readlink(path))
        elif path.is_dir():
            members[name] = ("dir", None)
        else:
            members[name] = ("file", path.read_bytes())
    return members


def member_difference(expected, actual):
    missing = sorted(expected.keys() - actual.keys())
    extra = sorted(actual.keys() - expected.keys())
    changed = []
    for name in sorted(expected.keys() & actual.keys()):
        expected_kind, expected_value = expected[name]
        actual_kind, actual_value = actual[name]
        if expected_kind != actual_kind or expected_value != actual_value:
            expected_size = len(expected_value) if isinstance(expected_value, bytes) else None
            actual_size = len(actual_value) if isinstance(actual_value, bytes) else None
            changed.append((name, expected_kind, expected_size, actual_kind, actual_size))
    return f"missing={missing[:5]}, extra={extra[:5]}, changed={changed[:5]}"


def normalize_member_names(members):
    normalized = {}
    for name, value in members.items():
        canonical = unicodedata.normalize("NFC", name)
        if canonical in normalized:
            return None
        normalized[canonical] = value
    return normalized


def zip_members(archive):
    members = {}
    with zipfile.ZipFile(archive) as handle:
        check("python zip testzip", handle.testzip() is None)
        for info in handle.infolist():
            mode = info.external_attr >> 16
            name = info.filename.rstrip("/")
            if info.is_dir():
                members[name] = ("dir", None)
            elif (mode & 0o170000) == 0o120000:
                members[name] = ("symlink", handle.read(info).decode("utf-8"))
            else:
                members[name] = ("file", handle.read(info))
    return members


def tar_members(archive, mode):
    members = {}
    with tarfile.open(archive, mode) as handle:
        contents = {}
        for info in handle.getmembers():
            name = info.name.rstrip("/")
            if info.isdir():
                members[name] = ("dir", None)
            elif info.issym():
                members[name] = ("symlink", info.linkname)
            elif info.islnk():
                members[name] = ("file", contents[info.linkname])
            else:
                contents[info.name] = handle.extractfile(info).read()
                members[name] = ("file", contents[info.name])
    return members


def system_extract(name, command, output):
    output.mkdir()
    result = subprocess.run(command, cwd=output, capture_output=True)
    check(name, result.returncode == 0, result.stderr.decode("utf-8", "replace"))


def test_created_formats(work):
    source = work / "rich-source"
    make_rich_tree(source)
    expected = expected_members(source)

    readers = {
        "rich.zip": lambda path: zip_members(path),
        "rich.tar": lambda path: tar_members(path, "r:"),
        "rich.tgz": lambda path: tar_members(path, "r:gz"),
    }
    if zstd is not None:
        readers["rich.tar.zst"] = lambda path: tar_members(path, "r:zst")
    else:
        readers["rich.tar.zst"] = None

    for archive_name, reader in readers.items():
        archive = work / archive_name
        created = run("create", archive, source, cwd=work)
        expect_exit(f"create {archive_name}", created, EXIT_OK)
        if reader is not None:
            read_members = reader(archive)
            check(
                f"python reads {archive_name}",
                read_members == expected,
                member_difference(expected, read_members),
            )

        output = work / (archive_name + ".bale-out")
        extracted = run("extract", archive, "-o", output, "--allow-symlinks", cwd=work)
        expect_exit(f"bale extracts {archive_name}", extracted, EXIT_OK)
        extracted_members = expected_members(output)
        check(
            f"bale round trip {archive_name}",
            extracted_members == expected,
            member_difference(expected, extracted_members),
        )

    first = (work / "rich.tar").read_bytes()
    (work / "rich.tar").unlink()
    expect_exit("create tar again", run("create", work / "rich.tar", source, cwd=work), EXIT_OK)
    check("tar output is deterministic", (work / "rich.tar").read_bytes() == first)

    if os.name != "nt" and shutil.which("unzip"):
        output = work / "unzip-out"
        system_extract("system unzip", ["unzip", "-q", str(work / "rich.zip")], output)
        check("system unzip contents", expected_members(output) == expected)
    if os.name != "nt" and shutil.which("tar"):
        for archive_name in ("rich.tar", "rich.tgz"):
            output = work / (archive_name + ".tar-out")
            system_extract(f"system tar {archive_name}", ["tar", "-xf", str(work / archive_name)], output)
            expected_names = normalize_member_names(expected)
            actual = normalize_member_names(expected_members(output))
            if expected_names is None or actual is None:
                check(
                    f"system tar {archive_name} contents",
                    False,
                    "Unicode path normalization collision",
                )
                continue
            check(
                f"system tar {archive_name} contents",
                actual == expected_names,
                member_difference(expected_names, actual),
            )
    if shutil.which("zstd"):
        result = subprocess.run(["zstd", "-t", "-q", str(work / "rich.tar.zst")], capture_output=True)
        check("system zstd test", result.returncode == 0, result.stderr.decode("utf-8", "replace"))

    chain = ["rich.zip", "chain.tar.gz", "chain.bale", "chain.tar.zst", "chain.zip", "chain.tar"]
    for previous, following in zip(chain, chain[1:]):
        converted = run("convert", work / previous, work / following, cwd=work)
        expect_exit(f"convert {previous} to {following}", converted, EXIT_OK)
    check("converted chain", tar_members(work / "chain.tar", "r:") == expected)

    stored = work / "level0.zip"
    expect_exit("zip level 0", run("create", stored, source, "--level", "0", cwd=work), EXIT_OK)
    with zipfile.ZipFile(stored) as handle:
        check("zip level 0 stores", all(i.compress_type == zipfile.ZIP_STORED for i in handle.infolist()))
    with zipfile.ZipFile(work / "rich.zip") as handle:
        methods = {i.filename: i.compress_type for i in handle.infolist()}
        check("zip deflates text", methods["text.txt"] == zipfile.ZIP_DEFLATED)
        check("zip stores random", methods["random.bin"] == zipfile.ZIP_STORED)

    forced = work / "forced.bin"
    expect_exit("forced format", run("create", forced, source, "--format", "tar.gz", cwd=work), EXIT_OK)
    check("forced format is gzip", forced.read_bytes()[:2] == b"\x1f\x8b")

    for args in (
        ("create", work / "unknown.out", source),
        ("create", work / "bad.zip", source, "--threads", "2"),
        ("create", work / "bad.zip", source, "--preset", "small"),
        ("create", work / "bad.tar", source, "--level", "3"),
        ("create", work / "bad.zip", source, "--level", "10"),
        ("create", work / "bad.zip", source, "--format", "rar"),
        ("convert", work / "rich.zip", work / "bad.bale", "--level", "3"),
    ):
        expect_exit(f"usage {args[1:]}", run(*args, cwd=work), EXIT_USAGE)
        check(f"usage leaves nothing {args[1:]}", not Path(args[2] if args[0] == "convert" else args[1]).exists())

    expect_exit("zip refuses overwrite", run("create", work / "rich.zip", source, cwd=work), EXIT_ALREADY_EXISTS)
    check("zip kept on refusal", zip_members(work / "rich.zip") == expected)

    missing = work / "missing.zip"
    result = run("create", missing, work / "no-such-dir", cwd=work)
    check("missing source fails", result.returncode != EXIT_OK, result.stderr)
    check("partial output removed", not missing.exists())


def test_signatures(work, source):
    seed = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    pub = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
    other_pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    other_seed = "ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00"
    keys = work / "sign.keys"
    keys.write_text(seed + "\n", encoding="utf-8")

    archive = work / "signed.bale"
    expect_exit(
        "signed create",
        run("create", archive, source, "--sign", keys, cwd=work),
        EXIT_OK,
    )
    expect_exit("signed test", run("test", archive, "--verify-key", pub, cwd=work), EXIT_OK)
    expect_exit(
        "signed test wrong key",
        run("test", archive, "--verify-key", other_pub, cwd=work),
        EXIT_INTEGRITY,
    )
    expect_exit("signed list", run("list", archive, "--verify-key", pub, cwd=work), EXIT_OK)
    info = run("info", archive, "--verify-key", pub, cwd=work)
    expect_exit("signed info", info, EXIT_OK)
    check("signed info signer", pub in info.stdout, info.stdout)
    expect_exit(
        "signed extract",
        run("extract", archive, "-o", work / "signed.out", "--verify-key", pub, cwd=work),
        EXIT_OK,
    )
    expect_exit(
        "signed extract wrong key",
        run("extract", archive, "-o", work / "signed.bad", "--verify-key", other_pub, cwd=work),
        EXIT_INTEGRITY,
    )
    check(
        "unsigned archive ignores signatures",
        run("test", work / "native.bale", cwd=work).returncode == EXIT_OK,
        "plain test regressed",
    )
    expect_exit(
        "unsigned archive with verify key",
        run("test", work / "native.bale", "--verify-key", pub, cwd=work),
        EXIT_INTEGRITY,
    )
    zipped = work / "plain.zip"
    expect_exit(
        "zip create",
        run("create", zipped, source, "--format", "zip", cwd=work),
        EXIT_OK,
    )
    expect_exit(
        "zip verify key rejected",
        run("test", zipped, "--verify-key", pub, cwd=work),
        EXIT_INVALID,
    )

    # NOTE: adoption path: an unsigned archive gains signatures on update; only the latest
    # NOTE: commit verifies, history stays readable.
    adopted = work / "adopted.bale"
    expect_exit("adopted create", run("create", adopted, source, cwd=work), EXIT_OK)
    keys.write_text(seed + "\n", encoding="utf-8")
    expect_exit(
        "adopted update",
        run("update", adopted, source, "--sign", keys, cwd=work),
        EXIT_OK,
    )
    expect_exit("adopted test", run("test", adopted, "--verify-key", pub, cwd=work), EXIT_OK)

    # NOTE: rotation: the second generation is signed by a new key, so the old key stops
    # NOTE: verifying and the new key starts.
    keys.write_text(other_seed + "\n", encoding="utf-8")
    expect_exit(
        "signed update",
        run("update", archive, source, "--sign", keys, cwd=work),
        EXIT_OK,
    )
    expect_exit(
        "rotated old key",
        run("test", archive, "--verify-key", pub, cwd=work),
        EXIT_INTEGRITY,
    )
    rotated_info = run("info", archive, cwd=work)
    expect_exit("rotated info", rotated_info, EXIT_OK)
    new_pub = ""
    for line in rotated_info.stdout.splitlines():
        if line.startswith("signer: "):
            new_pub = line.split()[1]
    check("rotated info shows new signer", len(new_pub) == 64 and new_pub != pub, rotated_info.stdout)
    if new_pub:
        expect_exit(
            "rotated new key",
            run("test", archive, "--verify-key", new_pub, cwd=work),
            EXIT_OK,
        )

    # NOTE: compact drops the old commit digest, so it refuses a signed source instead of
    # NOTE: emitting silently unsigned output; --sign re-signs the compacted archive.
    compacted = work / "signed-compact.bale"
    expect_exit(
        "compact signed refused",
        run("compact", archive, compacted, cwd=work),
        EXIT_INVALID,
    )
    expect_exit(
        "compact signed resigned",
        run("compact", archive, compacted, "--sign", keys, cwd=work),
        EXIT_OK,
    )
    expect_exit(
        "compacted verify",
        run("test", compacted, "--verify-key", new_pub or other_pub, cwd=work),
        EXIT_OK,
    )
    expect_exit(
        "sign missing key file",
        run("create", work / "missing.bale", source, "--sign", work / "nope.keys", cwd=work),
        EXIT_IO,
    )


def test_standard_streams(work, source):
    native = work / "stream.bale"
    expect_exit("stream create", run("create", native, source, cwd=work), EXIT_OK)
    payload = native.read_bytes()
    magic = b"BALE\r\n\x1a\n"

    listed = run_bytes("list", "-", cwd=work, input_bytes=payload)
    check(
        "stdin list",
        listed.returncode == EXIT_OK and b"docs/deep/random.bin" in listed.stdout,
        listed.stderr.decode("utf-8", "replace"),
    )

    tested = run_bytes("test", "-", cwd=work, input_bytes=payload)
    check(
        "stdin test",
        tested.returncode == EXIT_OK,
        tested.stderr.decode("utf-8", "replace"),
    )

    output = work / "stdin-out"
    extracted = run_bytes("extract", "-", "-o", output, cwd=work, input_bytes=payload)
    check(
        "stdin extract",
        extracted.returncode == EXIT_OK,
        extracted.stderr.decode("utf-8", "replace"),
    )
    check("stdin extract contents", same_tree(source, output), "extracted tree differs")

    info = run_bytes("info", "-", cwd=work, input_bytes=payload)
    check(
        "stdin info",
        info.returncode == EXIT_OK and info.stdout.startswith(b"format: bale"),
        info.stderr.decode("utf-8", "replace"),
    )

    streamed = run_bytes("create", "-", source, "--format", "bale", cwd=work)
    check(
        "create to stdout",
        streamed.returncode == EXIT_OK and streamed.stdout.startswith(magic),
        streamed.stderr.decode("utf-8", "replace"),
    )
    check(
        "create to stdout reports on stderr",
        b"created -:" in streamed.stderr,
        streamed.stderr.decode("utf-8", "replace"),
    )
    streamed_test = run_bytes("test", "-", cwd=work, input_bytes=streamed.stdout)
    check(
        "streamed archive verifies",
        streamed_test.returncode == EXIT_OK,
        streamed_test.stderr.decode("utf-8", "replace"),
    )

    tarred = run_bytes("create", "-", source, "--format", "tar", cwd=work)
    check("tar to stdout", tarred.returncode == EXIT_OK, tarred.stderr.decode("utf-8", "replace"))
    with tarfile.open(fileobj=io.BytesIO(tarred.stdout), mode="r:") as archive:
        check(
            "tar stdout members",
            "docs/deep/random.bin" in archive.getnames(),
            "missing member",
        )

    converted = run_bytes("convert", "-", "-", "--format", "tar", cwd=work, input_bytes=payload)
    check(
        "convert stream to stream",
        converted.returncode == EXIT_OK,
        converted.stderr.decode("utf-8", "replace"),
    )
    check(
        "convert reports on stderr",
        b"converted -" in converted.stderr,
        converted.stderr.decode("utf-8", "replace"),
    )
    with tarfile.open(fileobj=io.BytesIO(converted.stdout), mode="r:") as archive:
        check(
            "converted stream members",
            "docs/deep/random.bin" in archive.getnames(),
            "missing member",
        )

    for format_name in ("zip", "7z"):
        refused = run_bytes("create", "-", source, "--format", format_name, cwd=work)
        check(
            f"{format_name} refuses stdout",
            refused.returncode == EXIT_USAGE and b"seekable" in refused.stderr,
            f"exit {refused.returncode}: {refused.stderr.decode('utf-8', 'replace')}",
        )

    synced = run_bytes("create", "-", source, "--format", "bale", "--sync", cwd=work)
    check(
        "stdout refuses --sync",
        synced.returncode == EXIT_USAGE,
        f"exit {synced.returncode}",
    )

    updated = run_bytes("update", "-", source, cwd=work, input_bytes=b"")
    check(
        "update refuses stdin",
        updated.returncode == EXIT_USAGE,
        f"exit {updated.returncode}",
    )

    compacted = run_bytes("compact", native, "-", cwd=work)
    check(
        "compact to stdout",
        compacted.returncode == EXIT_OK and compacted.stdout.startswith(magic),
        compacted.stderr.decode("utf-8", "replace"),
    )
    compacted_path = work / "compacted-stream.bale"
    compacted_path.write_bytes(compacted.stdout)
    expect_exit("compacted stream test", run("test", compacted_path, cwd=work), EXIT_OK)

    compact_sync = run_bytes("compact", native, "-", "--sync", cwd=work)
    check(
        "compact stdout refuses --sync",
        compact_sync.returncode == EXIT_USAGE,
        f"exit {compact_sync.returncode}",
    )

    spool_directory = work / "spool-tmp"
    spool_directory.mkdir()
    environment = os.environ.copy()
    environment["TMPDIR"] = str(spool_directory)
    environment["TMP"] = str(spool_directory)
    environment["TEMP"] = str(spool_directory)
    spooled = run_bytes("list", "-", cwd=work, input_bytes=payload, env=environment)
    check(
        "stdin list with private spool",
        spooled.returncode == EXIT_OK and b"docs/deep/random.bin" in spooled.stdout,
        spooled.stderr.decode("utf-8", "replace"),
    )
    check(
        "spool leaves no file behind",
        not any(spool_directory.iterdir()),
        str(list(spool_directory.iterdir())),
    )

    empty = run_bytes("list", "-", cwd=work, input_bytes=b"")
    check("empty stdin is refused", empty.returncode == EXIT_UNSUPPORTED, f"exit {empty.returncode}")

    stored_zip = zip_bytes(source, zipfile.ZIP_STORED)
    zip_stdin = run_bytes("test", "-", cwd=work, input_bytes=stored_zip)
    check(
        "zip stdin test",
        zip_stdin.returncode == EXIT_OK,
        zip_stdin.stderr.decode("utf-8", "replace"),
    )

    packed = gzip.compress(b"single file\n")
    single = run_bytes("list", "-", cwd=work, input_bytes=packed)
    check(
        "gzip stdin name",
        single.returncode == EXIT_OK and single.stdout.strip() == b"stdin",
        single.stdout.decode("utf-8", "replace"),
    )
    single_out = work / "gzip-stdin-out"
    single_extract = run_bytes("extract", "-", "-o", single_out, cwd=work, input_bytes=packed)
    check(
        "gzip stdin extract",
        single_extract.returncode == EXIT_OK,
        single_extract.stderr.decode("utf-8", "replace"),
    )
    check(
        "gzip stdin contents",
        (single_out / "stdin").read_bytes() == b"single file\n",
        "content differs",
    )


def test_inspect(work, source):
    archive = work / "inspect.bale"
    expect_exit("inspect create", run("create", archive, source, cwd=work), EXIT_OK)

    summary = run("inspect", archive, cwd=work)
    expect_exit("inspect summary", summary, EXIT_OK)
    check("inspect superblock", "superblock: version 1.0" in summary.stdout, summary.stdout)
    check(
        "inspect footer",
        "generation 1" in summary.stdout and "footer" in summary.stdout,
        summary.stdout,
    )
    check(
        "inspect counts",
        "records: " in summary.stdout and "footers: 1" in summary.stdout,
        summary.stdout,
    )
    check("inspect summary hides records", "  data " not in summary.stdout, summary.stdout)

    detailed = run("inspect", archive, "--records", cwd=work)
    expect_exit("inspect records", detailed, EXIT_OK)
    for kind in ("data", "manifest", "index", "commit"):
        check(f"inspect lists {kind}", f"  {kind} " in detailed.stdout, detailed.stdout)

    piped = run_bytes("inspect", "-", "--records", cwd=work, input_bytes=archive.read_bytes())
    check(
        "inspect from stdin",
        piped.returncode == EXIT_OK and b"  data " in piped.stdout,
        piped.stderr.decode("utf-8", "replace"),
    )

    zipped = work / "inspect.zip"
    expect_exit("inspect zip create", run("create", zipped, source, cwd=work), EXIT_OK)
    expect_exit(
        "inspect refuses zip",
        run("inspect", zipped, cwd=work),
        EXIT_UNSUPPORTED,
    )


def test_json_output(work, source):
    formats = run("formats", "--json", cwd=work)
    expect_exit("formats json", formats, EXIT_OK)
    catalog = {item["format"]: item for item in json.loads(formats.stdout)}
    expected = {"zip", "7z", "tar.gz", "iso", "wim", "bale", "gzip"}
    check("formats json covers formats", expected <= set(catalog), str(sorted(catalog)))
    check(
        "bale capabilities",
        catalog["bale"]["append"]
        and catalog["bale"]["encryptRead"]
        and catalog["bale"]["encryptWrite"],
        str(catalog["bale"]),
    )
    check(
        "zip capabilities",
        catalog["zip"]["create"] and not catalog["zip"]["solid"],
        str(catalog["zip"]),
    )
    check("tar.xz is read only", not catalog["tar.xz"]["create"], str(catalog["tar.xz"]))
    check("7z is solid", catalog["7z"]["solid"], str(catalog["7z"]))
    keys = {
        "format",
        "list",
        "test",
        "extract",
        "create",
        "append",
        "encryptRead",
        "encryptWrite",
        "splitVolumes",
        "solid",
        "notes",
    }
    check("formats json fields", all(keys <= set(item) for item in catalog.values()), "missing field")

    archive = work / "json.bale"
    expect_exit("json create", run("create", archive, source, cwd=work), EXIT_OK)
    listing = run("list", archive, "--json", cwd=work)
    expect_exit("json list", listing, EXIT_OK)
    entries = json.loads(listing.stdout)
    paths = {entry["path"]: entry for entry in entries}
    check("json list paths", "docs/deep/random.bin" in paths, listing.stdout)
    check("json list kind", paths["docs/deep/random.bin"]["kind"] == "file", listing.stdout)
    check("json list size", paths["docs/deep/random.bin"]["size"] == 300_000, listing.stdout)
    fields = {"path", "kind", "size", "modified", "target"}
    check("json list fields", all(fields <= set(entry) for entry in entries), "missing field")

    long_json = run("list", archive, "--long", "--json", cwd=work)
    expect_exit("json long list", long_json, EXIT_OK)
    check("json long list wins", json.loads(long_json.stdout) == entries, "outputs differ")

    info = run("info", archive, "--json", cwd=work)
    expect_exit("json info", info, EXIT_OK)
    described = json.loads(info.stdout)
    check("info json format", described["format"] == "bale", info.stdout)
    check("info json entries", described["entries"] > 0, info.stdout)
    check("info json writer", described["writer"]["codec"] == "zstd", info.stdout)
    check("info json parity", described["parity"] is None, info.stdout)
    check("info json signatures", described["signatures"] == [], info.stdout)

    zipped = work / "json.zip"
    expect_exit("json zip create", run("create", zipped, source, cwd=work), EXIT_OK)
    zip_info = run("info", zipped, "--json", cwd=work)
    expect_exit("json zip info", zip_info, EXIT_OK)
    check("json zip format", json.loads(zip_info.stdout)["format"] == "zip", zip_info.stdout)
    zip_list = run("list", zipped, "--json", cwd=work)
    expect_exit("json zip list", zip_list, EXIT_OK)
    check(
        "json zip entries",
        any(item["path"] == "docs/deep/random.bin" for item in json.loads(zip_list.stdout)),
        zip_list.stdout,
    )

    packed = work / "json.gz"
    packed.write_bytes(gzip.compress(b"packed\n"))
    packed_list = run("list", packed, "--json", cwd=work)
    expect_exit("json gzip list", packed_list, EXIT_OK)
    packed_entries = json.loads(packed_list.stdout)
    check(
        "json gzip entry",
        len(packed_entries) == 1
        and packed_entries[0]["path"] == "json"
        and packed_entries[0]["size"] is None,
        packed_list.stdout,
    )

    history = run("history", archive, "--json", cwd=work)
    expect_exit("json history", history, EXIT_OK)
    snapshots = json.loads(history.stdout)
    check("json history one", len(snapshots) == 1 and snapshots[0]["current"], history.stdout)
    check(
        "json history digest",
        len(snapshots[0]["digest"]) == 64,
        history.stdout,
    )

    unchanged = run("update", archive, source, cwd=work)
    expect_exit("json update unchanged", unchanged, EXIT_OK)
    check("json update says unchanged", "unchanged" in unchanged.stdout, unchanged.stdout)
    history = run("history", archive, "--json", cwd=work)
    check(
        "json update unchanged adds no snapshot",
        len(json.loads(history.stdout)) == 1,
        history.stdout,
    )

    marker = source / "json-update-marker.txt"
    marker.write_bytes(b"a new file\n")
    try:
        expect_exit("json update", run("update", archive, source, cwd=work), EXIT_OK)
    finally:
        marker.unlink()
    history = run("history", archive, "--json", cwd=work)
    expect_exit("json history two", history, EXIT_OK)
    snapshots = json.loads(history.stdout)
    check(
        "json history order",
        [item["generation"] for item in snapshots] == [2, 1],
        history.stdout,
    )
    check(
        "json history current",
        [item["current"] for item in snapshots] == [True, False],
        history.stdout,
    )


def test_udf(work):
    listed = run("list", UDF_BRIDGE, cwd=work)
    expect_exit("udf list", listed, EXIT_OK)
    check("udf names", "docs/random.bin" in listed.stdout, listed.stdout)
    check("udf unicode", "café.txt" in listed.stdout, listed.stdout)

    tested = run("test", UDF_BRIDGE, cwd=work)
    expect_exit("udf test", tested, EXIT_OK)
    check("udf test count", "ok: 9 entries" in tested.stdout, tested.stdout)

    info = run("info", UDF_BRIDGE, "--json", cwd=work)
    expect_exit("udf info", info, EXIT_OK)
    check("udf info format", json.loads(info.stdout)["format"] == "udf", info.stdout)

    listed_json = run("list", UDF_BRIDGE, "--json", cwd=work)
    expect_exit("udf json list", listed_json, EXIT_OK)
    entries = {item["path"]: item for item in json.loads(listed_json.stdout)}
    check("udf json size", entries["docs/random.bin"]["size"] == 5000, listed_json.stdout)
    check("udf json kind", entries["docs"]["kind"] == "directory", listed_json.stdout)

    output = work / "udf-out"
    expect_exit("udf extract", run("extract", UDF_BRIDGE, "-o", output, cwd=work), EXIT_OK)
    check("udf hello", (output / "hello.txt").read_bytes() == b"hello udf\n", "content differs")
    check("udf nested", (output / "docs" / "notes.txt").read_bytes() == b"nested\n", "content differs")
    check("udf unicode content", (output / "café.txt").read_bytes() == b"latin\n", "content differs")
    big = (output / "big.bin").read_bytes()
    check("udf big", len(big) == 204800 and big[:256] == bytes(range(256)), "content differs")

    converted = work / "udf.tar"
    expect_exit(
        "udf convert",
        run("convert", UDF_BRIDGE, converted, "--format", "tar", cwd=work),
        EXIT_OK,
    )
    with tarfile.open(converted, mode="r:") as archive:
        check("udf converted member", "docs/random.bin" in archive.getnames(), "missing member")

    empty = run("list", UDF_EMPTY, cwd=work)
    expect_exit("udf empty list", empty, EXIT_OK)
    check("udf empty output", empty.stdout.strip() == "", empty.stdout)


def files_under(root):
    return sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file())


def test_extraction_filters(work, source):
    archives = {
        "bale": work / "filter.bale",
        "tar": work / "filter.tar",
        "zip": work / "filter.zip",
    }
    for name, archive in archives.items():
        expect_exit(
            f"filter create {name}",
            run("create", archive, source, cwd=work),
            EXIT_OK,
        )

    for name, archive in archives.items():
        included = work / f"filter-{name}-include"
        expect_exit(
            f"filter include {name}",
            run("extract", archive, "-o", included, "--include", "docs", cwd=work),
            EXIT_OK,
        )
        check(
            f"filter include files {name}",
            files_under(included) == ["docs/deep/copy.bin", "docs/deep/random.bin", "docs/notes.md"],
            str(files_under(included)),
        )

        excluded = work / f"filter-{name}-exclude"
        expect_exit(
            f"filter exclude {name}",
            run("extract", archive, "-o", excluded, "--exclude", "docs", cwd=work),
            EXIT_OK,
        )
        kept = files_under(excluded)
        check(f"filter exclude files {name}", "hello.txt" in kept, str(kept))
        check(f"filter exclude subtree {name}", not any(p.startswith("docs/") for p in kept), str(kept))

        globbed = work / f"filter-{name}-glob"
        expect_exit(
            f"filter glob {name}",
            run(
                "extract",
                archive,
                "-o",
                globbed,
                "--include",
                "docs/deep/*.bin",
                cwd=work,
            ),
            EXIT_OK,
        )
        check(
            f"filter glob files {name}",
            files_under(globbed) == ["docs/deep/copy.bin", "docs/deep/random.bin"],
            str(files_under(globbed)),
        )

    empty = run(
        "extract",
        archives["bale"],
        "-o",
        work / "filter-empty",
        "--include",
        "",
        cwd=work,
    )
    expect_exit("filter empty pattern", empty, EXIT_USAGE)


def test_equals_options(work, source):
    archive = work / "equals.bale"
    expect_exit(
        "equals create",
        run("create", archive, source, "--format=bale", "--threads=2", cwd=work),
        EXIT_OK,
    )
    expect_exit("equals test", run("test", archive, cwd=work), EXIT_OK)

    output = work / "equals-out"
    expect_exit(
        "equals extract",
        run(
            "extract",
            archive,
            "--output=" + str(output),
            "--include=docs",
            cwd=work,
        ),
        EXIT_OK,
    )
    check(
        "equals extract filtered",
        files_under(output)
        == ["docs/deep/copy.bin", "docs/deep/random.bin", "docs/notes.md"],
        str(files_under(output)),
    )

    zipped = work / "equals.zip"
    expect_exit(
        "equals zip",
        run("create", zipped, source, "--format=zip", "--level=9", cwd=work),
        EXIT_OK,
    )
    with zipfile.ZipFile(zipped) as handle:
        check("equals zip contents", "hello.txt" in handle.namelist(), "missing entry")


def test_unreadable_source(work):
    if os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0):
        return
    tree = work / "unreadable-tree"
    (tree / "sub").mkdir(parents=True)
    (tree / "sub" / "fine.txt").write_bytes(b"fine")
    locked = tree / "sub" / "locked.txt"
    locked.write_bytes(b"secret")
    locked.chmod(0)
    try:
        for name in ("unreadable.bale", "unreadable.zip", "unreadable.tar.gz"):
            archive = work / name
            result = run("create", archive, tree, cwd=work)
            expect_exit(f"{name} unreadable source", result, EXIT_IO)
            check(
                f"{name} names the unreadable file",
                "sub/locked.txt" in result.stderr,
                result.stderr,
            )
            check(f"{name} leaves no partial archive", not archive.exists(), "archive left behind")
    finally:
        locked.chmod(0o644)


def test_ownership_and_special_bits(work):
    if os.name == "nt":
        return
    tree = work / "owner-tree"
    tree.mkdir()
    program = tree / "program"
    program.write_bytes(b"x")
    program.chmod(0o4755)
    for name in ("owner.bale", "owner.tar"):
        archive = work / name
        expect_exit(f"{name} create", run("create", archive, tree, cwd=work), 0)

        plain = work / f"{name}-plain"
        expect_exit(f"{name} extract", run("extract", archive, "-o", plain, cwd=work), 0)
        check(
            f"{name} drops setuid by default",
            not (plain / "program").stat().st_mode & 0o4000,
        )

        kept = work / f"{name}-kept"
        result = run(
            "extract", archive, "-o", kept, "--same-owner", "--special-mode-bits", cwd=work
        )
        expect_exit(f"{name} same-owner extract", result, 0)
        info = (kept / "program").stat()
        check(f"{name} keeps setuid with the flag", bool(info.st_mode & 0o4000))
        check(f"{name} restores the owner", info.st_uid == os.getuid() and info.st_gid == os.getgid())

    converted = work / "owner-converted.tar"
    expect_exit("owner convert", run("convert", work / "owner.bale", converted, cwd=work), 0)
    with tarfile.open(converted) as archive:
        member = archive.getmember("program")
        check(
            "convert carries the owner into tar",
            member.uid == os.getuid() and member.gid == os.getgid(),
            f"{member.uid}/{member.gid}",
        )
        check("convert carries setuid into tar", bool(member.mode & 0o4000), oct(member.mode))


def test_extract_limits(work, source):
    for name in ("limits.bale", "limits.zip", "limits.tar.gz"):
        archive = work / name
        expect_exit(f"{name} create", run("create", archive, source, cwd=work), EXIT_OK)
        for option, value in (("--max-total", "1K"), ("--max-entry", "1K"), ("--max-entries", "2")):
            output = work / f"limits-{name}-{option[2:]}"
            result = run("extract", archive, "-o", output, option, value, cwd=work)
            expect_exit(f"{name} {option}", result, EXIT_LIMIT)

        roomy = work / f"limits-{name}-roomy"
        expect_exit(
            f"{name} roomy limits",
            run("extract", archive, "-o", roomy, "--max-total", "1G", "--max-entry", "1G", cwd=work),
            EXIT_OK,
        )
        check(f"{name} roomy contents", same_tree(source, roomy), "extracted tree differs")

    archive = work / "limits.bale"
    for value in ("0", "ten", "-1", "1X", ""):
        result = run("extract", archive, "-o", work / "limits-bad", "--max-total", value, cwd=work)
        expect_exit(f"bad limit {value!r}", result, EXIT_USAGE)


def main():
    with tempfile.TemporaryDirectory(prefix="bale-cli-") as directory:
        work = Path(directory)
        source = work / "source"
        make_tree(source)

        checks = [
            lambda: test_round_trips(work, source),
            lambda: test_native(work, source),
            lambda: test_signatures(work, source),
            lambda: test_native_unicode_paths(work),
            lambda: test_reference_archive(work),
            lambda: test_single_gzip(work),
            lambda: test_single_xz(work),
            lambda: test_single_bz2(work),
            lambda: test_no_xz_bzip2_output(work, source),
            lambda: test_hostile_tar(work),
            lambda: test_corrupt_zip(work),
            lambda: test_cp437_zip_name(work),
            lambda: test_truncated_tgz(work, source),
            lambda: test_errors_and_escaping(work),
            lambda: test_created_formats(work),
            lambda: test_standard_streams(work, source),
            lambda: test_inspect(work, source),
            lambda: test_json_output(work, source),
            lambda: test_udf(work),
            lambda: test_extraction_filters(work, source),
            lambda: test_equals_options(work, source),
            lambda: test_extract_limits(work, source),
            lambda: test_unreadable_source(work),
            lambda: test_ownership_and_special_bits(work),
        ]
        for index, run_check in enumerate(checks):
            try:
                run_check()
            except (OSError, json.JSONDecodeError) as error:
                failures.append(f"check {index} crashed: {error}")

    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
