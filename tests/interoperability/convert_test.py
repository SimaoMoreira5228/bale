import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

BALE = Path(sys.argv[1]).resolve()
FORMATS = ["bale", "zip", "7z", "tar", "tar.gz", "tar.zst"]
EXTERNAL = ["cpio"]
KEEPS_HARDLINKS = {"bale", "tar", "tar.gz", "tar.zst", "cpio"}
failures = []


def run(*args, cwd):
    return subprocess.run(
        [str(BALE), *map(str, args)],
        cwd=cwd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def make_tree(root):
    (root / "empty-dir").mkdir(parents=True)
    (root / "dir with spaces" / "nested" / "deep").mkdir(parents=True)
    (root / "ünïcode-dïr").mkdir()
    (root / "empty-file").write_bytes(b"")
    (root / "dir with spaces" / "a b.txt").write_bytes(b"hello")
    (root / "ünïcode-dïr" / "日本語.txt").write_bytes(b"x")
    (root / "name\nwith newline").write_bytes(b"a\nb")
    (root / "big.bin").write_bytes(os.urandom(1_500_000))
    (root / "zeros.bin").write_bytes(bytes(100))
    os.chmod(root / "big.bin", 0o600)
    os.chmod(root / "dir with spaces", 0o755)
    os.utime(root / "zeros.bin", (981173106, 981173106))
    os.symlink("dir with spaces/a b.txt", root / "link-to-file")
    os.link(root / "big.bin", root / "hardlink.bin")


def describe(root):
    entries = {}
    for directory, names, files in os.walk(root):
        for name in names + files:
            path = Path(directory) / name
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                kind, data = "dir", None
            elif stat.S_ISLNK(info.st_mode):
                kind, data = "link", os.readlink(path)
            else:
                kind, data = "file", path.read_bytes()
            entries[str(path.relative_to(root))] = {
                "kind": kind,
                "data": data,
                "mode": stat.S_IMODE(info.st_mode),
                "mtime": int(info.st_mtime),
                "inode": info.st_ino,
                "links": info.st_nlink,
            }
    return entries


def hardlink_groups(entries):
    groups = {}
    for name, entry in entries.items():
        if entry["kind"] == "file" and entry["links"] > 1:
            groups.setdefault(entry["inode"], []).append(name)
    return sorted(sorted(group) for group in groups.values())


def differences(expected, actual, hardlinks):
    found = []
    for name in sorted(set(expected) | set(actual)):
        if name not in actual:
            found.append(f"missing {name!r}")
            continue
        if name not in expected:
            found.append(f"unexpected {name!r}")
            continue
        want, got = expected[name], actual[name]
        if want["kind"] != got["kind"]:
            found.append(f"{name!r} kind {want['kind']} -> {got['kind']}")
            continue
        if want["data"] != got["data"]:
            found.append(f"{name!r} data differs")
        if want["kind"] != "link" and want["mode"] != got["mode"]:
            found.append(f"{name!r} mode {want['mode']:o} -> {got['mode']:o}")
        if want["kind"] == "file" and abs(want["mtime"] - got["mtime"]) > 1:
            found.append(f"{name!r} mtime {want['mtime']} -> {got['mtime']}")
    if hardlinks and hardlink_groups(expected) != hardlink_groups(actual):
        found.append("hard links not preserved")
    return found


def convert_and_check(work, expected, origin, target):
    label = f"{origin} -> {target}"
    converted = work / f"converted.{target}"
    output = work / f"out-{origin}-{target}"
    for path in (converted, output):
        if path.is_file():
            path.unlink()
    result = run("convert", work / f"origin.{origin}", converted, cwd=work)
    if result.returncode != 0:
        failures.append(f"{label}: convert exit {result.returncode}: {result.stderr}")
        return
    extract = run("extract", converted, "-o", output, "--allow-symlinks", cwd=work)
    if extract.returncode != 0:
        failures.append(f"{label}: extract exit {extract.returncode}: {extract.stderr}")
        return

    shares = origin in KEEPS_HARDLINKS and target in KEEPS_HARDLINKS
    drops = origin in KEEPS_HARDLINKS and origin != "bale" and target not in KEEPS_HARDLINKS
    actual = describe(output)
    if drops:
        # NOTE: the order of a cpio listing decides which of the two names carries the data.
        dropped = "hardlink.bin" if "hardlink.bin" not in actual else "big.bin"
        if "1 skipped" not in result.stdout:
            failures.append(f"{label}: a skipped hard link must be counted: {result.stdout}")
        expected = {name: entry for name, entry in expected.items() if name != dropped}
    problems = differences(expected, actual, shares)
    for problem in problems:
        failures.append(f"{label}: {problem}")


def main():
    with tempfile.TemporaryDirectory(prefix="bale-convert-") as directory:
        work = Path(directory)
        source = work / "source"
        make_tree(source)
        expected = describe(source)

        for origin in FORMATS:
            made = run("create", work / f"origin.{origin}", ".", cwd=source)
            if made.returncode != 0:
                failures.append(f"create {origin}: {made.stderr}")

        if shutil.which("cpio"):
            listing = subprocess.run(
                ["find", ".", "-mindepth", "1", "-print0"], cwd=source, capture_output=True, check=True
            ).stdout
            with open(work / "origin.cpio", "wb") as out:
                subprocess.run(
                    ["cpio", "-o", "-H", "newc", "-0"],
                    cwd=source,
                    input=listing,
                    stdout=out,
                    stderr=subprocess.DEVNULL,
                    check=True,
                )

        for origin in FORMATS + EXTERNAL:
            if not (work / f"origin.{origin}").exists():
                continue
            for target in FORMATS:
                if origin != target:
                    convert_and_check(work, expected, origin, target)

    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
