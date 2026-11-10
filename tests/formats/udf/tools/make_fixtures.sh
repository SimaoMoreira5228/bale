#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
data="$here/../data"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/source/docs" "$work/source/sub"
printf 'hello udf\n' > "$work/source/hello.txt"
printf 'nested\n' > "$work/source/docs/notes.txt"
printf 'deep\n' > "$work/source/sub/deep.txt"
printf 'latin\n' > "$work/source/café.txt"
: > "$work/source/empty.dat"
python3 - "$work/source" <<'PY'
import pathlib
import random
import sys

root = pathlib.Path(sys.argv[1])
random_bytes = random.Random(12345)
(root / "docs" / "random.bin").write_bytes(
    bytes(random_bytes.randrange(256) for _ in range(5000))
)
(root / "big.bin").write_bytes(bytes(range(256)) * 800)
PY

genisoimage -quiet -udf -R -o "$data/bridge.udf" "$work/source"

truncate -s 4M "$work/empty.udf"
mkudffs \
    --media-type=dvd \
    --udfrev=2.01 \
    --uuid=0011223344556677 \
    --lvid=bale-empty \
    --vid=bale-empty \
    "$work/empty.udf" >/dev/null
cp "$work/empty.udf" "$data/empty.udf"
