# UDF fixtures

`data/bridge.udf` is a UDF 1.02 bridge built by `genisoimage -udf -R` from the source tree in
`make_fixtures.sh`. It covers nested directories, a Latin-1 name, an empty file, a multi-block
file and a small file.

`data/empty.udf` is a pure UDF 2.01 image made by `mkudffs` with a DVD media type, so the anchor
is at block 256 and the logical block size is 2048. Its root directory is empty and its file
entry uses embedded data.

Regenerate both with:

```sh
tests/formats/udf/tools/make_fixtures.sh
```

The script needs `genisoimage` and `mkudffs` from `udftools`. It does not need root: the files are
added by `genisoimage`, and `mkudffs` only formats an image file.
