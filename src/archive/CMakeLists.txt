add_library(bale_archive STATIC
    chunking/cdc.cpp
    chunking/chunk.cpp
    chunking/codec.cpp
    chunking/pipeline.cpp
    chunking/chunker.cpp
    snapshot/commit.cpp
    compactor/compactor.cpp
    compactor/encrypted.cpp
    encryption/encrypted.cpp
    snapshot/index.cpp
    snapshot/manifest.cpp
    parity/parity.cpp
    parity/repair.cpp
    parity/repair_map.cpp
    parity/repair_records.cpp
    parity/repair_stripes.cpp
    parity/scan.cpp
    reader/reader.cpp
    reader/commit.cpp
    reader/encrypted.cpp
    reader/signatures.cpp
    signatures/signatures.cpp
    writer/writer.cpp
    writer/chunks.cpp
    writer/encrypted.cpp
    writer/parity.cpp
    writer/profile.cpp
)
target_link_libraries(bale_archive
    PUBLIC bale_base bale_checksum bale_format bale_fswalk bale_io bale_security
    PRIVATE bale_codecs bale_crypto bale_parity bale_sodium bale_warnings
)
