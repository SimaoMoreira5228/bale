add_library(bale_transfer STATIC
    chunk_message.cpp
    chunk_source.cpp
    chunk_store.cpp
    entry_codec.cpp
    entry_writer.cpp
    manifest.cpp
    receiver.cpp
    source_scan.cpp
    stream.cpp
    stream_receiver.cpp
    want.cpp
)
target_link_libraries(bale_transfer
    PUBLIC
        bale_archive
        bale_base
        bale_checksum
        bale_extract
        bale_format
        bale_fswalk
        bale_io
        bale_security
    PRIVATE bale_codecs bale_warnings
)
