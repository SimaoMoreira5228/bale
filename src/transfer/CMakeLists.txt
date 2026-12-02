add_library(bale_transfer STATIC
    chunk_message.cpp
    chunk_source.cpp
    entry_codec.cpp
    manifest.cpp
    stream.cpp
)
target_link_libraries(bale_transfer
    PUBLIC bale_archive bale_base bale_checksum bale_format bale_fswalk bale_io bale_security
    PRIVATE bale_codecs bale_warnings
)
