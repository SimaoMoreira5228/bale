add_library(bale_formats_dvzip STATIC
    decoder.cpp
    writer.cpp
)
target_link_libraries(bale_formats_dvzip
    PUBLIC bale_base bale_codecs bale_io
    PRIVATE bale_warnings bale_zlib_ng
)
