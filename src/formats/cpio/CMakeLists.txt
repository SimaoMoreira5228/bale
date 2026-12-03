add_library(bale_formats_cpio STATIC
    header.cpp
    reader.cpp
    stream_parser.cpp
    writer.cpp
)
target_link_libraries(bale_formats_cpio
    PUBLIC bale_base bale_io bale_security
    PRIVATE bale_warnings
)
